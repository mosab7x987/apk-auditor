"""User-supplied custom detection rules (JSON), matched locally.

A rule is a regular expression applied to DEX/resource/asset strings
(``target: "strings"``), to defined class descriptors and their dotted
forms (``target: "classes"``), or both. Rules are data only: patterns
are compiled with :mod:`re` and never executed as code. Validation is
strict -- unknown keys, duplicate ids, bad severities and patterns
that match the empty string are rejected -- and scanning is bounded
(file size, rule count, pattern length, text length, matches per
rule) so a hostile or careless rule file degrades to an error or a
capped scan instead of a hang. A regex can still be slow on crafted
input (Python ``re`` has no timeout); the caps bound the input, they
do not make arbitrary patterns safe, so only load rule files you
trust. Matched text that looks like a secret is redacted before it
reaches any report, exactly like built-in secret findings.
"""
import json,math,re
from .checks import ORDER
from .dex import PATTERNS,redact

MAX_RULES_FILE_BYTES=1_000_000
MAX_RULES=200
MAX_PATTERN_CHARS=512
MAX_TITLE_CHARS=120
MAX_RECOMMENDATION_CHARS=500
MAX_SCAN_CHARS=8_000_000
MAX_CLASSES_SCANNED=500_000
MAX_MATCHES_PER_RULE=20
MAX_EVIDENCE_CHARS=120

_RULE_KEYS={'id','title','pattern','target','severity','recommendation'}
_ID_RE=re.compile(r'^[a-z0-9][a-z0-9_-]{1,63}$')
_TARGETS=('strings','classes','both')
_SECRET_RES=[re.compile(pat) for _name,_sev,pat in PATTERNS]
_SENSITIVE_WORD=re.compile(
    r'(?i)password|passwd|secret|token|api[_-]?key|private[_-]?key|'
    r'credential|authorization|bearer')
# No dots: dotted class names and hostnames are identifiers, not
# secrets (JWT-shaped values are caught by the secret patterns).
_TOKEN_LIKE=re.compile(r'^[A-Za-z0-9+/=_\-]{20,}$')

def _fail(msg): raise ValueError('custom rules: '+msg)

def parse_custom_rules(doc):
    """Validate a parsed JSON document; return a list of rule dicts.

    Accepts ``{"rules": [...]}`` or a bare list. Raises ValueError
    with a specific message on any violation; nothing is defaulted
    silently except ``target`` (``"strings"``) and ``title`` (the id).
    """
    if isinstance(doc,dict):
        if set(doc)!={'rules'}:
            _fail('top-level object must contain only "rules"')
        doc=doc['rules']
    if not isinstance(doc,list):
        _fail('expected a list of rules or {"rules": [...]}')
    if len(doc)>MAX_RULES:
        _fail('%d rules exceeds cap %d'%(len(doc),MAX_RULES))
    rules=[]; seen=set()
    for i,raw in enumerate(doc):
        where='rule #%d'%(i+1)
        if not isinstance(raw,dict):
            _fail('%s is not an object'%where)
        unknown=set(raw)-_RULE_KEYS
        if unknown:
            _fail('%s has unknown key(s): %s'%(where,', '.join(sorted(unknown))))
        rid=raw.get('id')
        if not isinstance(rid,str) or not _ID_RE.match(rid):
            _fail('%s id must match %s'%(where,_ID_RE.pattern))
        if rid in seen: _fail('duplicate rule id %r'%rid)
        seen.add(rid); where='rule %r'%rid
        pattern=raw.get('pattern')
        if not isinstance(pattern,str) or not pattern:
            _fail('%s pattern must be a non-empty string'%where)
        if len(pattern)>MAX_PATTERN_CHARS:
            _fail('%s pattern exceeds %d characters'%(where,MAX_PATTERN_CHARS))
        try: regex=re.compile(pattern)
        except re.error as exc:
            _fail('%s pattern does not compile: %s'%(where,exc))
        if regex.search('') is not None:
            _fail('%s pattern matches the empty string'%where)
        severity=raw.get('severity')
        if severity not in ORDER:
            _fail('%s severity must be one of %s'
                  %(where,', '.join(ORDER)))
        target=raw.get('target','strings')
        if target not in _TARGETS:
            _fail('%s target must be one of %s'%(where,', '.join(_TARGETS)))
        title=raw.get('title',rid)
        if not isinstance(title,str) or not title.strip() \
                or len(title)>MAX_TITLE_CHARS:
            _fail('%s title must be 1-%d characters'%(where,MAX_TITLE_CHARS))
        recommendation=raw.get('recommendation')
        if not isinstance(recommendation,str) or not recommendation.strip() \
                or len(recommendation)>MAX_RECOMMENDATION_CHARS:
            _fail('%s recommendation must be 1-%d characters'
                  %(where,MAX_RECOMMENDATION_CHARS))
        rules.append({'id':rid,'title':title.strip(),'pattern':pattern,
                      'regex':regex,'target':target,'severity':severity,
                      'recommendation':recommendation.strip()})
    return rules

def load_custom_rules(path):
    """Read and validate a rules JSON file (size-capped)."""
    with open(path,'rb') as fh:
        data=fh.read(MAX_RULES_FILE_BYTES+1)
    if len(data)>MAX_RULES_FILE_BYTES:
        _fail('file exceeds %d bytes'%MAX_RULES_FILE_BYTES)
    try:
        doc=json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError,json.JSONDecodeError) as exc:
        _fail('not valid JSON: %s'%exc)
    return parse_custom_rules(doc)

def _looks_secret(text):
    """Heuristic: would showing this match risk leaking a secret?"""
    if _SENSITIVE_WORD.search(text): return True
    if any(rx.search(text) for rx in _SECRET_RES): return True
    if _TOKEN_LIKE.match(text):
        classes=sum(bool(re.search(p,text)) for p in
                    (r'[a-z]',r'[A-Z]',r'[0-9]',r'[^A-Za-z0-9]'))
        if classes>=3:
            counts={}
            for ch in text: counts[ch]=counts.get(ch,0)+1
            entropy=-sum((n/len(text))*math.log2(n/len(text))
                         for n in counts.values())
            if entropy>=3.5: return True
    return False

def _evidence(match):
    text=match if isinstance(match,str) else match.group(0)
    if _looks_secret(text): return redact(text)
    return text[:MAX_EVIDENCE_CHARS]

def _finding(rule,source,evidence,target):
    return {'type':'custom','category':'custom','rule_id':rule['id'],
            'name':'Custom rule %s: %s'%(rule['id'],rule['title']),
            'severity':rule['severity'],'source':source,
            'evidence':evidence,
            'detail':'%s matched %s in %s (pattern %r)'
                     %(evidence,target,source,rule['pattern']),
            'fix':rule['recommendation']}

def scan_custom_rules(rules,text,source):
    """Apply string-target rules to one text blob (capped)."""
    findings=[]
    if not rules: return findings
    text=text[:MAX_SCAN_CHARS]
    for rule in rules:
        if rule['target'] not in ('strings','both'): continue
        seen=set()
        for match in rule['regex'].finditer(text):
            evidence=_evidence(match)
            if evidence in seen: continue
            seen.add(evidence)
            findings.append(_finding(rule,source,evidence,'strings'))
            if len(seen)>=MAX_MATCHES_PER_RULE: break
    return findings

def scan_custom_rules_classes(rules,class_names,source):
    """Apply class-target rules to defined class descriptors.

    Each descriptor is matched as-is (``Lcom/example/Foo;``) and in
    dotted form (``com.example.Foo``), so either style of pattern
    works; the evidence shows the form that matched.
    """
    findings=[]
    if not rules: return findings
    forms=[]
    for descriptor in class_names[:MAX_CLASSES_SCANNED]:
        dotted=descriptor[1:-1].replace('/','.') \
            if len(descriptor)>=3 and descriptor[0]=='L' \
            and descriptor.endswith(';') else descriptor
        forms.append((descriptor,dotted))
    for rule in rules:
        if rule['target'] not in ('classes','both'): continue
        seen=set()
        for descriptor,dotted in forms:
            hit=None
            for form in (descriptor,dotted):
                if rule['regex'].search(form):
                    hit=form; break
            if hit is None: continue
            evidence=_evidence(hit)
            if evidence in seen: continue
            seen.add(evidence)
            findings.append(_finding(rule,source,evidence,'classes'))
            if len(seen)>=MAX_MATCHES_PER_RULE: break
    return findings
