"""Terminal / JSON / HTML reports.

Findings are always presented sorted by severity (critical first), then
category and name. Each finding carries its own fix, and every report
also prints the per-category remediation guidance for the categories
present, so a reader can act category by category.
"""
import html,json,re
from . import __version__
from .checks import ORDER,REMEDIATION
from .confidence import CONFIDENCE_LEVELS,annotate
from .dex import PATTERNS,redact,redact_url

# Version of the JSON report shape (independent of the tool version);
# bump only on incompatible changes so consumers can gate on it.
SCHEMA_VERSION='1.0'

def _e(v): return html.escape(str(v),quote=True)

_SECRET_RES=[re.compile(pat) for _name,_sev,pat in PATTERNS]
_URL_IN_TEXT=re.compile(r'https?://[^\s\'"<>]+')

def _scrub(text):
    """Defence in depth: redact secret-shaped text in any report field.

    Findings are already redacted where they are produced; this pass
    ensures a raw secret handed to a report function by any caller
    (or embedded in a URL inside a detail string) still never reaches
    disk. Already-redacted evidence does not match the patterns.
    """
    out=str(text)
    for rx in _SECRET_RES:
        out=rx.sub(lambda m: redact(m.group(0)),out)
    return _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)),out)

def _safe(findings):
    safe=[]
    for x in findings:
        y=annotate(dict(x))
        for key in ('name','detail','fix','source','category','type',
                    'confidence_reason','verification'):
            if y.get(key) is not None: y[key]=_scrub(y[key])
        safe.append(y)
    return safe

def _sorted(findings):
    return sorted(findings,key=lambda z:(ORDER.get(z.get('severity'),4),
                                         z.get('category') or z.get('type') or '',
                                         z.get('name') or ''))

def _summary(findings):
    by_severity={s:sum(1 for x in findings if x.get('severity')==s) for s in ORDER}
    by_category={}
    for x in findings:
        cat=x.get('category') or x.get('type') or 'manifest'
        by_category[cat]=by_category.get(cat,0)+1
    by_confidence={c:sum(1 for x in findings
                          if x.get('confidence')==c)
                   for c in CONFIDENCE_LEVELS}
    return {'by_severity':by_severity,'by_category':by_category,
            'by_confidence':by_confidence,
            'remediation':{c:REMEDIATION[c] for c in sorted(by_category) if c in REMEDIATION}}

def terminal(manifest,findings,score,grade,urls):
    findings=_sorted(_safe(findings)); summary=_summary(findings)
    lines=['APK Auditor — %s v%s (minSdk %s / targetSdk %s)'%(manifest['package'],manifest['version_name'],manifest['min_sdk'],manifest['target_sdk']),
           'Permissions: %d  Components: %d  URLs: %d'%(len(manifest['permissions']),len(manifest['components']),len(urls)),
           'Score %d/100  Grade %s  Findings %d'%(score,grade,len(findings)),
           'By severity: '+'  '.join('%s %d'%(s,summary['by_severity'][s]) for s in ORDER if summary['by_severity'][s]),
           'By category: '+'  '.join('%s %d'%(c,n) for c,n in sorted(summary['by_category'].items())),
           'By confidence: '+'  '.join('%s %d'%(c,summary['by_confidence'][c]) for c in CONFIDENCE_LEVELS if summary['by_confidence'][c])]
    signing=manifest.get('signing')
    if signing is not None:
        certs=(signing.get('v1') or {}).get('cert_blocks') or []
        fp=' '.join('sha256:%s…'%c['sha256'][:16] for c in certs if c.get('sha256'))
        lines.append('Signing: %s%s'%(', '.join(signing.get('schemes') or ['none detected']),
                                       '  '+fp if fp else ''))
    native=manifest.get('native_libraries')
    if native is not None:
        lines.append('Native libraries: %d (ABIs: %s)'%(
            len(native.get('libraries') or []),
            ', '.join(native.get('abis') or ['none'])))
    if manifest.get('sdks'):
        lines.append('SDKs detected (presence only): '+', '.join(manifest['sdks']))
    risk=manifest.get('permission_risk')
    if risk:
        lines.append('Permission risk: %s (%d/100) — %s'
                     %(risk['level'],risk['score'],risk['explanation']))
    dex=manifest.get('dex_inventory')
    if dex and (dex.get('files') or dex.get('malformed')):
        top=', '.join('%s %d'%(t['package'],t['classes'])
                      for t in dex.get('top_packages',[])[:5])
        line=('DEX classes: %d defined (%d unique) in %d package(s)'
              %(dex['total_classes'],dex['unique_classes'],
                dex['distinct_packages']))
        if top: line+='; largest: '+top
        if dex.get('malformed'):
            line+='; unparseable: '+', '.join(m['name'] for m in dex['malformed'])
        lines.append(line)
    api=manifest.get('dex_api_refs')
    if api and api.get('files'):
        by_cat=', '.join('%s %d'%(c,n) for c,n in
                         sorted((api.get('by_category') or {}).items()))
        lines.append('DEX API references: %d sensitive reference(s) in '
                     '%d method_id(s)%s (references, not proof of execution)'
                     %(api.get('sensitive_references',0),
                       api.get('total_method_ids',0),
                       '; '+by_cat if by_cat else ''))
    custom=manifest.get('custom_rules')
    if custom:
        lines.append('Custom rules: %d rule(s), %d match(es)'
                     %(custom.get('rules',0),custom.get('matches',0)))
    res=manifest.get('resources')
    if res and res.get('present'):
        if res.get('parsed'):
            lines.append('resources.arsc: %d string(s) from %d pool(s) '
                         '(%d UTF-8, %d UTF-16)%s'
                         %(res['strings_extracted'],res['string_pools'],
                           res['utf8_pools'],res['utf16_pools'],
                           '; truncated at caps' if res.get('truncated') else ''))
        else:
            lines.append('resources.arsc: present but string pools not parsed '
                         '(%s)'%'; '.join(res.get('warnings') or ['unknown']))
    for x in findings:
        lines.append('[%-8s] (%s) %s — %s'%(x['severity'].upper(),
                     x.get('category') or x.get('type') or '',x['name'],x['detail']))
        lines.append('           confidence: %s (%s)'
                     %(x['confidence'],x['confidence_reason']))
        lines.append('           fix: %s'%x['fix'])
    if summary['remediation']:
        lines.append('Remediation by category:')
        for cat,guidance in summary['remediation'].items():
            lines.append('  %s: %s'%(cat,guidance))
    return '\n'.join(lines)

def to_json(manifest,findings,score,grade,urls):
    # Redact again here so raw URLs/secrets passed by any caller
    # never reach disk.
    findings=_sorted(_safe(findings))
    return json.dumps({'schema_version':SCHEMA_VERSION,
                       'tool':{'name':'APK Auditor','version':__version__},
                       'manifest':manifest,'score':score,'grade':grade,
                       'findings':findings,'summary':_summary(findings),
                       'urls':[redact_url(u) for u in urls]},indent=2,default=str)

def to_html(manifest,findings,score,grade,urls):
    """Self-contained interactive HTML report.

    Inline CSS/JS only -- no external resources, works offline from
    file://. Severity/category filters and text search run locally
    over data-* attributes; every interpolated value is HTML-escaped
    (attributes included) and findings pass the secret scrub first.
    Without JavaScript all rows simply stay visible.
    """
    findings=_sorted(_safe(findings)); summary=_summary(findings)
    def row(x):
        cat=x.get('category') or x.get('type') or ''
        search=' '.join(str(x.get(k) or '') for k in
                        ('severity','name','detail','fix','source',
                         'confidence')).lower()
        return ('<tr data-severity="%s" data-category="%s" '
                'data-confidence="%s" data-search="%s">'
                '<td class="%s">%s</td><td>%s</td><td>%s</td><td>%s</td>'
                '<td>%s</td><td>%s</td><td>%s<br><small>%s</small></td></tr>'%(
            _e(x['severity']),_e(cat),_e(x['confidence']),_e(search),
            _e(x['severity']),_e(str(x['severity']).upper()),_e(cat),
            _e(x['name']),_e(x['detail']),_e(x.get('source') or ''),
            _e(x['fix']),_e(x['confidence']),
            _e(x['confidence_reason'])))
    rows=''.join(row(x) for x in findings)
    counts=summary['by_severity']
    bars=''.join('<div class="bar"><span>%s</span><div class="track"><div class="fill %s" style="width:%d%%"></div></div><b>%d</b></div>'%(
        _e(s),_e(s),min(100,counts[s]*12),counts[s]) for s in ORDER if counts[s])
    remediation=''.join('<tr><td>%s</td><td>%d</td><td>%s</td></tr>'%(
        _e(cat),summary['by_category'][cat],_e(guidance))
        for cat,guidance in summary['remediation'].items())
    sev_options=''.join('<option value="%s">%s (%d)</option>'%(_e(s),_e(s),counts[s])
                        for s in ORDER if counts[s])
    cat_options=''.join('<option value="%s">%s (%d)</option>'%(_e(c),_e(c),n)
                        for c,n in sorted(summary['by_category'].items()))
    conf_options=''.join('<option value="%s">%s (%d)</option>'%(
        _e(c),_e(c),summary['by_confidence'][c])
        for c in CONFIDENCE_LEVELS if summary['by_confidence'][c])
    script=(
      "<script>(function(){"
      "var sev=document.getElementById('f-severity'),"
      "cat=document.getElementById('f-category'),"
      "conf=document.getElementById('f-confidence'),"
      "q=document.getElementById('f-search'),"
      "rows=document.querySelectorAll('#findings tbody tr'),"
      "count=document.getElementById('f-count');"
      "function apply(){var s=sev.value,c=cat.value,f=conf.value,"
      "needle=q.value.toLowerCase(),shown=0;"
      "rows.forEach(function(r){"
      "var ok=(!s||r.dataset.severity===s)&&(!c||r.dataset.category===c)"
      "&&(!f||r.dataset.confidence===f)"
      "&&(!needle||r.dataset.search.indexOf(needle)!==-1);"
      "r.style.display=ok?'':'none';if(ok)shown++;});"
      "count.textContent=shown+' of '+rows.length+' findings shown';}"
      "[sev,cat,conf].forEach(function(el){el.addEventListener('change',apply);});"
      "q.addEventListener('input',apply);apply();})();</script>")
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>APK Auditor Report</title>
<style>body{background:#0b1220;color:#e5e7eb;font-family:Arial,sans-serif;margin:40px}
h1{color:#5eead4}.score{font-size:64px;font-weight:800}
.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:20px;margin:16px 0}
table{width:100%%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #1f2937;text-align:left;vertical-align:top}
.critical{color:#f87171}.high{color:#fb923c}.medium{color:#facc15}.low{color:#38bdf8}.info{color:#94a3b8}
.bar{display:flex;gap:10px;align-items:center;margin:6px 0}.track{flex:1;background:#1f2937;height:14px;border-radius:7px}
.fill{height:14px;border-radius:7px;background:#5eead4}.fill.critical{background:#ef4444}
.fill.high{background:#f97316}.fill.medium{background:#eab308}.fill.low{background:#0284c7}
.filters{display:flex;gap:12px;flex-wrap:wrap;align-items:end}
.filters label{display:flex;flex-direction:column;gap:4px;font-size:13px;color:#94a3b8}
select,input{background:#0b1220;color:#e5e7eb;border:1px solid #374151;border-radius:8px;padding:8px}
</style></head>
<body><h1>APK Auditor Report</h1><div class="card"><div class="score">%d/100 \u00b7 %s</div>
<p>%s v%s \u00b7 minSdk %s \u00b7 targetSdk %s \u00b7 %d permissions \u00b7 %d components \u00b7 %d URLs</p><p>%s</p>%s</div>
<div class="card"><div class="filters">
<label>Severity<select id="f-severity"><option value="">all</option>%s</select></label>
<label>Category<select id="f-category"><option value="">all</option>%s</select></label>
<label>Confidence<select id="f-confidence"><option value="">all</option>%s</select></label>
<label>Search<input id="f-search" type="search" placeholder="name, detail, source\u2026"></label>
<span id="f-count"></span></div>
<table id="findings"><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Source</th><th>Fix</th><th>Confidence</th></tr></thead>
<tbody>%s</tbody></table></div>
<div class="card"><h2>Remediation by category</h2><table><tr><th>Category</th><th>Findings</th><th>Guidance</th></tr>%s</table></div>
<p>Authorized auditing only \u2014 APK Auditor by Musab (Erdem Seven X Hex). Generated offline; this file loads no external resources.</p>
%s</body></html>"""%(
        score,_e(grade),_e(_scrub(manifest['package'])),_e(manifest['version_name']),
        _e(manifest['min_sdk']),_e(manifest['target_sdk']),
        len(manifest['permissions']),len(manifest['components']),len(urls),
        _e(_inventory_line(manifest)),bars,sev_options,cat_options,conf_options,rows,
        remediation,script)


def _inventory_line(manifest):
    parts=[]
    signing=manifest.get('signing')
    if signing is not None:
        parts.append('Signing: '+(', '.join(signing.get('schemes') or ['none detected'])))
    native=manifest.get('native_libraries')
    if native is not None:
        parts.append('Native libraries: %d (ABIs: %s)'%(
            len(native.get('libraries') or []),', '.join(native.get('abis') or ['none'])))
    if manifest.get('sdks'):
        parts.append('SDKs (presence only): '+', '.join(manifest['sdks']))
    risk=manifest.get('permission_risk')
    if risk:
        parts.append('Permission risk: %s (%d/100)'%(risk['level'],risk['score']))
    dex=manifest.get('dex_inventory')
    if dex and dex.get('files'):
        top=', '.join('%s %d'%(t['package'],t['classes'])
                      for t in dex.get('top_packages',[])[:5])
        parts.append('DEX classes: %d in %d package(s)%s'
                     %(dex['total_classes'],dex['distinct_packages'],
                       '; largest: '+top if top else ''))
    api=manifest.get('dex_api_refs')
    if api and api.get('files'):
        parts.append('DEX API references: %d sensitive (references, '
                     'not proof of execution)'
                     %api.get('sensitive_references',0))
    res=manifest.get('resources')
    if res and res.get('present') and res.get('parsed'):
        parts.append('resources.arsc strings: %d from %d pool(s)'
                     %(res['strings_extracted'],res['string_pools']))
    return ' · '.join(parts)

# --- SARIF 2.1.0 export ---------------------------------------------------
_SARIF_LEVEL={'critical':'error','high':'error','medium':'warning',
              'low':'note','info':'note'}
# GitHub code-scanning "security-severity" scale (0-10), as strings.
_SARIF_SEVERITY={'critical':'9.5','high':'7.5','medium':'5.0','low':'2.0','info':'0.0'}

def _rule_id(finding):
    slug=re.sub(r'[^a-z0-9]+','-',finding['name'].lower()).strip('-')
    return '%s/%s'%(finding.get('category') or finding.get('type') or 'finding',slug)

def to_sarif(manifest,findings,score,grade,urls,artifact='app.apk'):
    """SARIF 2.1.0 log for code-scanning ingestion (e.g. GitHub).

    One rule per distinct finding name, one result per finding. Messages
    reuse the already-redacted finding detail/fix, so no secret material
    is introduced here. Locations point at the APK-internal entry the
    finding came from (manifest, DEX, META-INF, ...), not a source file.
    """
    findings=_sorted(_safe(findings))
    rules={}; results=[]
    for x in findings:
        rid=_rule_id(x); cat=x.get('category') or x.get('type') or 'manifest'
        if rid not in rules:
            rules[rid]={'id':rid,
                'name':re.sub(r'[^A-Za-z0-9]','',x['name'].title()),
                'shortDescription':{'text':x['name']},
                'fullDescription':{'text':'%s (%s, severity %s)'%(x['name'],cat,x['severity'])},
                'help':{'text':x['fix']},
                'properties':{'category':cat,'severity':x['severity'],
                    'confidence':x['confidence'],
                    'security-severity':_SARIF_SEVERITY.get(x['severity'],'0.0'),
                    'tags':['security',cat]}}
        results.append({'ruleId':rid,
            'level':_SARIF_LEVEL.get(x['severity'],'note'),
            'message':{'text':'%s — %s Fix: %s Confidence: %s (%s) Verify: %s'
                       %(x['name'],x['detail'],x['fix'],x['confidence'],
                         x['confidence_reason'],x['verification'])},
            'locations':[{'physicalLocation':{'artifactLocation':
                {'uri':x.get('source') or artifact}}}],
            'properties':dict({'severity':x['severity'],'category':cat,
                               'confidence':x['confidence'],
                               'confidence_reason':x['confidence_reason'],
                               'verification':x['verification']},
                              **({'rule_id':x['rule_id']}
                                 if x.get('rule_id') else {}))})
    return json.dumps({
        '$schema':'https://json.schemastore.org/sarif-2.1.0.json',
        'version':'2.1.0',
        'runs':[{'tool':{'driver':{'name':'APK Auditor','version':__version__,
                    'informationUri':'https://github.com/mosab7x987/apk-auditor',
                    'rules':[rules[k] for k in sorted(rules)]}},
                 'results':results,
                 'properties':{'package':manifest.get('package'),
                               'score':score,'grade':grade,
                               'artifact':artifact}}]},
        indent=2)
