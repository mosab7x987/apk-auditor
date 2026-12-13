"""DEX/resource string scanning: secrets, endpoints, crypto misuse."""
import base64,binascii,re
from .fingerprint import fingerprint_sdks,scan_hardening_markers
from urllib.parse import urlsplit,urlunsplit

PATTERNS=[
 ('AWS access key','critical',r'AKIA[0-9A-Z]{16}'),
 ('AWS secret key','critical',r'(?i)aws(.{0,20})?(secret|private)[^A-Za-z0-9]{0,3}[A-Za-z0-9/+=]{40}'),
 ('Google API key','high',r'AIza[0-9A-Za-z\-_]{35}'),
 ('Firebase URL','medium',r'https://[a-z0-9\-]+\.firebaseio\.com'),
 ('Stripe live key','critical',r'sk_live_[0-9a-zA-Z]{16,}'),
 ('Stripe publishable key','low',r'pk_live_[0-9a-zA-Z]{16,}'),
 ('GitHub token','critical',r'gh[pousr]_[A-Za-z0-9]{30,}'),
 ('JWT','high',r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
 ('Private key block','critical',r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'),
 ('Slack webhook','high',r'https://hooks\.slack\.com/services/T[A-Za-z0-9/]+'),
 ('Discord webhook','high',r'https://discord(app)?\.com/api/webhooks/\d+/[\w\-]+'),
 ('SendGrid key','critical',r'SG\.[\w\-]{22}\.[\w\-]{43}'),
 ('Twilio key','high',r'SK[0-9a-f]{32}'),
 ('Mailgun key','high',r'key-[0-9a-z]{32}'),
 ('OpenAI key','critical',r'sk-(proj-)?[A-Za-z0-9]{32,}'),
 ('Telegram bot token','high',r'\b\d{8,10}:AA[\w\-]{32,}\b'),
 ('MongoDB URI','critical',r'mongodb(\+srv)?://[^:\s]+:[^@\s]+@'),
 ('SQL URI with password','critical',r'(mysql|postgres|postgresql)://[^:\s]+:[^@\s]+@'),
 ('Basic-auth URL','high',r'https?://[^/\s:]+:[^/\s@]+@'),
 ('Hardcoded password','high',r'(?i)(password|passwd|pwd)\s*[:=]\s*["\'][^"\']{4,}["\']'),
 ('Hardcoded API key','high',r'(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token)\s*[:=]\s*["\'][A-Za-z0-9\-_]{12,}["\']'),
 ('Bearer token','high',r'(?i)bearer\s+[A-Za-z0-9\-_\.]{20,}'),
 ('S3 bucket URL','medium',r'https?://[a-z0-9\-]+\.s3[.\-][a-z0-9\-]*\.amazonaws\.com'),
 ('Generic high-entropy secret','medium',r'(?i)(secret|token)\s*[:=]\s*["\'][A-Za-z0-9+/=]{24,}["\']'),
]
CRYPTO=[
 ('ECB mode','high',r'AES/ECB'),
 ('DES cipher','high',r'\bDES/(ECB|CBC)'),
 ('MD5 digest','medium',r'MessageDigest.*MD5|\"MD5\"'),
 ('SHA-1 digest','medium',r'\"SHA-?1\"'),
 ('Hardcoded IV','high',r'(?i)IvParameterSpec\s*\(\s*["\']'),
 ('Hardcoded crypto key','high',r'(?i)SecretKeySpec\s*\(\s*["\']'),
 ('Trust-all certificates','critical',r'X509TrustManager|checkServerTrusted'),
 ('Hostname verifier bypass','high',r'ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier'),
 ('WebView JS interface','medium',r'addJavascriptInterface'),
 ('WebView JS enabled','low',r'setJavaScriptEnabled'),
 ('Runtime exec','medium',r'Runtime\.exec|ProcessBuilder'),
 ('Insecure random','medium',r'java\.util\.Random|Math\.random'),
]
URL_RE=re.compile(r'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+')

def redact(s):
    s=str(s)
    return s[:6]+'****(len=%d)'%len(s) if len(s)>6 else '****'

_SENSITIVE={'token','key','password','passwd','pwd','secret','auth','credential',
            'credentials','session','signature','sig','apikey','authorization'}
def _sensitive_param(name):
    parts=[p for p in re.split(r'[^a-z0-9]+',name.lower()) if p]
    joined=''.join(parts)
    return (any(p in _SENSITIVE for p in parts)
            or any(s in joined for s in ('token','password','passwd','secret','credential','apikey')))

def redact_url(url):
    """Mask credentials/secrets in a URL before it is stored in a report.

    Hides the basic-auth password, values of sensitive query/fragment
    parameters (token/key/password/secret/auth/...), and secret webhook
    path segments (Slack/Discord/generic .../webhooks/<secret>).
    """
    try: p=urlsplit(str(url))
    except ValueError: return str(url)
    netloc=p.netloc
    if '@' in netloc:
        userinfo,host=netloc.rsplit('@',1)
        if ':' in userinfo: userinfo=userinfo.split(':',1)[0]+':****'
        netloc=userinfo+'@'+host
    segs=p.path.split('/')
    for i,seg in enumerate(segs):
        low=seg.lower()
        if low in ('webhook','webhooks') or (low=='services' and p.hostname=='hooks.slack.com'):
            segs=segs[:i+1]+['****' if s else s for s in segs[i+1:]]
            break
    def mask_qs(qs):
        out=[]
        for pair in qs.split('&'):
            if '=' in pair:
                k=pair.split('=',1)[0]
                if _sensitive_param(k): pair=k+'=****'
            out.append(pair)
        return '&'.join(out)
    query=mask_qs(p.query) if p.query else p.query
    fragment=mask_qs(p.fragment) if '=' in p.fragment else p.fragment
    return urlunsplit((p.scheme,netloc,'/'.join(segs),query,fragment))


# --- Fixed key / IV material in DEX strings (heuristic) -------------------
# DEX string pools hold literals and identifiers as separate strings, so
# source-level syntax (SecretKeySpec("...")) rarely survives compilation.
# What can be seen honestly is: (a) a label that names key/IV material
# next to a literal of a plausible key/IV length, and (b) a small set of
# well-known constant IV/key strings. This cannot prove the value reaches
# a cipher (no data-flow analysis), and split/encoded/obfuscated material
# evades it. Unlabelled hex/base64 is deliberately NOT flagged: hashes,
# ids and test vectors look identical and would flood the report.
_KNOWN_CONSTANTS={
 '0123456789abcdef','1234567890abcdef','abcdef0123456789','fedcba9876543210',
 '0000000000000000','1111111111111111','0123456789abcde','initializationvector',
 'mysecretkey12345','secretkey1234567','1234567890123456','abcdefghijklmnop'}
_PLACEHOLDER=re.compile(r'(?i)example|placeholder|changeme|your[_\-]|xxx|test|demo|sample|insert|replace|todo|\.\.\.')
_KEY_LABEL=r'(?:aes|des|secret|encryption|encrypt|cipher|private|master|hmac)?[_\-]?(?:key|secret)'
_IV_LABEL=r'(?:aes|cipher)?[_\-]?(?:iv|initialization[_\-]?vector|init[_\-]?vector)'
_LITERAL=r'["\']?([A-Za-z0-9+/=_\-]{8,88})["\']?'

def _plausible_material(val,kind):
    """True if val's length/encoding fits a key (16/24/32B) or IV (8/16B)."""
    if _PLACEHOLDER.search(val): return False
    sizes=(16,24,32) if kind=='key' else (8,16)
    if re.fullmatch(r'[0-9a-fA-F]+',val) and len(val)%2==0:
        return len(val)//2 in sizes
    if len(val) in sizes and re.fullmatch(r'[\x21-\x7e]+',val):
        return True
    try:  # base64 that decodes to exactly a key/IV size
        return len(base64.b64decode(val,validate=True)) in sizes and len(val)>=12
    except (binascii.Error,ValueError):
        return False

def scan_fixed_material(text,source):
    """Heuristic fixed key/IV findings; evidence is always redacted."""
    findings=[]; seen=set()
    def add(name,sev,val):
        key=redact(val)  # one finding per value, labelled match wins
        if key in seen: return
        seen.add(key)
        findings.append({'type':'crypto','severity':sev,'name':name,
            'source':source,'evidence':redact(val)})
    for kind,label in (('key',_KEY_LABEL),('iv',_IV_LABEL)):
        pat=(r'(?i)\b%s(?:[_\-]?(?:bytes|value|material))?["\']?\s*[:=]\s*%s'
             %(label,_LITERAL))
        for m in re.finditer(pat,text):
            if _plausible_material(m.group(1),kind):
                add('Hardcoded %s material (heuristic)'%('key' if kind=='key' else 'IV'),
                    'high' if kind=='key' else 'medium',m.group(1))
    # Known constant strings standing alone in the string pool. Boundaries
    # are non-alphanumeric so longer strings merely containing them pass.
    for const in _KNOWN_CONSTANTS:
        if re.search(r'(?<![A-Za-z0-9])%s(?![A-Za-z0-9])'%re.escape(const),text):
            add('Known constant key/IV string (heuristic)','medium',const)
    return findings

def scan_bytes(data,source):
    text=data.decode('latin-1','ignore')
    findings=[]; seen=set()
    for name,sev,pat in PATTERNS:
        for m in re.finditer(pat,text):
            val=m.group(0)
            key=redact(val)  # one finding per value, labelled match wins
            if key in seen: continue
            seen.add(key)
            findings.append({'type':'secret','name':name,'severity':sev,'source':source,'evidence':redact(val)})
    for name,sev,pat in CRYPTO:
        if re.search(pat,text):
            findings.append({'type':'crypto','name':name,'severity':sev,'source':source,'evidence':name})
    findings+=scan_fixed_material(text,source)
    findings+=fingerprint_sdks(text,source)
    findings+=scan_hardening_markers(text,source)
    urls=sorted(set(redact_url(u) for u in URL_RE.findall(text)))
    urls=[u for u in urls if 'schemas.android.com' not in u and 'www.w3.org' not in u][:200]
    return findings,urls
