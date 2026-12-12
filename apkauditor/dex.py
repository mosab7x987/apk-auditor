"""DEX/resource string scanning: secrets, endpoints, crypto misuse."""
import math,re
from collections import Counter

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

def _entropy(s):
    if not s: return 0
    c=Counter(s); n=len(s)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def scan_bytes(data,source):
    text=data.decode('latin-1','ignore')
    findings=[]; seen=set()
    for name,sev,pat in PATTERNS:
        for m in re.finditer(pat,text):
            val=m.group(0)
            if 'FAKE' in val or 'EXAMPLE' in val.upper() and name!='AWS access key': pass
            key=(name,redact(val))
            if key in seen: continue
            seen.add(key)
            findings.append({'type':'secret','name':name,'severity':sev,'source':source,'evidence':redact(val)})
    for name,sev,pat in CRYPTO:
        if re.search(pat,text):
            findings.append({'type':'crypto','name':name,'severity':sev,'source':source,'evidence':name})
    urls=sorted(set(URL_RE.findall(text)))
    urls=[u for u in urls if 'schemas.android.com' not in u and 'www.w3.org' not in u][:200]
    return findings,urls
