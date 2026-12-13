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
    return scan_text(data.decode('latin-1','ignore'),source)

def scan_text(text,source):
    """Scan already-decoded text (e.g. resources.arsc string pools)."""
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


# --- DEX class inventory ---------------------------------------------------
# Structural parse only: header, string_ids, type_ids and class_defs.
# That yields the defined-class list and package distribution without
# touching method code (no disassembly, no data flow). All counts and
# offsets are validated against the actual file size before use, and
# descriptor strings are length-capped, so a hostile header degrades
# to {'valid': False, 'reason': ...} instead of a crash/allocation.
import struct as _struct
from collections import Counter as _Counter

MAX_DEX_CLASSES=500_000
MAX_DEX_STRINGS=2_000_000
MAX_DESCRIPTOR_CHARS=4096
_DEX_HEADER_SIZE=112
_NO_INDEX=0xffffffff

def _dex_string(data,off):
    """Read one DEX string_data_item (uleb128 length + MUTF-8 + NUL).

    Returns the decoded string or None if the offset/length is invalid.
    MUTF-8 is decoded as UTF-8 with replacement: close enough for type
    descriptors, which are ASCII in practice.
    """
    if off<0 or off>=len(data): return None
    pos=off; length=0; shift=0
    for _ in range(5):  # uleb128 is at most 5 bytes in DEX
        if pos>=len(data): return None
        byte=data[pos]; pos+=1
        length|=(byte&0x7f)<<shift; shift+=7
        if not byte&0x80: break
    else:
        return None
    if length>MAX_DESCRIPTOR_CHARS*2: return None
    end=data.find(b'\x00',pos,min(len(data),pos+MAX_DESCRIPTOR_CHARS*3+8))
    if end<0: return None
    return data[pos:end].decode('utf-8','replace')[:MAX_DESCRIPTOR_CHARS]

def _package_of(descriptor):
    """'Lcom/example/Foo;' -> 'com.example'; arrays/primitives handled."""
    d=descriptor
    while d.startswith('['): d=d[1:]
    if len(d)>=3 and d[0]=='L' and d.endswith(';'):
        inner=d[1:-1]
        return inner.rsplit('/',1)[0].replace('/','.') if '/' in inner else '(default)'
    return '(primitive)'

def parse_dex_inventory(data,source='classes.dex'):
    """Inventory defined classes in one DEX file. Never raises.

    On success: counts (strings/types/classes), the class descriptor
    list (``class_names`` -- callers strip it before reporting), a
    per-package Counter, and how many class_defs were skipped as
    malformed. On failure: {'valid': False, 'reason': ...}.
    """
    def bad(reason):
        return {'source':source,'valid':False,'reason':reason,'classes':0,
                'class_names':[],'packages':_Counter(),'skipped':0}
    if len(data)<_DEX_HEADER_SIZE or data[:4]!=b'dex\n' or data[7]!=0:
        return bad('not a DEX file (bad magic)')
    version=data[4:7].decode('ascii','replace')
    try:
        file_size,header_size,endian=_struct.unpack_from('<III',data,32)
        # header layout: magic(8) checksum(4) signature(20) file_size(4)
        # header_size(4) endian_tag(4) link_size/off(8) map_off(4)
        # string_ids size/off, type_ids, proto_ids, field_ids,
        # method_ids, class_defs, data -- each size/off pair from 56.
        string_size,string_off=_struct.unpack_from('<II',data,56)
        type_size,type_off=_struct.unpack_from('<II',data,64)
        class_size,class_off=_struct.unpack_from('<II',data,96)
    except _struct.error:
        return bad('truncated DEX header')
    if endian==0x78563412:
        return bad('reverse-endian DEX not supported')
    if endian!=0x12345678:
        return bad('bad DEX endian tag')
    if header_size<_DEX_HEADER_SIZE:
        return bad('bad DEX header size %d'%header_size)
    if file_size>len(data):
        return bad('DEX declares %d bytes, file has %d (truncated)'
                   %(file_size,len(data)))
    for label,count,off,item,cap in (
            ('string_ids',string_size,string_off,4,MAX_DEX_STRINGS),
            ('type_ids',type_size,type_off,4,MAX_DEX_STRINGS),
            ('class_defs',class_size,class_off,32,MAX_DEX_CLASSES)):
        if count>cap:
            return bad('%s count %d exceeds cap %d'%(label,count,cap))
        if count and (off<_DEX_HEADER_SIZE or off+count*item>len(data)):
            return bad('%s table [%d,+%d) out of bounds'%(label,off,count*item))
    names=[]; packages=_Counter(); skipped=0
    for i in range(class_size):
        try:
            class_idx=_struct.unpack_from('<I',data,class_off+i*32)[0]
            if class_idx>=type_size: raise ValueError('class_idx')
            descriptor_idx=_struct.unpack_from(
                '<I',data,type_off+class_idx*4)[0]
            if descriptor_idx>=string_size: raise ValueError('descriptor_idx')
            data_off=_struct.unpack_from(
                '<I',data,string_off+descriptor_idx*4)[0]
        except (_struct.error,ValueError):
            skipped+=1; continue
        descriptor=_dex_string(data,data_off)
        if not descriptor:
            skipped+=1; continue
        names.append(descriptor)
        packages[_package_of(descriptor)]+=1
    return {'source':source,'valid':True,'version':version,
            'strings':string_size,'types':type_size,
            'classes':len(names),'class_defs':class_size,
            'skipped':skipped,'class_names':names,'packages':packages}

def summarise_dex(inventories):
    """Aggregate parse_dex_inventory results into a report-safe dict.

    Class names are dropped; only counts and the largest packages
    (top 10, ties broken by name) survive. Package names are as
    packaged -- obfuscated apps show obfuscated packages, which is
    itself a useful signal but not interpreted further here.
    """
    files=[]; total=0; packages=_Counter(); unique=set(); malformed=[]
    for inv in inventories:
        if inv.get('valid'):
            files.append({'name':inv['source'],'classes':inv['classes'],
                          'strings':inv.get('strings'),'types':inv.get('types'),
                          'version':inv.get('version'),
                          'skipped_class_defs':inv.get('skipped',0)})
            total+=inv['classes']
            packages.update(inv.get('packages') or {})
            unique.update(inv.get('class_names') or [])
        else:
            malformed.append({'name':inv['source'],
                              'reason':inv.get('reason') or 'unparseable'})
    top=sorted(packages.items(),key=lambda kv:(-kv[1],kv[0]))[:10]
    return {'files':files,'total_classes':total,
            'unique_classes':len(unique),
            'distinct_packages':len(packages),
            'top_packages':[{'package':p,'classes':n} for p,n in top],
            'malformed':malformed}

def _uleb128(n):
    out=b''
    while True:
        byte=n&0x7f; n>>=7
        if n: out+=bytes([byte|0x80])
        else: return out+bytes([byte])

def build_dex(class_descriptors,extra_strings=()):
    """Build a minimal synthetic DEX (demo/tests).

    Real header/string_ids/type_ids/class_defs structure with the
    given defined classes and extra string-pool literals; no method
    code, checksum/signature zeroed. Enough for the inventory parser
    and the string scanner, not a runnable DEX.
    """
    descriptors=sorted(set(class_descriptors))
    strings=sorted(set(descriptors)|set(extra_strings))
    s_index={s:i for i,s in enumerate(strings)}
    header=_DEX_HEADER_SIZE
    string_ids_off=header
    type_ids_off=string_ids_off+4*len(strings)
    class_defs_off=type_ids_off+4*len(descriptors)
    data_off=class_defs_off+32*len(descriptors)
    blob=b''; string_offsets=[]
    for s in strings:
        string_offsets.append(data_off+len(blob))
        blob+=_uleb128(len(s))+s.encode('utf-8')+b'\x00'
    total=data_off+len(blob)
    out=bytearray(total)
    out[0:8]=b'dex\n035\x00'
    _struct.pack_into('<III',out,32,total,header,0x12345678)
    _struct.pack_into('<II',out,56,len(strings),string_ids_off)
    _struct.pack_into('<II',out,64,len(descriptors),type_ids_off)
    _struct.pack_into('<II',out,96,len(descriptors),class_defs_off)
    _struct.pack_into('<II',out,104,len(blob),data_off)
    for i,off in enumerate(string_offsets):
        _struct.pack_into('<I',out,string_ids_off+i*4,off)
    for i,d in enumerate(descriptors):
        _struct.pack_into('<I',out,type_ids_off+i*4,s_index[d])
        # class_def: class_idx, access_flags(public), superclass NO_INDEX,
        # interfaces/source/annotations/class_data/static_values = 0/NO_INDEX
        _struct.pack_into('<IIIIIIII',out,class_defs_off+i*32,
                          i,0x1,_NO_INDEX,0,_NO_INDEX,0,0,0)
    out[data_off:]=blob
    return bytes(out)
