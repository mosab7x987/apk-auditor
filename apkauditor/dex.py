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

# Obvious placeholder values in labelled-secret patterns
# (api_key="your_api_key_here", password="example-...") are
# documentation, not credentials; flagging them was a measured
# false positive (see BENCHMARKS.md). Deliberately narrower than
# _PLACEHOLDER: "test"/"demo" values can be real weak credentials,
# so they are still reported.
_PLACEHOLDER_VALUE=re.compile(
    r'(?i)your[_\-]|example|placeholder|changeme|insert[_\-]|'
    r'replace[_\-]|todo|xxx+|<[^>]+>|\.\.\.')
_LABELLED={'Hardcoded password','Hardcoded API key',
           'Generic high-entropy secret','Bearer token'}

def _is_placeholder_match(name,val):
    if name not in _LABELLED: return False
    quoted=re.search(r'["\']([^"\']*)["\']',val)
    value=quoted.group(1) if quoted else val.split(None,1)[-1]
    return bool(_PLACEHOLDER_VALUE.search(value))

def scan_text(text,source):
    """Scan already-decoded text (e.g. resources.arsc string pools)."""
    findings=[]; seen=set()
    for name,sev,pat in PATTERNS:
        for m in re.finditer(pat,text):
            val=m.group(0)
            if _is_placeholder_match(name,val): continue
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

def parse_dex_inventory(data,source='classes.dex',max_strings=None):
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
    string_cap=MAX_DEX_STRINGS if max_strings is None else max(0,int(max_strings))
    for label,count,off,item,cap in (
            ('string_ids',string_size,string_off,4,string_cap),
            ('type_ids',type_size,type_off,4,string_cap),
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

def build_dex(class_descriptors,extra_strings=(),method_refs=()):
    """Build a minimal synthetic DEX (demo/tests).

    Real header/string_ids/type_ids/method_ids/class_defs structure
    with the given defined classes, extra string-pool literals and
    method references ((class descriptor, method name) pairs); no
    method code, checksum/signature zeroed. Enough for the inventory
    and method-reference parsers and the string scanner, not a
    runnable DEX.
    """
    descriptors=sorted(set(class_descriptors))
    refs=sorted(set(method_refs))
    # type_ids covers defined classes plus every referenced class.
    types=sorted(set(descriptors)|{cls for cls,_name in refs})
    strings=sorted(set(types)|set(extra_strings)|{name for _cls,name in refs})
    s_index={s:i for i,s in enumerate(strings)}
    t_index={t:i for i,t in enumerate(types)}
    header=_DEX_HEADER_SIZE
    string_ids_off=header
    type_ids_off=string_ids_off+4*len(strings)
    method_ids_off=type_ids_off+4*len(types)
    class_defs_off=method_ids_off+8*len(refs)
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
    _struct.pack_into('<II',out,64,len(types),type_ids_off)
    _struct.pack_into('<II',out,88,len(refs),method_ids_off)
    _struct.pack_into('<II',out,96,len(descriptors),class_defs_off)
    _struct.pack_into('<II',out,104,len(blob),data_off)
    for i,off in enumerate(string_offsets):
        _struct.pack_into('<I',out,string_ids_off+i*4,off)
    for i,t in enumerate(types):
        _struct.pack_into('<I',out,type_ids_off+i*4,s_index[t])
    for i,(cls,name) in enumerate(refs):
        # method_id: class_idx(u16), proto_idx(u16, unused here), name_idx(u32)
        _struct.pack_into('<HHI',out,method_ids_off+i*8,
                          t_index[cls],0,s_index[name])
    for i,d in enumerate(descriptors):
        # class_def: class_idx, access_flags(public), superclass NO_INDEX,
        # interfaces/source/annotations/class_data/static_values = 0/NO_INDEX
        _struct.pack_into('<IIIIIIII',out,class_defs_off+i*32,
                          t_index[d],0x1,_NO_INDEX,0,_NO_INDEX,0,0,0)
    out[data_off:]=blob
    return bytes(out)

# --- DEX sensitive API references (method_ids / type_ids) ------------------
# Structural parse of the method_ids table (class_idx -> type_ids ->
# descriptor, name_idx -> string_ids) plus type_ids presence for a few
# type-only signals. A table entry proves the DEX *references* the API
# (some class in this DEX names it); it does NOT prove the call is
# reachable or executed at runtime, and argument values (e.g. the
# algorithm string passed to Cipher.getInstance) are not in these
# tables, so algorithm-dependent rules are reported as info or not at
# all. Reflection, native code and dynamically loaded DEX files can
# use these APIs without any entry here. Counts/offsets are validated
# against the file size and capped exactly like the inventory parser,
# so a hostile header degrades to {'valid': False, ...}.
MAX_DEX_METHODS=500_000
MAX_DEX_TYPES_SCANNED=500_000

# (category, severity, finding name, class descriptors, method names
#  or None for a type-presence signal, why it matters, fix)
_API_RULES=[
 ('code-execution','medium','Command execution API reference',
  {'Ljava/lang/Runtime;','Ljava/lang/ProcessBuilder;'},
  {'exec','start'},
  'the app can spawn OS processes; dangerous if any argument is attacker-controlled',
  'Avoid shelling out; if unavoidable, use fixed argument arrays, never a shell string built from input.'),
 ('dynamic-loading','medium','Dynamic code loading API reference',
  {'Ldalvik/system/DexClassLoader;','Ldalvik/system/PathClassLoader;',
   'Ldalvik/system/InMemoryDexClassLoader;','Ldalvik/system/BaseDexClassLoader;'},
  {'<init>','loadClass'},
  'code can be loaded at runtime, bypassing static review of the shipped DEX',
  'Load only code you ship and verify (signature/hash) before loading; never load from writable or remote locations.'),
 ('dynamic-loading','low','Reflection invocation API reference',
  {'Ljava/lang/reflect/Method;','Ljava/lang/Class;'},
  {'invoke','forName'},
  'reflection can reach APIs that static references do not show',
  'Prefer direct calls; if reflection is required, allow-list the classes/methods it may reach.'),
 ('crypto','high','Weak DES key spec reference',
  {'Ljavax/crypto/spec/DESKeySpec;','Ljavax/crypto/spec/DESedeKeySpec;'},
  None,
  'DES/3DES key material types are referenced; DES is brute-forceable and 3DES is deprecated',
  'Migrate to AES-GCM with a Keystore-backed key.'),
 ('crypto','info','Cipher API reference (algorithm not visible)',
  {'Ljavax/crypto/Cipher;'}, {'getInstance'},
  'a cipher is obtained somewhere, but the transformation string is an argument and is not in the method table, so its strength cannot be judged here',
  'Confirm the transformation is AES/GCM (not ECB/DES) in source; see the string scan for literal transformations.'),
 ('crypto','info','MessageDigest API reference (algorithm not visible)',
  {'Ljava/security/MessageDigest;'}, {'getInstance'},
  'a digest is obtained somewhere, but the algorithm string is an argument and is not in the method table',
  'Confirm SHA-256+ in source; MD5/SHA-1 literals are flagged by the string scan.'),
 ('crypto','medium','Custom TrustManager type reference',
  {'Ljavax/net/ssl/X509TrustManager;'}, None,
  'a custom X509TrustManager is referenced; a permissive implementation disables TLS certificate verification',
  'Use the platform trust manager; if customising, fail closed and never accept all certificates.'),
 ('crypto','low','Insecure Random type reference',
  {'Ljava/util/Random;'}, None,
  'java.util.Random is predictable and must not generate keys, tokens or IVs',
  'Use SecureRandom for anything security-sensitive.'),
 ('webview','medium','WebView JavaScript bridge API reference',
  {'Landroid/webkit/WebView;'}, {'addJavascriptInterface'},
  'Java objects are exposed to JavaScript in loaded pages; untrusted content can call them',
  'Expose the smallest possible interface, only to first-party content, and validate every call.'),
 ('webview','low','WebView JavaScript enabled API reference',
  {'Landroid/webkit/WebView;'}, {'setJavaScriptEnabled'},
  'JavaScript execution is toggled on a WebView',
  'Disable JavaScript unless the content requires it.'),
 ('webview','low','WebView file-access API reference',
  {'Landroid/webkit/WebView;'},
  {'setAllowFileAccess','setAllowFileAccessFromFileURLs',
   'setAllowUniversalAccessFromFileURLs'},
  'file access from WebView content can expose local files to web content',
  'Keep file access off unless required, and never combine it with untrusted content.'),
 ('privacy','medium','Device identifier API reference',
  {'Landroid/telephony/TelephonyManager;','Landroid/os/Build;',
   'Ljava/net/NetworkInterface;','Landroid/bluetooth/BluetoothAdapter;'},
  {'getDeviceId','getImei','getMeid','getSubscriberId','getSimSerialNumber',
   'getSerial','getHardwareAddress','getAddress'},
  'hardware/subscriber identifiers (IMEI, IMSI, serial, MAC) are persistent and privacy-sensitive',
  'Use resettable, scoped identifiers (e.g. Android ID / advertising ID with consent) instead of hardware IDs.'),
 ('privacy','low','Settings.Secure lookup API reference',
  {'Landroid/provider/Settings$Secure;'}, {'getString'},
  'Settings.Secure values are read; this is how ANDROID_ID is obtained, but the key argument is not in the method table',
  'Confirm which setting is read and that a persistent identifier is really needed.'),
 ('privacy','medium','Location API reference',
  {'Landroid/location/LocationManager;'},
  {'getLastKnownLocation','requestLocationUpdates'},
  'device location is accessed',
  'Request location only with a clear purpose, coarse accuracy where possible, and runtime permission.'),
]
_API_BY_CLASS={}
for _rule in _API_RULES:
    for _cls in _rule[3]:
        _API_BY_CLASS.setdefault(_cls,[]).append(_rule)

def _dex_tables(data):
    """Validate the DEX header; return table (size, offset) pairs or a reason."""
    if len(data)<_DEX_HEADER_SIZE or data[:4]!=b'dex\n' or data[7]!=0:
        return None,'not a DEX file (bad magic)'
    try:
        file_size,header_size,endian=_struct.unpack_from('<III',data,32)
        tables={}
        for label,off in (('string_ids',56),('type_ids',64),('proto_ids',72),
                          ('field_ids',80),('method_ids',88),('class_defs',96)):
            tables[label]=_struct.unpack_from('<II',data,off)
    except _struct.error:
        return None,'truncated DEX header'
    if endian==0x78563412:
        return None,'reverse-endian DEX not supported'
    if endian!=0x12345678:
        return None,'bad DEX endian tag'
    if header_size<_DEX_HEADER_SIZE:
        return None,'bad DEX header size %d'%header_size
    if file_size>len(data):
        return None,('DEX declares %d bytes, file has %d (truncated)'
                     %(file_size,len(data)))
    return tables,None

def _table_bounds(data,tables,label,item,cap):
    count,off=tables[label]
    if count>cap:
        return '%s count %d exceeds cap %d'%(label,count,cap)
    if count and (off<_DEX_HEADER_SIZE or off+count*item>len(data)):
        return '%s table [%d,+%d) out of bounds'%(label,off,count*item)
    return None

def parse_dex_method_refs(data,source='classes.dex',max_strings=None):
    """Sensitive API references from method_ids/type_ids. Never raises.

    Returns counts plus aggregated ``references`` (one per matched
    rule, with example signatures) and ready-made ``findings`` in the
    dex-finding shape audit() consumes. References are evidence the
    API is named by this DEX, not proof it runs (see module comment).
    """
    def bad(reason):
        return {'source':source,'valid':False,'reason':reason,'method_ids':0,
                'types':0,'skipped':0,'truncated':False,
                'references':[],'findings':[]}
    tables,reason=_dex_tables(data)
    if tables is None: return bad(reason)
    string_cap=MAX_DEX_STRINGS if max_strings is None else max(0,int(max_strings))
    for label,item,cap in (('string_ids',4,string_cap),
                           ('type_ids',4,string_cap),
                           ('method_ids',8,MAX_DEX_METHODS)):
        reason=_table_bounds(data,tables,label,item,cap)
        if reason: return bad(reason)
    string_size,string_off=tables['string_ids']
    type_size,type_off=tables['type_ids']
    method_size,method_off=tables['method_ids']
    string_cache={}; type_cache={}
    def string_at(idx):
        if idx not in string_cache:
            if idx>=string_size: string_cache[idx]=None
            else:
                off=_struct.unpack_from('<I',data,string_off+idx*4)[0]
                string_cache[idx]=_dex_string(data,off)
        return string_cache[idx]
    def type_at(idx):
        if idx not in type_cache:
            if idx>=type_size: type_cache[idx]=None
            else:
                descriptor_idx=_struct.unpack_from(
                    '<I',data,type_off+idx*4)[0]
                type_cache[idx]=string_at(descriptor_idx)
        return type_cache[idx]
    matched={}  # rule name -> aggregate
    def record(rule,signature,kind):
        agg=matched.setdefault(rule[2],{'rule':rule,'count':0,
                                        'signatures':[],'kinds':set()})
        agg['count']+=1; agg['kinds'].add(kind)
        if signature not in agg['signatures'] and len(agg['signatures'])<3:
            agg['signatures'].append(signature)
    skipped=0
    for i in range(method_size):
        try:
            class_idx,_proto_idx,name_idx=_struct.unpack_from(
                '<HHI',data,method_off+i*8)
        except _struct.error:
            skipped+=1; continue
        descriptor=type_at(class_idx); name=string_at(name_idx)
        if not descriptor or not name:
            skipped+=1; continue
        for rule in _API_BY_CLASS.get(descriptor,()):
            if rule[4] is not None and name in rule[4]:
                record(rule,'%s->%s'%(descriptor,name),'method')
    truncated=type_size>MAX_DEX_TYPES_SCANNED
    for i in range(min(type_size,MAX_DEX_TYPES_SCANNED)):
        descriptor=type_at(i)
        if not descriptor: continue
        for rule in _API_BY_CLASS.get(descriptor,()):
            if rule[4] is None:
                record(rule,descriptor,'type')
    references=[]; findings=[]
    for name in sorted(matched):
        agg=matched[name]; rule=agg['rule']
        cat,sev,_n,_classes,_methods,why,fix=rule
        sigs=', '.join(agg['signatures'])
        kind=('method/type table reference' if agg['kinds']=={'method','type'}
              else 'method reference' if agg['kinds']=={'method'}
              else 'type reference')
        detail=('%s (%s in %s, %d reference(s)): %s. A table entry shows '
                'the API is referenced by this DEX, not that it is '
                'reachable or executed at runtime.'
                %(sigs,kind,source,agg['count'],why))
        references.append({'name':name,'category':cat,'severity':sev,
                           'source':source,'count':agg['count'],
                           'signatures':agg['signatures'],
                           'kinds':sorted(agg['kinds'])})
        findings.append({'type':'dex-api','category':cat,'name':name,
                         'severity':sev,'source':source,
                         'evidence':agg['signatures'][0],
                         'detail':detail,'fix':fix})
    return {'source':source,'valid':True,'method_ids':method_size,
            'types':type_size,'skipped':skipped,'truncated':truncated,
            'references':references,'findings':findings}

def summarise_dex_api_refs(results):
    """Aggregate parse_dex_method_refs results into a report-safe dict."""
    files=[]; references=[]; malformed=[]; total_methods=0
    for res in results:
        if res.get('valid'):
            files.append({'name':res['source'],
                          'method_ids':res['method_ids'],
                          'types':res['types'],
                          'skipped_method_ids':res.get('skipped',0),
                          'types_truncated':bool(res.get('truncated'))})
            total_methods+=res['method_ids']
            references+=res['references']
        else:
            malformed.append({'name':res['source'],
                              'reason':res.get('reason') or 'unparseable'})
    by_category={}
    for ref in references:
        by_category[ref['category']]=by_category.get(ref['category'],0)+ref['count']
    return {'files':files,'total_method_ids':total_methods,
            'sensitive_references':sum(r['count'] for r in references),
            'by_category':by_category,'references':references,
            'malformed':malformed,
            'disclaimer':'Method/type table references show an API is '
                         'named by the DEX, not that it is reachable '
                         'or executed at runtime; arguments (e.g. '
                         'cipher/digest algorithm strings) are not in '
                         'these tables.'}
