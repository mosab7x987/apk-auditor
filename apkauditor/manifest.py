"""Minimal Android binary XML (AXML) parser for AndroidManifest.xml."""
import struct

def _u16(b,o): return struct.unpack_from('<H',b,o)[0]
def _u32(b,o): return struct.unpack_from('<I',b,o)[0]

def _read_utf8_len(b,o):
    n=b[o]; o+=1
    if n & 0x80: n=((n&0x7f)<<8)|b[o]; o+=1
    return n,o

def _parse_string_pool(b,off):
    header=_u16(b,off+2); size=_u32(b,off+4); count=_u32(b,off+8)
    flags=_u32(b,off+16); start=_u32(b,off+20); utf8=bool(flags&0x100)
    strings=[]
    for i in range(count):
        so=off+start+_u32(b,off+header+i*4)
        try:
            if utf8:
                _,p=_read_utf8_len(b,so); blen,p=_read_utf8_len(b,p)
                strings.append(b[p:p+blen].decode('utf-8','replace'))
            else:
                ln=_u16(b,so); p=so+2
                if ln & 0x8000: ln=((ln&0x7fff)<<16)|_u16(b,p); p+=2
                strings.append(b[p:p+ln*2].decode('utf-16-le','replace'))
        except Exception:
            strings.append('')
    return strings,size

def _parse_elements(data):
    """Return [(element_name, {attr: value}, depth)] for AXML or text XML.

    Depth preserves parent/child structure (e.g. intent-filter inside an
    activity, data/action/category inside the filter), which a flat list
    cannot express.
    """
    try:
        return _parse_axml_elements(data)
    except Exception:
        import xml.etree.ElementTree as ET
        try:
            root=ET.fromstring(data)
        except ET.ParseError as exc:
            raise ValueError('not parseable as AXML or XML: %s'%exc)
        elements=[]
        def walk(el,depth):
            attrs={k.split('}')[-1]:v for k,v in el.attrib.items()}
            if el.text and el.text.strip(): attrs['_text']=el.text.strip()
            elements.append((el.tag.split('}')[-1],attrs,depth))
            for child in el: walk(child,depth+1)
        walk(root,0)
        return elements

def _parse_axml_elements(data):
    if len(data)<8 or _u16(data,0)!=0x0003:
        raise ValueError('not binary AXML')
    strings=[]; elements=[]; off=8; depth=0
    while off+8<=len(data):
        ctype=_u16(data,off); size=_u32(data,off+4)
        if size<8: break
        if ctype==0x0001:
            strings,_=_parse_string_pool(data,off)
        elif ctype==0x0102:  # start element
            name_i=_u32(data,off+20)
            attr_start=_u16(data,off+24); attr_size=_u16(data,off+26); attr_count=_u16(data,off+28)
            attrs={}
            base=off+16+attr_start
            for i in range(attr_count):
                a=base+i*attr_size
                an_i=_u32(data,a+4); raw=_u32(data,a+8)
                dtype=data[a+15]; dval=_u32(data,a+16)
                an=strings[an_i] if an_i<len(strings) else str(an_i)
                if dtype==0x03: val=strings[dval] if dval<len(strings) else ''
                elif dtype==0x12: val=bool(dval)
                elif dtype in (0x10,0x11): val=struct.unpack('<i',struct.pack('<I',dval))[0]
                elif raw!=0xffffffff and raw<len(strings): val=strings[raw]
                else: val=dval
                attrs[an]=val
            elements.append((strings[name_i] if name_i<len(strings) else str(name_i),attrs,depth))
            depth+=1
        elif ctype==0x0103:  # end element
            depth=max(0,depth-1)
        elif ctype==0x0104:  # CDATA text chunk: string ref at off+16
            ti=_u32(data,off+16)
            if ti<len(strings) and strings[ti].strip() and elements:
                elements[-1][1]['_text']=strings[ti].strip()
        off+=size
    return elements

def parse_axml(data):
    """Return list of (element_name, {attr_name: value}) or raise ValueError."""
    return [(name,attrs) for name,attrs,_ in _parse_axml_elements(data)]

def _bool(v):
    """True/False for bool or 'true'/'false' text, else None (absent/unknown)."""
    if isinstance(v,bool): return v
    if v is None: return None
    s=str(v).strip().lower()
    return True if s=='true' else False if s=='false' else None

def _int(v):
    try: return int(v)
    except (TypeError,ValueError): return None

def parse_manifest(data):
    """Extract security-relevant manifest facts. Falls back to text XML.

    Beyond the raw attributes this records intent-filters (actions,
    categories, data schemes/hosts) per component, browsable deep links,
    custom <permission> definitions, and the networkSecurityConfig
    reference. ``exported`` is inferred only where Android defines a
    default: a component with an intent-filter and no android:exported
    is exported when targetSdk < 31 (from API 31 the attribute is
    mandatory, so its absence there is left as unknown/None, not guessed).
    """
    elements=_parse_elements(data)
    if not any(name=='manifest' for name,_attrs,_depth in elements):
        # A truncated/garbage binary manifest parses to zero elements;
        # auditing that as an empty app would fabricate a clean-ish
        # report, so reject it instead.
        raise ValueError('AndroidManifest.xml has no <manifest> element '
                         '(corrupt or truncated?)')
    info={'package':None,'version_name':None,'version_code':None,'min_sdk':None,
          'target_sdk':None,'permissions':[],'components':[],'debuggable':False,
          'test_only':False,'allow_backup':None,'cleartext':None,
          'network_security_config':False,'network_security_config_ref':None,
          'permission_definitions':{},'deep_links':[],'nsc':None,'backup_rules':False,
          'uses_cleartext_default':None}
    # Stack of (name, record) so intent-filter children attach to their
    # component; records are the component dicts / filter dicts themselves.
    stack=[]
    for name,attrs,depth in elements:
        while len(stack)>depth: stack.pop()
        parent=stack[-1] if stack else (None,None)
        record=None
        if name=='manifest':
            info['package']=attrs.get('package')
            info['version_name']=attrs.get('versionName')
            info['version_code']=attrs.get('versionCode')
        elif name=='uses-sdk':
            info['min_sdk']=_int(attrs.get('minSdkVersion'))
            info['target_sdk']=_int(attrs.get('targetSdkVersion'))
            if info['min_sdk'] is None: info['min_sdk']=attrs.get('minSdkVersion')
            if info['target_sdk'] is None: info['target_sdk']=attrs.get('targetSdkVersion')
        elif name in ('uses-permission','uses-permission-sdk-23'):
            p=attrs.get('name')
            if p: info['permissions'].append(str(p))
        elif name=='permission':
            p=attrs.get('name')
            if p: info['permission_definitions'][str(p)]=str(attrs.get('protectionLevel','')) or None
        elif name=='application':
            info['debuggable']=_bool(attrs.get('debuggable')) is True
            info['test_only']=_bool(attrs.get('testOnly')) is True
            info['allow_backup']=_bool(attrs.get('allowBackup'))
            info['cleartext']=_bool(attrs.get('usesCleartextTraffic'))
            info['backup_rules']=any(k in attrs for k in
                ('fullBackupContent','dataExtractionRules'))
            ref=attrs.get('networkSecurityConfig')
            info['network_security_config']=ref is not None
            # Binary AXML usually stores a numeric resource id here; text
            # XML stores '@xml/name'. Keep whichever we got, unresolved.
            info['network_security_config_ref']=ref
        elif name in ('activity','activity-alias','service','receiver','provider'):
            record={'type':name,'name':str(attrs.get('name','')),
                'exported':_bool(attrs.get('exported')),
                'exported_explicit':'exported' in attrs,
                'permission':attrs.get('permission'),
                'read_permission':attrs.get('readPermission'),
                'write_permission':attrs.get('writePermission'),
                'grant_uri_permissions':_bool(attrs.get('grantUriPermissions')) is True,
                'target_activity':attrs.get('targetActivity'),
                'intent_filters':[]}
            info['components'].append(record)
        elif name=='intent-filter' and parent[1] is not None and 'intent_filters' in parent[1]:
            record={'actions':[],'categories':[],'data':[],
                    'auto_verify':_bool(attrs.get('autoVerify')) is True}
            parent[1]['intent_filters'].append(record)
        elif name in ('action','category') and parent[0]=='intent-filter' and parent[1] is not None:
            key='actions' if name=='action' else 'categories'
            if attrs.get('name'): parent[1][key].append(str(attrs['name']))
        elif name=='data' and parent[0]=='intent-filter' and parent[1] is not None:
            parent[1]['data'].append({k:str(attrs[k]) for k in
                ('scheme','host','port','path','pathPrefix','pathPattern','mimeType')
                if attrs.get(k) is not None})
        stack.append((name,record))
    # Defaults that depend on targetSdk, resolved after the full pass.
    target=info['target_sdk'] if isinstance(info['target_sdk'],int) else None
    # usesCleartextTraffic defaults to true before API 28, false from 28.
    info['uses_cleartext_default']=(target<28) if target is not None else None
    for c in info['components']:
        c['has_intent_filter']=bool(c['intent_filters'])
        c['exported_inferred']=False
        if c['exported'] is None and c['has_intent_filter'] and target is not None and target<31:
            c['exported']=True; c['exported_inferred']=True
        for flt in c['intent_filters']:
            browsable='android.intent.category.BROWSABLE' in flt['categories']
            view='android.intent.action.VIEW' in flt['actions']
            for d in flt['data']:
                if d.get('scheme'):
                    link={'component':c['name'],'scheme':d['scheme'],
                          'host':d.get('host'),'path':d.get('path') or d.get('pathPrefix') or d.get('pathPattern'),
                          'browsable':browsable,'view':view,
                          'auto_verify':flt['auto_verify'],'exported':c['exported']}
                    info['deep_links'].append(link)
    return info

def parse_network_security_config(data):
    """Parse a network security config XML (binary AXML or text).

    Returns None if the root is not <network-security-config>, else a dict
    with cleartext domains, trust-anchor sources, pinning and
    debug-overrides presence. Attribute values that are resource
    references stay unresolved; only literal values are interpreted.
    """
    try: elements=_parse_elements(data)
    except Exception: return None
    if not elements or elements[0][0]!='network-security-config': return None
    nsc={'cleartext_permitted':False,'cleartext_domains':[],'trust_anchors':[],
         'pin_set':False,'debug_overrides':False,'domains':[],'debug_trust_anchors':[]}
    stack=[]  # (name, domain-config record or None)
    for name,attrs,depth in elements:
        while len(stack)>depth: stack.pop()
        record=None
        if name=='base-config':
            if _bool(attrs.get('cleartextTrafficPermitted')) is True:
                nsc['cleartext_permitted']=True; nsc['cleartext_domains'].append('*')
        elif name=='domain-config':
            record={'cleartext':_bool(attrs.get('cleartextTrafficPermitted')) is True,'domains':[]}
        elif name=='domain':
            text=attrs.get('_text') or attrs.get('name')
            if text:
                nsc['domains'].append(str(text))
                for _,rec in reversed(stack):
                    if rec is not None: rec['domains'].append(str(text)); break
        elif name=='certificates':
            src=attrs.get('src')
            if src is not None:
                key='debug_trust_anchors' if any(n=='debug-overrides' for n,_ in stack) else 'trust_anchors'
                nsc[key].append(str(src))
        elif name=='pin-set':
            nsc['pin_set']=True
        elif name=='debug-overrides':
            nsc['debug_overrides']=True
        stack.append((name,record))
        if record is not None and record['cleartext']:
            # Domains are children parsed after this point; collect lazily
            # by reference so cleartext_domains fills in as they are seen.
            nsc['cleartext_permitted']=True
            nsc['_pending_cleartext']=nsc.get('_pending_cleartext',[])+[record]
    for record in nsc.pop('_pending_cleartext',[]):
        nsc['cleartext_domains'].extend(record['domains'] or ['(domain-config)'])
    return nsc

# ---- AXML builder (demo/tests) ----
def build_axml(elements):
    """Build binary AXML from [(name,{attr:value})] or (name,attrs,[children]).

    Values str/int/bool. A '_text' attr becomes element text (CDATA chunk),
    mirroring e.g. <domain>example.com</domain> in a network config.
    """
    strings=[]; index={}
    def si(s):
        s=str(s)
        if s not in index: index[s]=len(strings); strings.append(s)
        return index[s]
    def collect(els):
        for el in els:
            name,attrs=el[0],el[1]
            si(name)
            for k,v in attrs.items():
                if k=='_text': si(v); continue
                si(k)
                if isinstance(v,str): si(v)
            if len(el)>2: collect(el[2])
    collect(elements)
    # string pool utf8
    offsets=[]; blob=b''
    for s in strings:
        offsets.append(len(blob)); enc=s.encode()
        def enc_len(n):
            return bytes([n]) if n<0x80 else bytes([0x80|(n>>8),n&0xff])
        blob+=enc_len(len(s))+enc_len(len(enc))+enc+b'\x00'
    while len(blob)%4: blob+=b'\x00'
    header=28; strings_start=header+4*len(strings)
    pool_size=strings_start+len(blob)
    pool=struct.pack('<HHIIIIII',0x0001,header,pool_size,len(strings),0,0x100,strings_start,0)
    pool+=b''.join(struct.pack('<I',o) for o in offsets)+blob
    def emit(els):
        body=b''
        for el in els:
            name,attrs=el[0],el[1]
            real={k:v for k,v in attrs.items() if k!='_text'}
            attr_bytes=b''
            for k,v in real.items():
                if isinstance(v,bool): raw=0xffffffff; dtype=0x12; dval=0xffffffff if v else 0
                elif isinstance(v,int): raw=0xffffffff; dtype=0x10; dval=v&0xffffffff
                else: raw=si(v); dtype=0x03; dval=raw
                attr_bytes+=struct.pack('<IIIHBBI',0xffffffff,si(k),raw,8,0,dtype,dval)
            size=36+len(attr_bytes)
            body+=struct.pack('<HHIIIIIHHHHHH',0x0102,16,size,0,0xffffffff,0xffffffff,si(name),20,20,len(real),0,0,0)+attr_bytes
            if attrs.get('_text'):
                body+=struct.pack('<HHIIIIHBBI',0x0104,16,28,0,0xffffffff,si(attrs['_text']),8,0,0x03,si(attrs['_text']))
            if len(el)>2: body+=emit(el[2])
            body+=struct.pack('<HHIIIII',0x0103,16,24,0,0xffffffff,0xffffffff,si(name))
        return body
    body=emit(elements)
    total=8+len(pool)+len(body)
    return struct.pack('<HHI',0x0003,8,total)+pool+body
