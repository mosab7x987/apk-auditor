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

def parse_axml(data):
    """Return list of (element_name, {attr_name: value}) or raise ValueError."""
    if len(data)<8 or _u16(data,0)!=0x0003:
        raise ValueError('not binary AXML')
    strings=[]; elements=[]; off=8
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
            elements.append((strings[name_i] if name_i<len(strings) else str(name_i),attrs))
        off+=size
    return elements

def parse_manifest(data):
    """Extract security-relevant manifest facts. Falls back to text XML."""
    try:
        elements=parse_axml(data)
    except Exception:
        import xml.etree.ElementTree as ET
        root=ET.fromstring(data); elements=[]
        for el in root.iter():
            attrs={k.split('}')[-1]:v for k,v in el.attrib.items()}
            elements.append((el.tag.split('}')[-1],attrs))
    info={'package':None,'version_name':None,'version_code':None,'min_sdk':None,
          'target_sdk':None,'permissions':[],'components':[],'debuggable':False,
          'allow_backup':None,'cleartext':None,'network_security_config':False,
          'uses_cleartext_default':None}
    for name,attrs in elements:
        if name=='manifest':
            info['package']=attrs.get('package')
            info['version_name']=attrs.get('versionName')
            info['version_code']=attrs.get('versionCode')
        elif name=='uses-sdk':
            info['min_sdk']=attrs.get('minSdkVersion'); info['target_sdk']=attrs.get('targetSdkVersion')
        elif name in ('uses-permission','uses-permission-sdk-23'):
            p=attrs.get('name')
            if p: info['permissions'].append(str(p))
        elif name=='application':
            info['debuggable']=attrs.get('debuggable') in (True,'true')
            ab=attrs.get('allowBackup'); info['allow_backup']=ab if isinstance(ab,bool) else (str(ab)=='true' if ab is not None else None)
            ct=attrs.get('usesCleartextTraffic'); info['cleartext']=ct if isinstance(ct,bool) else (str(ct)=='true' if ct is not None else None)
            info['network_security_config']='networkSecurityConfig' in attrs
        elif name in ('activity','activity-alias','service','receiver','provider'):
            exp=attrs.get('exported')
            exported=exp if isinstance(exp,bool) else (str(exp)=='true' if exp is not None else None)
            info['components'].append({'type':name,'name':str(attrs.get('name','')),
                'exported':exported,'permission':attrs.get('permission')})
    # exported inference: pre-API31 intent-filter implies exported; we keep None as unknown
    return info

# ---- AXML builder (demo/tests) ----
def build_axml(elements):
    """Build binary AXML from [(name,{attr:value})]. Values str/int/bool."""
    strings=[]; index={}
    def si(s):
        s=str(s)
        if s not in index: index[s]=len(strings); strings.append(s)
        return index[s]
    for name,attrs in elements:
        si(name)
        for k,v in attrs.items():
            si(k)
            if isinstance(v,str): si(v)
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
    body=b''
    for name,attrs in elements:
        attr_bytes=b''
        for k,v in attrs.items():
            if isinstance(v,bool): raw=0xffffffff; dtype=0x12; dval=0xffffffff if v else 0
            elif isinstance(v,int): raw=0xffffffff; dtype=0x10; dval=v&0xffffffff
            else: raw=si(v); dtype=0x03; dval=raw
            attr_bytes+=struct.pack('<IIIHBBI',0xffffffff,si(k),raw,8,0,dtype,dval)
        size=36+len(attr_bytes)
        body+=struct.pack('<HHIIIIIHHHHHH',0x0102,16,size,0,0xffffffff,0xffffffff,si(name),20,20,len(attrs),0,0,0)+attr_bytes
        body+=struct.pack('<HHIIIII',0x0103,16,24,0,0xffffffff,0xffffffff,si(name))
    total=8+len(pool)+len(body)
    return struct.pack('<HHI',0x0003,8,total)+pool+body
