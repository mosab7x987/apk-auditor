"""resources.arsc string-pool extraction (stdlib only).

Scope, honestly: this reads the *string pools* of a compiled resource
table -- the global pool plus the type/key pools inside each package
chunk, in both UTF-8 and UTF-16 encodings. That is where compiled
string values (and resource type/key names) live, so it is the right
place to hunt for hardcoded secrets and endpoints. It does NOT decode
the full resource table: type entries, configurations, styled-string
spans and resource-id -> name mapping are not interpreted, so an
extracted string cannot be attributed to a named resource, and values
stored outside string pools (e.g. raw file resources) are not seen here.

Every offset/count from the file is bounds-checked against the chunk
that declares it, and total strings/chars are capped, so a malformed
or hostile table degrades to a partial inventory with ``truncated``
set instead of a crash or unbounded allocation.
"""
import struct

MAX_POOLS=256
MAX_STRINGS=200_000        # across all pools
MAX_STRING_CHARS=65_536    # per string; longer values are truncated
MAX_TOTAL_CHARS=16_000_000

_RES_TABLE=0x0002
_RES_STRING_POOL=0x0001
_RES_PACKAGE=0x0200
_UTF8_FLAG=0x100


def _u16(b,o): return struct.unpack_from('<H',b,o)[0]
def _u32(b,o): return struct.unpack_from('<I',b,o)[0]


def _read_utf8_len(b,o,end):
    """One AXML/ARSC UTF-8 length field (1-2 bytes); (value, next) or None."""
    if o>=end: return None
    n=b[o]; o+=1
    if n&0x80:
        if o>=end: return None
        n=((n&0x7f)<<8)|b[o]; o+=1
    return n,o


def _parse_pool(data,off,size,state):
    """Parse one string-pool chunk; append strings to state, return info."""
    end=min(off+size,len(data))
    info={'encoding':None,'strings':0,'truncated':False}
    if size<28 or off+28>len(data):
        state['warnings'].append('string pool at %d too small'%off)
        return info
    header=_u16(data,off+2)
    count=_u32(data,off+8)
    flags=_u32(data,off+16)
    strings_start=_u32(data,off+20)
    utf8=bool(flags&_UTF8_FLAG)
    info['encoding']='utf-8' if utf8 else 'utf-16'
    if header<28 or off+header>end:
        state['warnings'].append('string pool at %d has bad header size'%off)
        return info
    # The offset table must fit inside the chunk; a count that does not
    # fit is clamped to what does, never trusted for allocation.
    max_offsets=(end-(off+header))//4
    if count>max_offsets:
        info['truncated']=True; state['truncated']=True
        count=max_offsets
    base=off+strings_start
    if strings_start>=size:
        state['warnings'].append('string pool at %d has bad stringsStart'%off)
        return info
    for i in range(count):
        if (len(state['strings'])>=state.get('max_strings',MAX_STRINGS)
                or state['chars']>=MAX_TOTAL_CHARS):
            info['truncated']=True; state['truncated']=True
            break
        rel=_u32(data,off+header+i*4)
        pos=base+rel
        if pos>=end:
            state['warnings'].append('string offset out of bounds in pool at %d'%off)
            continue
        try:
            if utf8:
                first=_read_utf8_len(data,pos,end)
                if first is None: continue
                _,pos=first
                second=_read_utf8_len(data,pos,end)
                if second is None: continue
                blen,pos=second
                raw=data[pos:min(pos+blen,end)]
                if len(raw)<blen:
                    info['truncated']=True; state['truncated']=True
                text=raw.decode('utf-8','replace')
            else:
                if pos+2>end: continue
                ln=_u16(data,pos); pos+=2
                if ln&0x8000:
                    if pos+2>end: continue
                    ln=((ln&0x7fff)<<16)|_u16(data,pos); pos+=2
                raw=data[pos:min(pos+ln*2,end)]
                if len(raw)<ln*2:
                    info['truncated']=True; state['truncated']=True
                text=raw.decode('utf-16-le','replace')
        except (struct.error,IndexError):
            continue
        if len(text)>MAX_STRING_CHARS:
            text=text[:MAX_STRING_CHARS]
            info['truncated']=True; state['truncated']=True
        state['strings'].append(text)
        state['chars']+=len(text)
        info['strings']+=1
    return info


def _walk_chunks(data,off,end,state,depth):
    """Walk sibling chunks in [off,end), collecting string pools.

    Package chunks are descended into one level (their type/key pools);
    other chunk types are skipped by size. Any chunk whose declared
    size does not fit stops the walk with a warning rather than
    wandering out of bounds.
    """
    while off+8<=end:
        ctype=_u16(data,off); header=_u16(data,off+2); size=_u32(data,off+4)
        if size<8 or off+size>end:
            state['warnings'].append(
                'chunk type 0x%04x at %d has invalid size %d'%(ctype,off,size))
            break
        if ctype==_RES_STRING_POOL:
            if len(state['pools'])>=MAX_POOLS:
                state['truncated']=True
            else:
                state['pools'].append(_parse_pool(data,off,size,state))
        elif ctype==_RES_PACKAGE and depth==0:
            if 8<=header<=size:
                _walk_chunks(data,off+header,off+size,state,depth+1)
            else:
                state['warnings'].append('package chunk at %d has bad header'%off)
        off+=size


def parse_resources_arsc(data,max_strings=None):
    """Extract string-pool strings from resources.arsc bytes.

    Returns a dict with the extracted ``strings`` (callers must not put
    these in a report -- they may contain the very secrets being hunted;
    use :func:`summarise_resources` for the report-safe inventory),
    per-pool info, and truncation/warning flags. Never raises on
    malformed input.
    """
    cap=MAX_STRINGS if max_strings is None else max(0,int(max_strings))
    state={'strings':[],'chars':0,'pools':[],'warnings':[],'truncated':False,
           'max_strings':cap}
    result={'valid':False,'strings':state['strings'],'pools':state['pools'],
            'warnings':state['warnings'],'truncated':False}
    if len(data)<12 or _u16(data,0)!=_RES_TABLE:
        state['warnings'].append('not a resources.arsc (bad ResTable header)')
        return result
    header=_u16(data,2); size=_u32(data,4)
    if header<12 or header>len(data):
        state['warnings'].append('resources.arsc header size out of bounds')
        return result
    end=min(size,len(data)) if size>=header else len(data)
    if size>len(data):
        state['warnings'].append('resources.arsc declares %d bytes, file has %d'
                                 %(size,len(data)))
        state['truncated']=True
    result['package_count']=_u32(data,8)
    _walk_chunks(data,header,end,state,0)
    result['valid']=bool(state['pools'])
    result['truncated']=state['truncated']
    return result


def summarise_resources(parsed):
    """Report-safe inventory: counts only, never the strings themselves."""
    pools=parsed.get('pools') or []
    return {'present':True,'parsed':bool(parsed.get('valid')),
            'package_count':parsed.get('package_count'),
            'string_pools':len(pools),
            'utf8_pools':sum(1 for p in pools if p.get('encoding')=='utf-8'),
            'utf16_pools':sum(1 for p in pools if p.get('encoding')=='utf-16'),
            'strings_extracted':len(parsed.get('strings') or []),
            'truncated':bool(parsed.get('truncated')),
            'warnings':list(parsed.get('warnings') or [])[:10]}


# ---- Synthetic resources.arsc builder (demo/tests) ----
def _enc_utf8_len(n):
    return bytes([n]) if n<0x80 else bytes([0x80|(n>>8),n&0xff])

def _build_pool(strings,encoding):
    offsets=[]; blob=b''
    for s in strings:
        offsets.append(len(blob))
        if encoding=='utf-8':
            enc=s.encode('utf-8')
            blob+=_enc_utf8_len(len(s))+_enc_utf8_len(len(enc))+enc+b'\x00'
        else:
            enc=s.encode('utf-16-le')
            n=len(enc)//2
            if n<0x8000: blob+=struct.pack('<H',n)
            else: blob+=struct.pack('<HH',0x8000|(n>>16),n&0xffff)
            blob+=enc+b'\x00\x00'
    while len(blob)%4: blob+=b'\x00'
    header=28; strings_start=header+4*len(strings)
    size=strings_start+len(blob)
    pool=struct.pack('<HHIIIIII',_RES_STRING_POOL,header,size,len(strings),0,
                     _UTF8_FLAG if encoding=='utf-8' else 0,strings_start,0)
    return pool+b''.join(struct.pack('<I',o) for o in offsets)+blob

def build_arsc(global_pool=None,package_pools=(),package_name='com.demo'):
    """Build a synthetic resources.arsc.

    ``global_pool`` and each entry of ``package_pools`` are
    ``(encoding, [strings])`` with encoding 'utf-8' or 'utf-16'.
    Package pools are nested inside one package chunk, mirroring a
    real table's type/key pools.
    """
    body=b''
    if global_pool:
        body+=_build_pool(global_pool[1],global_pool[0])
    if package_pools:
        sub=b''.join(_build_pool(strings,enc) for enc,strings in package_pools)
        # ResTable_package: header(8) id(4) name(128 UTF-16 chars)
        # typeStrings(4) lastPublicType(4) keyStrings(4) lastPublicKey(4)
        # typeIdOffset(4) -- headerSize 288 in current aapt2 output.
        header=288
        name=package_name.encode('utf-16-le')[:256].ljust(256,b'\x00')
        pkg_header=struct.pack('<HHII',_RES_PACKAGE,header,header+len(sub),0x7f)
        pkg_header+=name+struct.pack('<IIIII',header,0,header,0,0)
        assert len(pkg_header)==header
        body+=pkg_header+sub
    total=12+len(body)
    return struct.pack('<HHII',_RES_TABLE,12,total,1 if package_pools else 0)+body
