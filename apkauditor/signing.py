"""Signing-signature inventory: v1 (JAR) files and v2/v3 signing block.

Honest scope: this inventories what is present and fingerprints the v1
certificate-block files (SHA-256 of the whole PKCS#7 block file, which is
stable for comparing builds). It does NOT parse X.509 certificates, verify
any signature, or validate the v2/v3 block contents -- full certificate
parsing and signature verification are out of scope for a stdlib-only
static auditor. The one content check is a heuristic: the Android debug
certificate's subject (CN=Android Debug) is stored as a cleartext string
inside the DER block, so its presence is reported as a *possible* debug
certificate, not proof.
"""
import hashlib,struct

_CERT_EXTS=('.RSA','.DSA','.EC')
_BLOCK_MAGIC=b'APK Sig Block 42'
# Known APK Signing Block pair IDs (Android docs, "APK Signature Scheme").
# Only IDs verified against the Android docs are named; any other pair is
# reported by raw hex ID rather than guessed at.
_BLOCK_IDS={0x7109871a:'v2',0xf05368c0:'v3',0x1b93ad61:'v3.1'}
_MAX_BLOCK_SIZE=16_000_000  # sanity cap; real blocks are far smaller


def inspect_v1(entries):
    """Inventory META-INF v1 signature files.

    entries: iterable of (name, data_or_None). data may be None when the
    entry exceeded the caller's size caps; presence is still recorded but
    no fingerprint/marker check is possible for it.
    """
    manifest_files=[]; signature_files=[]; cert_blocks=[]
    for name,data in entries:
        base=name.rsplit('/',1)[-1]
        upper=base.upper()
        if upper.endswith('.MF'):
            manifest_files.append(name)
        elif upper.endswith('.SF'):
            signature_files.append(name)
        elif upper.endswith(_CERT_EXTS):
            block={'name':name,'sha256':None,'size':None,'debug_marker':False}
            if data is not None:
                block['sha256']=hashlib.sha256(data).hexdigest()
                block['size']=len(data)
                # DER encodes the subject CN as a cleartext string.
                block['debug_marker']=b'Android Debug' in data
            cert_blocks.append(block)
    return {'manifest_files':sorted(manifest_files),
            'signature_files':sorted(signature_files),
            'cert_blocks':sorted(cert_blocks,key=lambda b:b['name'])}


def _find_eocd(fh,size):
    """Return central-directory offset from the End Of Central Directory."""
    tail_len=min(size,22+65536)  # EOCD record + max comment length
    fh.seek(size-tail_len)
    tail=fh.read(tail_len)
    pos=tail.rfind(b'PK\x05\x06')
    if pos<0 or pos+22>len(tail): return None
    return struct.unpack_from('<I',tail,pos+16)[0]


def inspect_signing_block(fh,size):
    """Detect an APK Signing Block (v2/v3/...) before the central directory.

    Layout (Android docs): [pairs][uint64 size][magic 'APK Sig Block 42']
    immediately before the ZIP central directory, where each pair is
    [uint64 length][uint32 id][value]. Only presence, total size and the
    pair IDs are read; values (signatures/certificates) are not parsed.
    Returns {'present':bool,'size':int|None,'schemes':[...],'pair_ids':[...]}.
    """
    result={'present':False,'size':None,'schemes':[],'pair_ids':[]}
    try:
        cd_offset=_find_eocd(fh,size)
        if cd_offset is None or cd_offset<24: return result
        fh.seek(cd_offset-24)
        footer=fh.read(24)
        if len(footer)!=24 or footer[8:]!=_BLOCK_MAGIC: return result
        block_size=struct.unpack('<Q',footer[:8])[0]
        result['present']=True
        result['size']=block_size+8  # size field excludes its own 8 bytes
        if block_size> _MAX_BLOCK_SIZE or block_size<24:
            return result  # present, but too large/odd to walk pairs safely
        start=cd_offset-(block_size+8)
        if start<0: return result
        fh.seek(start)
        data=fh.read(block_size+8)
        # Pairs occupy everything except the trailing size+magic (24 bytes)
        # and the leading size field (8 bytes).
        off=8; end=len(data)-24
        while off+12<=end:
            pair_len=struct.unpack_from('<Q',data,off)[0]
            if pair_len<4 or off+8+pair_len>end: break
            pair_id=struct.unpack_from('<I',data,off+8)[0]
            result['pair_ids'].append('0x%08x'%pair_id)
            scheme=_BLOCK_IDS.get(pair_id)
            if scheme and scheme not in result['schemes']:
                result['schemes'].append(scheme)
            off+=8+pair_len
    except (OSError,struct.error):
        return result
    return result


def summarise(v1,block):
    """Combine v1 inventory + signing block into one signing record."""
    schemes=[]
    if v1['cert_blocks'] or v1['signature_files']: schemes.append('v1')
    schemes+= [s for s in block['schemes'] if s not in schemes]
    return {'schemes':schemes,'v1':v1,'signing_block':block,
            'debug_marker':any(b['debug_marker'] for b in v1['cert_blocks'])}
