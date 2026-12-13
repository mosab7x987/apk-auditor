import argparse,io,sys,zipfile
from .manifest import parse_manifest,build_axml,parse_network_security_config
from .dex import scan_bytes
from .checks import audit
from . import report

# Zip-bomb guards: decompressed-size caps checked from ZipInfo.file_size
# before reading, and enforced again while reading in case headers lie.
MAX_ENTRY_SIZE=60_000_000
MAX_TOTAL_SIZE=256_000_000

def _read_capped(z,info,limit):
    """Read one zip entry, returning None if it exceeds limit bytes."""
    if info.file_size>limit: return None
    with z.open(info) as fh:
        data=fh.read(limit+1)
    return data if len(data)<=limit else None


def _attach_network_config(z,infos,manifest,total):
    """Resolve and parse the network security config, if the APK has one.

    Text manifests name it ('@xml/network_security_config' ->
    res/xml/network_security_config.xml). Binary manifests store a
    numeric resource id that cannot be mapped without parsing
    resources.arsc, so then res/xml/*.xml entries are tried and the
    config is accepted only if exactly one of them is a
    <network-security-config>; otherwise it stays unresolved (nsc=None)
    and the report says so instead of guessing. Reads obey the same
    zip-bomb caps as every other entry. Returns bytes consumed.
    """
    if not manifest.get('network_security_config'): return 0
    ref=manifest.get('network_security_config_ref')
    candidates=[]
    if isinstance(ref,str) and ref.startswith('@xml/'):
        candidates=['res/xml/%s.xml'%ref[5:]]
    else:
        candidates=sorted(i.filename for i in infos
                          if i.filename.startswith('res/xml/') and i.filename.endswith('.xml'))
    by_name={i.filename:i for i in infos}
    found=[]; consumed=0
    for name in candidates:
        info=by_name.get(name)
        if info is None: continue
        if info.file_size>MAX_ENTRY_SIZE or total+consumed+info.file_size>MAX_TOTAL_SIZE: continue
        try: data=_read_capped(z,info,min(MAX_ENTRY_SIZE,MAX_TOTAL_SIZE-total-consumed))
        except Exception: continue
        if data is None: continue
        consumed+=len(data)
        nsc=parse_network_security_config(data)
        if nsc is not None: found.append((name,nsc))
    if len(found)==1:
        manifest['nsc']=found[0][1]; manifest['nsc_source']=found[0][0]
    return consumed

def audit_apk(path):
    findings=[]; urls=[]; total=0
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        manifest_info=next((i for i in infos if i.filename=='AndroidManifest.xml'),None)
        if manifest_info is None: raise ValueError('APK has no AndroidManifest.xml')
        manifest_data=_read_capped(z,manifest_info,MAX_ENTRY_SIZE)
        if manifest_data is None: raise ValueError('AndroidManifest.xml exceeds %d-byte size limit'%MAX_ENTRY_SIZE)
        total+=len(manifest_data)
        manifest=parse_manifest(manifest_data)
        total+=_attach_network_config(z,infos,manifest,total)
        for info in infos:
            n=info.filename
            if (n.startswith('classes') and n.endswith('.dex')) or n=='resources.arsc' or n.startswith('assets/'):
                if info.file_size>MAX_ENTRY_SIZE or total+info.file_size>MAX_TOTAL_SIZE: continue
                try: data=_read_capped(z,info,min(MAX_ENTRY_SIZE,MAX_TOTAL_SIZE-total))
                except Exception: continue
                if data is None: continue
                total+=len(data)
                f,u=scan_bytes(data,n); findings+=f; urls+=u
    urls=sorted(set(urls))
    all_f,score,grade=audit(manifest,findings,urls)
    return manifest,all_f,score,grade,urls

def build_demo_apk(path):
    elements=[('manifest',{'package':'com.demo.vulnerable','versionName':'2.1','versionCode':21}),
      ('uses-sdk',{'minSdkVersion':21,'targetSdkVersion':30})]
    for p in ['INTERNET','CAMERA','READ_SMS','SEND_SMS','ACCESS_FINE_LOCATION','RECORD_AUDIO','READ_CONTACTS']:
        elements.append(('uses-permission',{'name':'android.permission.'+p}))
    elements+= [('application',{'debuggable':True,'allowBackup':True,'usesCleartextTraffic':True,
        'networkSecurityConfig':'@xml/network_security_config'},[
      ('activity',{'name':'.MainActivity','exported':True}),
      ('activity',{'name':'.DeepLinkActivity'},[
        ('intent-filter',{},[
          ('action',{'name':'android.intent.action.VIEW'}),
          ('category',{'name':'android.intent.category.BROWSABLE'}),
          ('category',{'name':'android.intent.category.DEFAULT'}),
          ('data',{'scheme':'demoapp','host':'open'}),
          ('data',{'scheme':'https','host':'demo.example.com','pathPrefix':'/open'})])]),
      ('provider',{'name':'.DataProvider','exported':True}),
      ('service',{'name':'.SyncService','exported':True})])]
    fake_aws='AKIA'+'FAKE1234567890AB'
    fake_stripe='sk_'+'live_FAKEFAKEFAKE1234'
    dex=('demo strings '+fake_aws+' '+fake_stripe+' api_key="FAKEKEY1234567890" '
         'password="hunter2demo" AES/ECB/PKCS5Padding "MD5" addJavascriptInterface '
         'https://api.demo.example.com/v1/users http://insecure.demo.example.com/login '
         'aes_key="00112233445566778899aabbccddeeff" iv="0123456789abcdef"').encode()
    nsc=build_axml([('network-security-config',{},[
      ('base-config',{'cleartextTrafficPermitted':True},[
        ('trust-anchors',{},[('certificates',{'src':'user'})])]),
      ('debug-overrides',{},[
        ('trust-anchors',{},[('certificates',{'src':'user'})])])])])
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('AndroidManifest.xml',build_axml(elements))
        z.writestr('classes.dex',dex)
        z.writestr('res/xml/network_security_config.xml',nsc)
    return path

def main(argv=None):
    ap=argparse.ArgumentParser(prog='apkauditor',description='Authorized Android APK security auditor')
    sub=ap.add_subparsers(dest='cmd',required=True)
    s=sub.add_parser('scan'); s.add_argument('apk')
    d=sub.add_parser('demo')
    for p in (s,d):
        p.add_argument('--json'); p.add_argument('--html')
    a=ap.parse_args(argv)
    path=a.apk if a.cmd=='scan' else build_demo_apk('/tmp/apkauditor-demo.apk')
    manifest,findings,score,grade,urls=audit_apk(path)
    print(report.terminal(manifest,findings,score,grade,urls))
    if a.json: open(a.json,'w').write(report.to_json(manifest,findings,score,grade,urls)); print('JSON:',a.json)
    if a.html: open(a.html,'w').write(report.to_html(manifest,findings,score,grade,urls)); print('HTML:',a.html)
    return 0
if __name__=='__main__': sys.exit(main())
