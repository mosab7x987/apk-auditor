import argparse,io,sys,zipfile
from .manifest import parse_manifest,build_axml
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
    elements+= [('application',{'debuggable':True,'allowBackup':True,'usesCleartextTraffic':True}),
      ('activity',{'name':'.MainActivity','exported':True}),
      ('provider',{'name':'.DataProvider','exported':True}),
      ('service',{'name':'.SyncService','exported':True})]
    fake_aws='AKIA'+'FAKE1234567890AB'
    fake_stripe='sk_'+'live_FAKEFAKEFAKE1234'
    dex=('demo strings '+fake_aws+' '+fake_stripe+' api_key="FAKEKEY1234567890" '
         'password="hunter2demo" AES/ECB/PKCS5Padding "MD5" addJavascriptInterface '
         'https://api.demo.example.com/v1/users http://insecure.demo.example.com/login').encode()
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('AndroidManifest.xml',build_axml(elements))
        z.writestr('classes.dex',dex)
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
