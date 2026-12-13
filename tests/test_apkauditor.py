import sys,os
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..'))
from apkauditor.manifest import build_axml,parse_manifest,parse_axml
from apkauditor.dex import scan_bytes,redact,redact_url,PATTERNS
from apkauditor.checks import audit,grade,DANGEROUS
from apkauditor.cli import build_demo_apk,audit_apk
from apkauditor import cli as cli_module
from apkauditor import report

def test_axml_roundtrip():
    data=build_axml([('manifest',{'package':'com.x.y','versionCode':3}),
      ('uses-permission',{'name':'android.permission.CAMERA'}),
      ('application',{'debuggable':True}),
      ('activity',{'name':'.Main','exported':False})])
    m=parse_manifest(data)
    assert m['package']=='com.x.y' and m['version_code']==3
    assert m['permissions']==['android.permission.CAMERA']
    assert m['debuggable'] is True
    assert m['components'][0]['exported'] is False

def test_axml_rejects_text():
    try:
        parse_axml(b'<manifest/>'); assert False
    except ValueError: pass

def test_secret_patterns_count(): assert len(PATTERNS)>=20

def test_secret_detection_and_redaction():
    f,u=scan_bytes(b'key AKIA'+b'FAKE1234567890AB end','classes.dex')
    assert any(x['name']=='AWS access key' for x in f)
    assert all('FAKE1234567890AB' not in x['evidence'] for x in f)
    assert redact('abcdefghij')=='abcdef****(len=10)'

def test_crypto_detection():
    f,u=scan_bytes(b'AES/ECB/PKCS5Padding "MD5" addJavascriptInterface','classes.dex')
    names={x['name'] for x in f}
    assert {'ECB mode','MD5 digest','WebView JS interface'}<=names

def test_url_extraction():
    f,u=scan_bytes(b'https://api.example.com/v1 http://schemas.android.com/apk','classes.dex')
    assert u==['https://api.example.com/v1']

def test_permission_scoring():
    m={'package':'com.x','version_name':'1','min_sdk':24,'target_sdk':34,
       'permissions':['android.permission.SEND_SMS'],'components':[],'debuggable':False,
       'allow_backup':False,'cleartext':False,'network_security_config':True}
    f,score,g=audit(m,[],[])
    assert score==75 and g=='B'

def test_grade():
    assert [grade(x) for x in (95,80,65,45,10)]==['A','B','C','D','F']

def test_demo_apk():
    build_demo_apk('/tmp/test-demo.apk')
    m,f,score,g,urls=audit_apk('/tmp/test-demo.apk')
    assert m['package']=='com.demo.vulnerable' and score==0 and g=='F'
    assert any(x['name']=='Debuggable build' for x in f)
    assert any(x['name']=='AWS access key' for x in f)

def test_redact_url_credentials_and_query():
    u=redact_url('https://user:s3cr3tpass@api.example.com/v1?token=abc123&ok=1&api_key=xyz789')
    assert 's3cr3tpass' not in u and 'abc123' not in u and 'xyz789' not in u
    assert u.startswith('https://user:****@api.example.com/v1?')
    assert 'token=****' in u and 'api_key=****' in u and 'ok=1' in u
    assert redact_url('https://api.example.com/v1?page=2')=='https://api.example.com/v1?page=2'

def test_redact_url_webhooks():
    slack=redact_url('https://hooks.slack.com/services/T000/B000/SECRETVALUE')
    discord=redact_url('https://discord.com/api/webhooks/123456/SECRETVALUE')
    assert 'SECRETVALUE' not in slack and 'SECRETVALUE' not in discord
    assert slack=='https://hooks.slack.com/services/****/****/****'
    assert discord=='https://discord.com/api/webhooks/****/****'

def test_scan_and_json_urls_redacted():
    f,u=scan_bytes(b'https://u:p4ssw0rd@api.example.com/x?secret=shhhvalue','classes.dex')
    assert u and all('p4ssw0rd' not in x and 'shhhvalue' not in x for x in u)
    m={'package':'com.x','version_name':'1','min_sdk':24,'target_sdk':34,
       'permissions':[],'components':[]}
    out=report.to_json(m,[],100,'A',['https://api.example.com/?auth=rawtokenvalue'])
    assert 'rawtokenvalue' not in out and 'auth=****' in out

def test_html_escapes_all_fields():
    payload='<script>alert(1)</script>'
    m={'package':payload,'version_name':payload,'min_sdk':payload,'target_sdk':34,
       'permissions':[],'components':[]}
    findings=[{'name':payload,'severity':'high','detail':payload,'fix':payload}]
    page=report.to_html(m,findings,50,'D',[])
    assert '<script>alert' not in page
    assert page.count('&lt;script&gt;')>=5

def test_zip_size_caps():
    import zipfile
    manifest=build_axml([('manifest',{'package':'com.x.y','versionName':'1'}),
      ('uses-sdk',{'minSdkVersion':24,'targetSdkVersion':34}),
      ('application',{'debuggable':False})])
    dex=b'AKIA'+b'FAKE1234567890AB'+b'A'*5000
    with zipfile.ZipFile('/tmp/test-caps.apk','w') as z:
        z.writestr('AndroidManifest.xml',manifest)
        z.writestr('classes.dex',dex)
    old_entry,old_total=cli_module.MAX_ENTRY_SIZE,cli_module.MAX_TOTAL_SIZE
    try:
        # Per-entry cap: dex entry larger than the cap is skipped, not read.
        cli_module.MAX_ENTRY_SIZE=len(manifest)+10
        m,f,score,g,urls=audit_apk('/tmp/test-caps.apk')
        assert not any(x['name']=='AWS access key' for x in f)
        # Total cap: entry fits alone but exceeds the remaining budget.
        cli_module.MAX_ENTRY_SIZE=old_entry
        cli_module.MAX_TOTAL_SIZE=len(manifest)+10
        m,f,score,g,urls=audit_apk('/tmp/test-caps.apk')
        assert not any(x['name']=='AWS access key' for x in f)
        # Sanity: with normal caps the same APK is scanned.
        cli_module.MAX_TOTAL_SIZE=old_total
        m,f,score,g,urls=audit_apk('/tmp/test-caps.apk')
        assert any(x['name']=='AWS access key' for x in f)
    finally:
        cli_module.MAX_ENTRY_SIZE,cli_module.MAX_TOTAL_SIZE=old_entry,old_total
