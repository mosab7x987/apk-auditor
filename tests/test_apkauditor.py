import sys,os
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..'))
from apkauditor.manifest import build_axml,parse_manifest,parse_axml,parse_network_security_config
from apkauditor.dex import scan_bytes,redact,redact_url,PATTERNS
from apkauditor.checks import audit,grade,DANGEROUS,ORDER,REMEDIATION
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


def _manifest_xml(target=30,app_attrs=None,children=None,extra=None):
    elements=[('manifest',{'package':'com.x.y','versionName':'1'},[
        ('uses-sdk',{'minSdkVersion':24,'targetSdkVersion':target}),
        ('application',app_attrs or {},children or [])]+(extra or []))]
    return parse_manifest(build_axml(elements))

def _names(findings): return {x['name'] for x in findings}

def test_deep_link_parsing_and_findings():
    m=_manifest_xml(children=[('activity',{'name':'.Links'},[
        ('intent-filter',{},[
            ('action',{'name':'android.intent.action.VIEW'}),
            ('category',{'name':'android.intent.category.BROWSABLE'}),
            ('data',{'scheme':'myapp','host':'open'}),
            ('data',{'scheme':'https','host':'example.com','pathPrefix':'/open'})])])])
    assert {(l['scheme'],l['host'],l['browsable']) for l in m['deep_links']}=={
        ('myapp','open',True),('https','example.com',True)}
    f,score,g=audit(m,[],[])
    assert 'Browsable custom-scheme deep link' in _names(f)
    assert 'Browsable deep link without autoVerify' in _names(f)
    # exported inferred from the intent-filter (targetSdk 30 < 31)
    assert any('exported inferred' in x['detail'] for x in f)

def test_exported_inference_respects_target_sdk():
    child=[('activity',{'name':'.A'},[('intent-filter',{},[
        ('action',{'name':'android.intent.action.VIEW'})])])]
    assert _manifest_xml(target=30,children=child)['components'][0]['exported'] is True
    m31=_manifest_xml(target=31,children=child)
    assert m31['components'][0]['exported'] is None  # mandatory attr absent: unknown, not guessed
    f,_,_=audit(m31,[],[])
    assert not any(x['name'].startswith('Exported activity') for x in f)
    # explicit exported=false is never overridden by inference
    child[0][1]['exported']=False
    assert _manifest_xml(target=30,children=child)['components'][0]['exported'] is False

def test_manifest_defaults_backup_and_cleartext():
    m=_manifest_xml(target=27)  # neither attribute set
    assert m['allow_backup'] is None and m['uses_cleartext_default'] is True
    f,_,_=audit(m,[],[])
    assert 'Backup allowed by default' in _names(f)
    assert 'Cleartext traffic allowed by default' in _names(f)
    m28=_manifest_xml(target=28,app_attrs={'allowBackup':False})
    f28,_,_=audit(m28,[],[])
    assert 'Backup allowed by default' not in _names(f28)
    assert 'Cleartext traffic allowed by default' not in _names(f28)
    # explicit true + backup rules downgrades the backup finding
    mr=_manifest_xml(app_attrs={'allowBackup':True,'dataExtractionRules':'@xml/rules'})
    assert 'Backup allowed with rules' in _names(audit(mr,[],[])[0])

def test_component_permission_protection_levels():
    extra=[('permission',{'name':'com.x.WEAK','protectionLevel':'normal'}),
           ('permission',{'name':'com.x.STRONG','protectionLevel':2})]  # 2 == signature enum
    m=_manifest_xml(extra=extra,children=[
        ('service',{'name':'.Weak','exported':True,'permission':'com.x.WEAK'}),
        ('service',{'name':'.Strong','exported':True,'permission':'com.x.STRONG'}),
        ('provider',{'name':'.Half','exported':True,'readPermission':'com.x.STRONG'}),
        ('provider',{'name':'.Full','exported':True,'readPermission':'com.x.STRONG',
                     'writePermission':'com.x.STRONG'})])
    f,_,_=audit(m,[],[])
    assert 'Exported service guarded by weak permission' in _names(f)
    assert 'Exported provider partially protected' in _names(f)
    assert not any('.Strong' in x['detail'] or '.Full' in x['detail'] for x in f)

def test_network_security_config_parsing():
    data=build_axml([('network-security-config',{},[
        ('domain-config',{'cleartextTrafficPermitted':True},[
            ('domain',{'_text':'api.example.com'}),
            ('pin-set',{},[('pin',{'digest':'SHA-256','_text':'AAAA'})])]),
        ('base-config',{},[('trust-anchors',{},[('certificates',{'src':'user'})])]),
        ('debug-overrides',{},[('trust-anchors',{},[('certificates',{'src':'user'})])])])])
    nsc=parse_network_security_config(data)
    assert nsc['cleartext_domains']==['api.example.com'] and nsc['pin_set'] is True
    assert nsc['trust_anchors']==['user'] and nsc['debug_trust_anchors']==['user']
    assert parse_network_security_config(b'<manifest/>') is None
    text=parse_network_security_config(
        b'<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>')
    assert text['cleartext_domains']==['*']

def test_network_config_extraction_and_findings():
    import zipfile
    manifest=build_axml([('manifest',{'package':'com.x.y','versionName':'1'},[
        ('uses-sdk',{'minSdkVersion':24,'targetSdkVersion':34}),
        ('application',{'allowBackup':False,'usesCleartextTraffic':False,
                        'networkSecurityConfig':'@xml/netcfg'})])])
    nsc=build_axml([('network-security-config',{},[
        ('base-config',{'cleartextTrafficPermitted':True},[
            ('trust-anchors',{},[('certificates',{'src':'user'})])])])])
    with zipfile.ZipFile('/tmp/test-nsc.apk','w') as z:
        z.writestr('AndroidManifest.xml',manifest)
        z.writestr('res/xml/netcfg.xml',nsc)
    m,f,score,g,urls=audit_apk('/tmp/test-nsc.apk')
    assert m['nsc_source']=='res/xml/netcfg.xml'
    assert {'Cleartext permitted in network config','User-installed CAs trusted',
            'No certificate pinning'}<=_names(f)
    # numeric resource id + two candidate configs: unresolved, not guessed
    manifest2=build_axml([('manifest',{'package':'com.x.y','versionName':'1'},[
        ('uses-sdk',{'minSdkVersion':24,'targetSdkVersion':34}),
        ('application',{'allowBackup':False,'networkSecurityConfig':2131755008})])])
    with zipfile.ZipFile('/tmp/test-nsc2.apk','w') as z:
        z.writestr('AndroidManifest.xml',manifest2)
        z.writestr('res/xml/a.xml',nsc); z.writestr('res/xml/b.xml',nsc)
    m2,f2,_,_,_=audit_apk('/tmp/test-nsc2.apk')
    assert m2['nsc'] is None
    assert 'Network security config not inspected' in _names(f2)

def test_fixed_key_iv_heuristics():
    f,_=scan_bytes(b'aes_key="00112233445566778899aabbccddeeff" iv="0123456789abcdef"','classes.dex')
    names=_names(f)
    assert 'Hardcoded key material (heuristic)' in names
    assert 'Hardcoded IV material (heuristic)' in names
    assert all('00112233445566778899aabbccddeeff' not in x['evidence'] for x in f)
    # known constant standing alone, placeholders and unlabelled hashes ignored
    f2,_=scan_bytes(b'0123456789abcdef','classes.dex')
    assert 'Known constant key/IV string (heuristic)' in _names(f2)
    f3,_=scan_bytes(b'iv="example-iv-12345" secret_key="your_key_here_1234" '
                    b'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef','classes.dex')
    assert not any('heuristic' in x['name'] for x in f3)

def test_findings_sorted_with_category_and_fix():
    m=_manifest_xml(app_attrs={'debuggable':True,'allowBackup':True})
    dex,_=scan_bytes(b'AES/ECB addJavascriptInterface','classes.dex')
    f,score,g=audit(m,dex,[])
    severities=[ORDER[x['severity']] for x in f]
    assert severities==sorted(severities)
    assert all(x['category'] in REMEDIATION and x['fix'] for x in f)
    assert {x['category'] for x in f}>={'manifest','crypto','webview','network'}

def test_report_summary_and_remediation():
    import json as _json
    m={'package':'com.x','version_name':'1','min_sdk':24,'target_sdk':34,
       'permissions':[],'components':[]}
    findings=[{'name':'B','severity':'low','category':'network','detail':'d','fix':'f'},
              {'name':'A','severity':'critical','category':'secret','detail':'d','fix':'f'}]
    text=report.terminal(m,findings,50,'D',[])
    assert text.index('[CRITICAL]')<text.index('[LOW')
    assert 'Remediation by category:' in text and 'secret:' in text and 'network:' in text
    doc=_json.loads(report.to_json(m,findings,50,'D',[]))
    assert doc['findings'][0]['severity']=='critical'
    assert doc['summary']['by_category']=={'network':1,'secret':1}
    assert set(doc['summary']['remediation'])=={'network','secret'}
    page=report.to_html(m,[dict(findings[0],category='<script>alert(1)</script>')],50,'D',[])
    assert '<script>alert' not in page and 'Remediation by category' in page

def test_demo_covers_new_checks():
    build_demo_apk('/tmp/test-demo.apk')
    m,f,score,g,urls=audit_apk('/tmp/test-demo.apk')
    assert {'Browsable custom-scheme deep link','Cleartext permitted in network config',
            'User-installed CAs trusted','Hardcoded key material (heuristic)',
            'Hardcoded IV material (heuristic)'}<=_names(f)
    assert m['nsc'] is not None and len(m['deep_links'])==2
