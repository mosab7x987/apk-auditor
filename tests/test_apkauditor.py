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

# --- v1.3.0: signing, SDK/native fingerprint, --fail-on, SARIF ---
import hashlib,io,json as _json2,struct,zipfile as _zip
from apkauditor.signing import inspect_v1,inspect_signing_block,summarise
from apkauditor.fingerprint import fingerprint_sdks,inventory_native,SDKS
from apkauditor.cli import main as cli_main
import apkauditor

def _clean_manifest():
    return build_axml([('manifest',{'package':'com.x.y','versionName':'1'},[
        ('uses-sdk',{'minSdkVersion':24,'targetSdkVersion':34}),
        ('application',{'allowBackup':False,'usesCleartextTraffic':False})])])

def _write_apk(path,extra=None,dex=b'clean strings'):
    with _zip.ZipFile(path,'w') as z:
        z.writestr('AndroidManifest.xml',_clean_manifest())
        z.writestr('classes.dex',dex)
        for name,data in (extra or {}).items(): z.writestr(name,data)
    return path

def _insert_signing_block(path,pair_ids):
    """Insert a synthetic APK Signing Block before the central directory."""
    data=open(path,'rb').read()
    eocd=data.rfind(b'PK\x05\x06')
    cd_offset=struct.unpack_from('<I',data,eocd+16)[0]
    pairs=b''
    for pid in pair_ids:
        value=b'\x00'*16
        pairs+=struct.pack('<QI',4+len(value),pid)+value
    size=len(pairs)+24  # pairs + trailing size(8) + magic(16); excludes leading size
    block=struct.pack('<Q',size)+pairs+struct.pack('<Q',size)+b'APK Sig Block 42'
    out=data[:cd_offset]+block+data[cd_offset:]
    eocd2=out.rfind(b'PK\x05\x06')
    out=out[:eocd2+16]+struct.pack('<I',cd_offset+len(block))+out[eocd2+20:]
    open(path,'wb').write(out)
    return path

def test_signing_v1_inventory_and_fingerprint():
    cert=b'\x30\x82fake CN=Android Debug O=Android'
    v1=inspect_v1([('META-INF/MANIFEST.MF',b'Manifest-Version: 1.0'),
                   ('META-INF/CERT.SF',b'Signature-Version: 1.0'),
                   ('META-INF/CERT.RSA',cert),
                   ('META-INF/services/x',b'ignored')])
    assert v1['manifest_files']==['META-INF/MANIFEST.MF']
    assert v1['cert_blocks'][0]['sha256']==hashlib.sha256(cert).hexdigest()
    assert v1['cert_blocks'][0]['debug_marker'] is True
    # oversized/unread cert block: presence kept, no fingerprint claimed
    v1b=inspect_v1([('META-INF/CERT.EC',None)])
    assert v1b['cert_blocks'][0]['sha256'] is None
    assert summarise(v1,{'present':False,'schemes':[]})['schemes']==['v1']

def test_unsigned_and_incomplete_v1_findings():
    _write_apk('/tmp/test-unsigned.apk')
    m,f,_,_,_=audit_apk('/tmp/test-unsigned.apk')
    assert 'No signing signature found' in _names(f)
    assert m['signing']['schemes']==[]
    _write_apk('/tmp/test-incomplete.apk',{'META-INF/CERT.RSA':b'fake-cert'})
    m2,f2,_,_,_=audit_apk('/tmp/test-incomplete.apk')
    assert 'Incomplete v1 signature files' in _names(f2)
    assert 'v1-only signing' in _names(f2)
    assert 'Possible Android debug signing certificate' not in _names(f2)

def test_signing_block_v2_v3_detection():
    _write_apk('/tmp/test-v23.apk',{'META-INF/CERT.RSA':b'fake-cert',
        'META-INF/CERT.SF':b'x','META-INF/MANIFEST.MF':b'x'})
    _insert_signing_block('/tmp/test-v23.apk',[0x7109871a,0xf05368c0,0xdeadbeef])
    m,f,_,_,_=audit_apk('/tmp/test-v23.apk')
    assert m['signing']['schemes']==['v1','v2','v3']
    assert m['signing']['signing_block']['pair_ids'][-1]=='0xdeadbeef'
    assert 'v1-only signing' not in _names(f)
    assert 'Signing signature present' in _names(f)
    # plain zip: no block, no crash
    _write_apk('/tmp/test-plain.apk')
    with open('/tmp/test-plain.apk','rb') as fh:
        import os as _os
        block=inspect_signing_block(fh,_os.fstat(fh.fileno()).st_size)
    assert block['present'] is False

def test_sdk_fingerprint_dex_and_manifest():
    f,_=scan_bytes(b'Lcom/google/firebase/analytics/FirebaseAnalytics; '
                   b'com.appsflyer.AppsFlyerLib io.sentry.Sentry '
                   b'com.facebooker.NotFacebook','classes.dex')
    names=_names(f)
    assert {'SDK present: Firebase','SDK present: AppsFlyer',
            'SDK present: Sentry'}<=names
    assert 'SDK present: Facebook SDK' not in names
    assert all(x['severity']=='info' for x in f if x['type']=='sdk')
    assert len(SDKS)>=15
    # manifest-declared SDK component, de-duplicated against DEX match
    m=_manifest_xml(children=[('provider',{'name':'com.facebook.FacebookContentProvider',
                                           'exported':False})])
    f2,_,_=audit(m,fingerprint_sdks('com.facebook.FacebookSdk','classes.dex'),[])
    assert [x['name'] for x in f2].count('SDK present: Facebook SDK')==1

def test_native_inventory_and_findings():
    native=inventory_native([('lib/armeabi-v7a/liba.so',10),
                             ('lib/armeabi-v7a/libpairipcore.so',10),
                             ('assets/readme.txt',5)])
    assert native['abis']==['armeabi-v7a'] and native['only_32bit'] is True
    assert native['protection_libs']==['Google PairIP']
    _write_apk('/tmp/test-native.apk',{'lib/x86/liba.so':b'\x7fELF'})
    m,f,_,_,_=audit_apk('/tmp/test-native.apk')
    assert {'Native libraries present','No 64-bit native library',
            'No known protection library filename observed'}<=_names(f)
    detail=[x['detail'] for x in f
            if x['name']=='No known protection library filename observed'][0]
    assert 'does not prove' in detail  # cautious wording, not a claim

def test_hardening_markers_are_info():
    f,_=scan_bytes(b'frida-gadget de.robv.android.xposed','classes.dex')
    markers=[x for x in f if x['type']=='hardening']
    assert {x['name'] for x in markers}=={'Frida marker','Xposed marker'}
    assert all(x['severity']=='info' for x in markers)

def test_fail_on_exit_codes():
    import contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        assert cli_main(['demo','--fail-on','critical'])==1
        assert cli_main(['demo'])==0
        _write_apk('/tmp/test-clean.apk',{'META-INF/CERT.RSA':b'fake-cert',
            'META-INF/CERT.SF':b'x','META-INF/MANIFEST.MF':b'x'})
        assert cli_main(['scan','/tmp/test-clean.apk','--fail-on','critical'])==0
        # info findings exist (signing present), so the info gate trips
        assert cli_main(['scan','/tmp/test-clean.apk','--fail-on','info'])==1

def test_sarif_structure_and_no_secrets():
    build_demo_apk('/tmp/test-demo.apk')
    m,f,score,g,urls=audit_apk('/tmp/test-demo.apk')
    doc=_json2.loads(report.to_sarif(m,f,score,g,urls,artifact='demo.apk'))
    assert doc['version']=='2.1.0' and '$schema' in doc
    run=doc['runs'][0]
    driver=run['tool']['driver']
    assert driver['name']=='APK Auditor' and driver['version']==apkauditor.__version__
    rule_ids={r['id'] for r in driver['rules']}
    assert run['results'] and all(r['ruleId'] in rule_ids for r in run['results'])
    assert all(r['level'] in ('error','warning','note') for r in run['results'])
    assert all(r['locations'][0]['physicalLocation']['artifactLocation']['uri']
               for r in run['results'])
    text=_json2.dumps(doc)
    assert 'FAKE1234567890AB' not in text and 'FAKEFAKEFAKE1234' not in text

def test_demo_covers_v13_and_version():
    assert apkauditor.__version__=='1.3.0'
    build_demo_apk('/tmp/test-demo.apk')
    m,f,score,g,urls=audit_apk('/tmp/test-demo.apk')
    assert {'Possible Android debug signing certificate','v1-only signing',
            'SDK present: Firebase','SDK present: AppsFlyer',
            'Native libraries present','Frida marker'}<=_names(f)
    assert m['sdks']==['AppsFlyer','Firebase']
    assert m['native_libraries']['abis']==['arm64-v8a','armeabi-v7a']
    assert all(x['category'] in REMEDIATION and x['fix'] for x in f)
