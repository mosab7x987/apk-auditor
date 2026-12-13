"""Synthetic benchmark cases with known ground truth (v1.6.0).

Each case is a locally built APK (binary manifest via the project's
own AXML builder, synthetic DEX/ARSC where needed) plus two label
sets, where a label is a finding *name*:

- ``present``: labels a correct audit must report (miss = FN);
- ``absent``:  labels a correct audit must not report (hit = FP).

Labels not listed for a case are not scored for that case (the
runner reports how many unlabelled findings each case produced, so
the exclusion is visible rather than hidden). Scoring is at label
level, not instance level: two exported activities are one label.

All "secrets" below are synthetic format-matching fakes. Some cases
are deliberately adversarial against the tool itself: public-by-
design values and benign lookalikes that the detector is known to
flag (counted as FP), and split/encoded/renamed material it cannot
see (counted as FN). They stay in the corpus so the published
precision/recall numbers include the known weaknesses instead of
only the cases the tool was built to pass.
"""
import io,zipfile
from apkauditor.manifest import build_axml
from apkauditor.dex import build_dex
from apkauditor.resources import build_arsc

_CLEAN_APP={'debuggable':False,'allowBackup':False,
            'usesCleartextTraffic':False}
_SIGNING={'META-INF/MANIFEST.MF':'Manifest-Version: 1.0\n',
          'META-INF/CERT.SF':'Signature-Version: 1.0\n',
          'META-INF/CERT.RSA':b'\x30\x82fake-pkcs7 CN=Example Release O=Example C=US'}
_NSC_CLEAN=build_axml([('network-security-config',{},[
    ('base-config',{'cleartextTrafficPermitted':False},[
        ('trust-anchors',{},[('certificates',{'src':'system'})])]),
    ('pin-set',{},[('pin',{'digest':'SHA-256'})])])])

def _manifest(perms=(),app=None,children=(),min_sdk=24,target_sdk=34,
              extra=(),package='com.example.bench'):
    attrs=dict(_CLEAN_APP); attrs.update(app or {})
    attrs={k:v for k,v in attrs.items() if v is not None}
    elements=[('manifest',{'package':package,'versionName':'1.0',
                           'versionCode':1}),
              ('uses-sdk',{'minSdkVersion':min_sdk,
                           'targetSdkVersion':target_sdk})]
    elements+=list(extra)
    elements+=[('uses-permission',{'name':'android.permission.'+p})
               for p in perms]
    elements.append(('application',attrs,list(children)))
    return build_axml(elements)

def _apk(manifest,entries=None,signing=True):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        z.writestr('AndroidManifest.xml',manifest)
        for name,data in (entries or {}).items(): z.writestr(name,data)
        if signing:
            for name,data in _SIGNING.items(): z.writestr(name,data)
    return buf.getvalue()

def _dex(strings=(),classes=('Lcom/example/bench/MainActivity;',),
         method_refs=()):
    return build_dex(list(classes),extra_strings=list(strings),
                     method_refs=list(method_refs))

def _case(name,description,apk,present,absent):
    return {'name':name,'description':description,'apk':apk,
            'present':set(present),'absent':set(absent)}

def cases():
    out=[]
    # 1. Clean app: nothing to flag except signing presence.
    out.append(_case(
        'clean-app','Hardened manifest, pinned NSC, no secrets',
        _apk(_manifest(perms=['INTERNET'],
                       app={'networkSecurityConfig':'@xml/nsc'},
                       children=[('activity',{'name':'.Main',
                                              'exported':False})]),
             {'res/xml/nsc.xml':_NSC_CLEAN,
              'classes.dex':_dex(['https://api.example.com/v1',
                                  'AES/GCM/NoPadding'])}),
        present={'Signing signature present'},
        absent={'Debuggable build','Backup allowed',
                'Cleartext traffic allowed','No network security config',
                'No certificate pinning','No signing signature found',
                'Exported activity without permission',
                'Dangerous permission: CAMERA','AWS access key',
                'ECB mode','MD5 digest'}))
    # 2. Dangerous manifest, explicit attributes.
    out.append(_case(
        'dangerous-manifest','Debuggable/testOnly/backup/cleartext + SMS',
        _apk(_manifest(perms=['INTERNET','SEND_SMS','READ_SMS'],
                       app={'debuggable':True,'testOnly':True,
                            'allowBackup':True,
                            'usesCleartextTraffic':True},
                       min_sdk=21,target_sdk=30)),
        present={'Debuggable build','Test-only build','Backup allowed',
                 'Cleartext traffic allowed',
                 'Dangerous permission: SEND_SMS',
                 'Dangerous permission: READ_SMS',
                 'Combined permission risk: high (63/100)',
                 'Very old minSdk','Outdated targetSdk',
                 'No network security config'},
        absent={'Backup allowed by default',
                'Cleartext traffic allowed by default',
                'Dangerous permission: CAMERA'}))
    # 3. Platform defaults (attributes absent, old targetSdk).
    out.append(_case(
        'manifest-defaults','allowBackup/cleartext absent, targetSdk 27',
        _apk(_manifest(app={'allowBackup':None,
                                   'usesCleartextTraffic':None},
                       target_sdk=27,
                       min_sdk=24)),
        present={'Backup allowed by default',
                 'Cleartext traffic allowed by default',
                 'Outdated targetSdk'},
        absent={'Backup allowed','Cleartext traffic allowed',
                'Debuggable build'}))
    # 4. Exported components: unguarded, weak guard, partial provider.
    out.append(_case(
        'exported-components','Unguarded/weakly-guarded/partial exports',
        _apk(_manifest(
            extra=[('permission',{'name':'com.example.bench.WEAK',
                                  'protectionLevel':'normal'}),
                   ('permission',{'name':'com.example.bench.STRONG',
                                  'protectionLevel':'signature'})],
            children=[
                ('activity',{'name':'.Open','exported':True}),
                ('service',{'name':'.Sync','exported':True,
                            'permission':'com.example.bench.WEAK'}),
                ('provider',{'name':'.Data','exported':True,
                              'readPermission':'com.example.bench.STRONG'}),
                ('provider',{'name':'.Safe','exported':True,
                              'permission':'com.example.bench.STRONG'}),
                ('receiver',{'name':'.Boot','exported':False})])),
        present={'Exported activity without permission',
                 'Exported service guarded by weak permission',
                 'Exported provider partially protected'},
        absent={'Exported receiver without permission',
                'Exported provider without permission',
                'Exported service without permission'}))
    # 5. Exported inferred from intent-filter (targetSdk < 31).
    out.append(_case(
        'exported-inferred','Intent-filter, no exported attr, target 30',
        _apk(_manifest(target_sdk=30,children=[
            ('activity',{'name':'.Legacy'},[
                ('intent-filter',{},[
                    ('action',{'name':'android.intent.action.VIEW'}),
                    ('category',{'name':'android.intent.category.DEFAULT'})])])])),
        present={'Exported activity without permission',
                 'Outdated targetSdk'},
        absent={'Browsable custom-scheme deep link'}))
    # 6. Deep links of every flavour.
    def link(name,scheme,host,auto=False):
        return ('activity',{'name':name,'exported':True},[
            ('intent-filter',{'autoVerify':True} if auto else {},[
                ('action',{'name':'android.intent.action.VIEW'}),
                ('category',{'name':'android.intent.category.BROWSABLE'}),
                ('category',{'name':'android.intent.category.DEFAULT'}),
                ('data',{'scheme':scheme,'host':host})])])
    out.append(_case(
        'deep-links','Custom scheme, http, https, verified https',
        _apk(_manifest(children=[
            link('.Custom','benchapp','open'),
            link('.Http','http','example.com'),
            link('.Https','https','example.com'),
            link('.Verified','https','verified.example.com',auto=True)])),
        present={'Browsable custom-scheme deep link',
                 'Browsable http deep link',
                 'Browsable deep link without autoVerify',
                 'Verified app link declared',
                 'Exported activity without permission'},
        absent={'Debuggable build'}))
    # 7. Bad network security config.
    nsc_bad=build_axml([('network-security-config',{},[
        ('base-config',{'cleartextTrafficPermitted':True},[
            ('trust-anchors',{},[('certificates',{'src':'user'}),
                                 ('certificates',{'src':'system'})])]),
        ('debug-overrides',{},[
            ('trust-anchors',{},[('certificates',{'src':'user'})])])])])
    out.append(_case(
        'nsc-bad','Cleartext + user CAs + debug overrides, no pinning',
        _apk(_manifest(app={'networkSecurityConfig':'@xml/nsc'}),
             {'res/xml/nsc.xml':nsc_bad}),
        present={'Cleartext permitted in network config',
                 'User-installed CAs trusted',
                 'Debug overrides in network config',
                 'No certificate pinning'},
        absent={'No network security config',
                'Network security config not inspected'}))
    # 8. Format-matching synthetic secrets in DEX strings.
    fake_jwt=('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'
              '.eyJzdWIiOiJiZW5jaCJ9.synthetic-signature-value')
    out.append(_case(
        'secrets-formats','Known credential formats in DEX strings',
        _apk(_manifest(),{'classes.dex':_dex([
            'AKIA'+'FAKE1234567890AB',
            'AIza'+('FAKE1234567890'*3)[:35],
            'sk_'+'live_FAKEFAKEFAKE1234',
            'ghp_'+'FAKE'*8,
            fake_jwt,
            '-----BEGIN RSA PRIVATE KEY-----',
            'https://hooks.slack.com/services/T000FAKE/B000FAKE/FAKEFAKE',
            'mongodb://bench:fake-password@db.example.com/app'])}),
        present={'AWS access key','Google API key','Stripe live key',
                 'GitHub token','JWT','Private key block','Slack webhook',
                 'MongoDB URI'},
        absent={'Stripe publishable key','Firebase URL','S3 bucket URL',
                'Hardcoded password'}))
    # 9. Labelled secrets + fixed key/IV heuristics.
    out.append(_case(
        'secrets-labelled','password=/api_key=/bearer/fixed key+IV',
        _apk(_manifest(),{'classes.dex':_dex([
            'password="fake-password-123"',
            'api_key="fakefakefake1234"',
            'Authorization: Bearer fakefakefake1234567890',
            'aes_key="00112233445566778899aabbccddeeff"',
            'iv="0123456789abcdef"'])}),
        present={'Hardcoded password','Hardcoded API key','Bearer token',
                 'Hardcoded key material (heuristic)',
                 'Hardcoded IV material (heuristic)'},
        absent={'AWS access key','Generic high-entropy secret'}))
    # 10. Benign high-entropy / placeholder strings: must stay quiet.
    out.append(_case(
        'benign-entropy','Hashes, UUID, base64, placeholders, GCM',
        _apk(_manifest(),{'classes.dex':_dex([
            'checksum e3b0c44298fc1c149afbf4c8996fb924'
            '27ae41e4649b934ca495991b7852b855',
            'id 550e8400-e29b-41d4-a716-446655440000',
            'data iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
            'api_key="your_api_key_here_1234"',
            'password="example-password-123"',
            'pk_test_51H7exampleFAKEFAKE1234',
            'AES/GCM/NoPadding','SHA-256',
            'cache_key="e3b0c44298fc1c149afbf4c8996fb924"'])}),
        present={'Signing signature present'},
        absent={'Hardcoded API key','Hardcoded password',
                'Stripe publishable key','Stripe live key','ECB mode',
                'MD5 digest','Generic high-entropy secret',
                'Hardcoded key material (heuristic)','JWT'}))
    # 11. Known false positives: public-by-design / benign context.
    # Ground truth is "benign"; every hit here counts as FP on purpose.
    out.append(_case(
        'known-false-positives',
        'Public-by-design values and benign lookalikes (expected FP)',
        _apk(_manifest(),{'classes.dex':_dex([
            'https://bench-app.firebaseio.com',
            'https://bench-assets.s3.us-east-1.amazonaws.com/logo.png',
            'pk_live_51H7FAKEFAKEFAKE123456',
            # The public jwt.io example token.
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0'
            '.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
            '"MD5"','HostnameVerifier','java.util.Random',
            'token="dGVzdC10b2tlbi12YWx1ZS1mb3ItdWk"',
            'frida-gadget'])}),
        present={'Signing signature present'},
        absent={'Firebase URL','S3 bucket URL','Stripe publishable key',
                'JWT','MD5 digest','Hostname verifier bypass',
                'Insecure random','Generic high-entropy secret',
                'Frida marker'}))
    # 12. Known false negatives: split/encoded secrets (expected FN).
    out.append(_case(
        'known-false-negatives',
        'Split/base64-encoded secrets a string scan cannot see (expected FN)',
        _apk(_manifest(),{'classes.dex':_dex([
            'AKIA','FAKE1234567890AB',
            'QUtJQUZBS0UxMjM0NTY3ODkwQUI=',
            'sk_','live_FAKEFAKEFAKE1234'])}),
        present={'AWS access key','Stripe live key'},
        absent={'Google API key','GitHub token'}))
    # 13. Crypto/WebView misuse string literals.
    out.append(_case(
        'crypto-misuse','ECB/DES/MD5/SHA-1/trust-all/JS bridge literals',
        _apk(_manifest(),{'classes.dex':_dex([
            'AES/ECB/PKCS5Padding','DES/CBC/PKCS5Padding','"MD5"',
            '"SHA-1"','X509TrustManager','addJavascriptInterface',
            'setJavaScriptEnabled','Runtime.exec'])}),
        present={'ECB mode','DES cipher','MD5 digest','SHA-1 digest',
                 'Trust-all certificates','WebView JS interface',
                 'WebView JS enabled','Runtime exec'},
        absent={'Hostname verifier bypass','Insecure random'}))
    # 14. DEX method/type API references (structural).
    out.append(_case(
        'dex-api-refs','Sensitive API references in method/type tables',
        _apk(_manifest(),{'classes.dex':_dex(
            method_refs=[('Ljava/lang/Runtime;','exec'),
                         ('Ldalvik/system/DexClassLoader;','<init>'),
                         ('Landroid/webkit/WebView;','addJavascriptInterface'),
                         ('Landroid/telephony/TelephonyManager;','getDeviceId'),
                         ('Ljavax/crypto/Cipher;','getInstance'),
                         ('Landroid/provider/Settings$Secure;','getString'),
                         ('Ljavax/crypto/spec/DESKeySpec;','<init>')])}),
        present={'Command execution API reference',
                 'Dynamic code loading API reference',
                 'WebView JavaScript bridge API reference',
                 'Device identifier API reference',
                 'Cipher API reference (algorithm not visible)',
                 'Settings.Secure lookup API reference',
                 'Weak DES key spec reference'},
        absent={'WebView JS interface','Runtime exec','ECB mode'}))
    # 15. SDK fingerprinting: present SDKs.
    out.append(_case(
        'sdk-present','Firebase + AppsFlyer classes packaged',
        _apk(_manifest(),{'classes.dex':_dex(classes=[
            'Lcom/example/bench/MainActivity;',
            'Lcom/google/firebase/analytics/FirebaseAnalytics;',
            'Lcom/appsflyer/AppsFlyerLib;'])}),
        present={'SDK present: Firebase','SDK present: AppsFlyer'},
        absent={'SDK present: Facebook SDK','SDK present: Adjust'}))
    # 16. SDK lookalike (TN) + shaded/renamed SDK (expected FN).
    out.append(_case(
        'sdk-lookalike-and-shaded',
        'com.facebooker is not Facebook; shaded Firebase is invisible',
        _apk(_manifest(),{'classes.dex':_dex(classes=[
            'Lcom/example/bench/MainActivity;',
            'Lcom/facebooker/app/Main;',
            'Lcom/example/shaded/firebase/FirebaseAnalytics;'])}),
        present={'SDK present: Firebase'},
        absent={'SDK present: Facebook SDK'}))
    # 17. Unsigned APK.
    out.append(_case(
        'signing-unsigned','No META-INF, no signing block',
        _apk(_manifest(),signing=False),
        present={'No signing signature found'},
        absent={'Signing signature present','v1-only signing',
                'Possible Android debug signing certificate'}))
    # 18. Debug certificate + v1-only signing.
    out.append(_case(
        'signing-debug-v1only','Android Debug subject, v1 only',
        _apk(_manifest(),{'META-INF/MANIFEST.MF':'Manifest-Version: 1.0\n',
                          'META-INF/CERT.SF':'Signature-Version: 1.0\n',
                          'META-INF/CERT.RSA':
                              b'\x30\x82fake CN=Android Debug O=Android'},
             signing=False),
        present={'Signing signature present','v1-only signing',
                 'Possible Android debug signing certificate'},
        absent={'No signing signature found',
                'Incomplete v1 signature files'}))
    # 19. Incomplete v1 signature files.
    out.append(_case(
        'signing-incomplete','Certificate block without .MF/.SF',
        _apk(_manifest(),{'META-INF/CERT.RSA':b'\x30\x82fake CN=Example'},
             signing=False),
        present={'Incomplete v1 signature files'},
        absent={'No signing signature found'}))
    # 20. Native: 32-bit only + protection filename.
    out.append(_case(
        'native-32bit-protection','armeabi-v7a PairIP-named library',
        _apk(_manifest(),{'lib/armeabi-v7a/libpairipcore.so':b'\x7fELF fake'}),
        present={'Native libraries present','No 64-bit native library',
                 'Known protection/packer library filename'},
        absent={'No known protection library filename observed'}))
    # 21. Native: 64-bit benign library.
    out.append(_case(
        'native-64bit-benign','arm64-v8a ordinary library',
        _apk(_manifest(),{'lib/arm64-v8a/libbench.so':b'\x7fELF fake'}),
        present={'Native libraries present',
                 'No known protection library filename observed'},
        absent={'No 64-bit native library',
                'Known protection/packer library filename'}))
    # 22. Secret in UTF-16 resources.arsc pool.
    arsc=build_arsc(global_pool=('utf-8',['Bench App']),
                    package_pools=[('utf-16',['app_name',
                        'AIza'+('FAKE1234567890'*3)[:35]])],
                    package_name='com.example.bench')
    out.append(_case(
        'resources-utf16-secret','Google API key in UTF-16 arsc pool',
        _apk(_manifest(),{'resources.arsc':arsc}),
        present={'Google API key'},
        absent={'AWS access key'}))
    # 23. Permission combination risk.
    out.append(_case(
        'permission-combos','Camera + microphone + precise location',
        _apk(_manifest(perms=['CAMERA','RECORD_AUDIO',
                              'ACCESS_FINE_LOCATION'])),
        present={'Dangerous permission: CAMERA',
                 'Dangerous permission: RECORD_AUDIO',
                 'Dangerous permission: ACCESS_FINE_LOCATION',
                 'Combined permission risk: very high (70/100)'},
        absent={'Dangerous permission: SEND_SMS',
                'Dangerous permission: READ_CONTACTS'}))
    # 24. Secret in assets.
    out.append(_case(
        'assets-secret','Stripe live key in assets/config.json',
        _apk(_manifest(),{'assets/config.json':
                          '{"key":"sk_'+'live_FAKEFAKEFAKE1234"}'}),
        present={'Stripe live key'},
        # The fixed-key heuristic also fires on the "key": label --
        # a mislabelled duplicate, counted as FP.
        absent={'AWS access key','Hardcoded API key',
                'Hardcoded key material (heuristic)'}))
    return out
