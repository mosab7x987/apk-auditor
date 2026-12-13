import argparse,io,json,os,sys,zipfile
from .manifest import parse_manifest,build_axml,parse_network_security_config
from .dex import (scan_bytes,scan_text,parse_dex_inventory,summarise_dex,
                  build_dex,parse_dex_method_refs,summarise_dex_api_refs)
from .rules import (load_custom_rules,scan_custom_rules,
                    scan_custom_rules_classes)
from .config import load_config
from .resources import parse_resources_arsc,summarise_resources,build_arsc
from .checks import audit,ORDER
from .signing import inspect_v1,inspect_signing_block,summarise
from .fingerprint import inventory_native
from . import report
from .diff import compare,format_diff

# Resource limits (zip-bomb / hostile-APK guards). Decompressed-size
# caps are checked from ZipInfo.file_size before reading, and enforced
# again while reading in case headers lie. Every limit is adjustable
# per run via CLI flags (--max-*) or the TOML config; the module
# constants below are the defaults. Entries over a cap are skipped
# (and noted where the report has a place for it), except the APK
# file size and zip entry count, which reject the file outright --
# there is no honest partial audit of a file that large/many-entry
# without the operator raising the limit deliberately.
MAX_APK_SIZE=1_000_000_000     # APK file size on disk
MAX_ENTRY_SIZE=60_000_000      # one decompressed zip entry
MAX_TOTAL_SIZE=256_000_000     # all decompressed entries read
MAX_ZIP_ENTRIES=200_000        # entries in the zip central directory
MAX_STRINGS=2_000_000          # DEX string/type table + arsc strings
LIMIT_KEYS=('max_apk_bytes','max_entry_bytes','max_total_bytes',
            'max_zip_entries','max_strings')
_LIMIT_CAPS={'max_apk_bytes':4_294_967_295,'max_entry_bytes':4_294_967_295,
             'max_total_bytes':4_294_967_295,'max_zip_entries':10_000_000,
             'max_strings':100_000_000}

def _limit_defaults():
    # Read at call time so the module constants stay authoritative
    # (and testable) defaults.
    return {'max_apk_bytes':MAX_APK_SIZE,'max_entry_bytes':MAX_ENTRY_SIZE,
            'max_total_bytes':MAX_TOTAL_SIZE,
            'max_zip_entries':MAX_ZIP_ENTRIES,'max_strings':MAX_STRINGS}

def resolve_limits(limits=None):
    """Validate/complete a limits dict; raise ValueError if invalid."""
    out=_limit_defaults()
    for key,value in (limits or {}).items():
        if key not in LIMIT_KEYS:
            raise ValueError('unknown limit %r (allowed: %s)'
                             %(key,', '.join(LIMIT_KEYS)))
        if isinstance(value,bool) or not isinstance(value,int) \
                or not 1<=value<=_LIMIT_CAPS[key]:
            raise ValueError('%s must be an integer between 1 and %d'
                             %(key,_LIMIT_CAPS[key]))
        out[key]=value
    return out

def _read_capped(z,info,limit):
    """Read one zip entry, returning None if it exceeds limit bytes."""
    if info.file_size>limit: return None
    with z.open(info) as fh:
        data=fh.read(limit+1)
    return data if len(data)<=limit else None


def _attach_network_config(z,infos,manifest,total,limits):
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
        if info.file_size>limits['max_entry_bytes'] or total+consumed+info.file_size>limits['max_total_bytes']: continue
        try: data=_read_capped(z,info,min(limits['max_entry_bytes'],limits['max_total_bytes']-total-consumed))
        except Exception: continue
        if data is None: continue
        consumed+=len(data)
        nsc=parse_network_security_config(data)
        if nsc is not None: found.append((name,nsc))
    if len(found)==1:
        manifest['nsc']=found[0][1]; manifest['nsc_source']=found[0][0]
    return consumed


def _collect_signing_and_native(path,z,infos,total,limits):
    """Inventory META-INF v1 files, the v2/v3 signing block, and .so files.

    META-INF reads obey the same zip-bomb caps as scanned entries (an
    oversized cert block is recorded by name, unfingerprinted). Native
    libraries are inventoried from entry metadata only, never read.
    Returns (signing, native, bytes_consumed).
    """
    entries=[]; consumed=0
    for info in infos:
        name=info.filename
        if not (name.startswith('META-INF/') and '/' not in name[9:]): continue
        upper=name.upper()
        if not upper.endswith(('.MF','.SF','.RSA','.DSA','.EC')): continue
        data=None
        if info.file_size<=limits['max_entry_bytes'] and total+consumed+info.file_size<=limits['max_total_bytes']:
            try: data=_read_capped(z,info,min(limits['max_entry_bytes'],limits['max_total_bytes']-total-consumed))
            except Exception: data=None
            if data is not None: consumed+=len(data)
        entries.append((name,data))
    with open(path,'rb') as fh:
        block=inspect_signing_block(fh,os.fstat(fh.fileno()).st_size)
    signing=summarise(inspect_v1(entries),block)
    native=inventory_native([(i.filename,i.file_size) for i in infos])
    return signing,native,consumed

def audit_apk(path,custom_rules=None,limits=None):
    limits=resolve_limits(limits)
    size=os.path.getsize(path)
    if size>limits['max_apk_bytes']:
        raise ValueError('APK is %d bytes, over the %d-byte limit '
                         '(raise with --max-apk-bytes)'
                         %(size,limits['max_apk_bytes']))
    findings=[]; urls=[]; total=0
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        if len(infos)>limits['max_zip_entries']:
            raise ValueError('APK has %d zip entries, over the %d-entry '
                             'limit (raise with --max-zip-entries)'
                             %(len(infos),limits['max_zip_entries']))
        manifest_info=next((i for i in infos if i.filename=='AndroidManifest.xml'),None)
        if manifest_info is None: raise ValueError('APK has no AndroidManifest.xml')
        manifest_data=_read_capped(z,manifest_info,limits['max_entry_bytes'])
        if manifest_data is None: raise ValueError('AndroidManifest.xml exceeds %d-byte size limit'%limits['max_entry_bytes'])
        total+=len(manifest_data)
        manifest=parse_manifest(manifest_data)
        total+=_attach_network_config(z,infos,manifest,total,limits)
        signing,native,used=_collect_signing_and_native(path,z,infos,total,limits)
        total+=used
        manifest['signing']=signing; manifest['native_libraries']=native
        dex_inventories=[]; dex_api_results=[]; resources_info={'present':False}
        for info in infos:
            n=info.filename
            if (n.startswith('classes') and n.endswith('.dex')) or n=='resources.arsc' or n.startswith('assets/'):
                if info.file_size>limits['max_entry_bytes'] or total+info.file_size>limits['max_total_bytes']:
                    if n=='resources.arsc':
                        resources_info={'present':True,'parsed':False,
                            'warnings':['resources.arsc skipped: size cap']}
                    continue
                try: data=_read_capped(z,info,min(limits['max_entry_bytes'],limits['max_total_bytes']-total))
                except Exception: continue
                if data is None: continue
                total+=len(data)
                if n.startswith('classes') and n.endswith('.dex'):
                    inventory=parse_dex_inventory(data,n,limits['max_strings'])
                    dex_inventories.append(inventory)
                    api_refs=parse_dex_method_refs(data,n,limits['max_strings'])
                    dex_api_results.append(api_refs)
                    findings+=api_refs['findings']
                    if custom_rules:
                        hits=scan_custom_rules_classes(
                            custom_rules,inventory.get('class_names') or [],n)
                        findings+=hits
                if n=='resources.arsc':
                    # Decoded string pools first (UTF-16 values are
                    # invisible to the raw byte scan), then the raw
                    # bytes as before for anything outside the pools.
                    # Identical findings from both passes are deduped
                    # below; extracted strings never enter the report.
                    parsed=parse_resources_arsc(data,limits['max_strings'])
                    resources_info=summarise_resources(parsed)
                    if parsed['strings']:
                        joined='\n'.join(parsed['strings'])
                        f,u=scan_text(joined,n)
                        findings+=f; urls+=u
                        if custom_rules:
                            hits=scan_custom_rules(custom_rules,joined,n)
                            findings+=hits
                f,u=scan_bytes(data,n); findings+=f; urls+=u
                if custom_rules:
                    hits=scan_custom_rules(
                        custom_rules,data.decode('latin-1','ignore'),n)
                    findings+=hits
        manifest['dex_inventory']=summarise_dex(dex_inventories)
        manifest['dex_api_refs']=summarise_dex_api_refs(dex_api_results)
        manifest['resources']=resources_info
    # One finding per (type,name,evidence,source): the resources.arsc
    # decoded+raw passes and duplicated multidex strings would
    # otherwise double-report the same redacted evidence.
    seen=set(); deduped=[]
    for f in findings:
        key=(f.get('type'),f.get('name'),f.get('evidence'),f.get('source'))
        if key in seen: continue
        seen.add(key); deduped.append(f)
    findings=deduped
    urls=sorted(set(urls))
    all_f,score,grade=audit(manifest,findings,urls)
    manifest['limits']=limits
    manifest['sdks']=sorted({x['name'].split(': ',1)[1] for x in all_f
                             if x.get('category')=='sdk'})
    if custom_rules is not None:
        manifest['custom_rules']={
            'rules':len(custom_rules),
            'matches':sum(1 for x in all_f if x.get('type')=='custom')}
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
    fake_google='AIza'+('FAKE1234567890'*3)[:35]
    # Structurally real (synthetic) DEX: defined classes across a few
    # packages plus the literal strings the scanner hunts for.
    dex=build_dex(
        ['Lcom/demo/vulnerable/MainActivity;',
         'Lcom/demo/vulnerable/DeepLinkActivity;',
         'Lcom/demo/vulnerable/DataProvider;',
         'Lcom/google/firebase/analytics/FirebaseAnalytics;',
         'Lcom/appsflyer/AppsFlyerLib;'],
        extra_strings=[fake_aws,fake_stripe,
         'api_key="fakefakefake1234"','password="fake-password"',
         'AES/ECB/PKCS5Padding','"MD5"',
         'https://api.demo.example.com/v1/users',
         'http://insecure.demo.example.com/login',
         'aes_key="00112233445566778899aabbccddeeff"',
         'iv="0123456789abcdef"','frida-gadget'],
        # Sensitive API references in the method_ids/type_ids tables.
        method_refs=[('Ljava/lang/Runtime;','exec'),
         ('Ldalvik/system/DexClassLoader;','<init>'),
         ('Landroid/webkit/WebView;','addJavascriptInterface'),
         ('Landroid/webkit/WebView;','setJavaScriptEnabled'),
         ('Landroid/telephony/TelephonyManager;','getDeviceId'),
         ('Ljavax/crypto/spec/DESKeySpec;','<init>'),
         ('Ljavax/crypto/Cipher;','getInstance')])
    # resources.arsc with a UTF-8 global pool and a UTF-16 package pool;
    # the fake Google API key lives in the UTF-16 pool, where a raw
    # byte scan cannot see it -- only string-pool decoding finds it.
    arsc=build_arsc(
        global_pool=('utf-8',['Demo App',
            'https://resources.demo.example.com/config?token=fake-token-value']),
        package_pools=[('utf-16',['app_name','welcome_message',fake_google])],
        package_name='com.demo.vulnerable')
    nsc=build_axml([('network-security-config',{},[
      ('base-config',{'cleartextTrafficPermitted':True},[
        ('trust-anchors',{},[('certificates',{'src':'user'})])]),
      ('debug-overrides',{},[
        ('trust-anchors',{},[('certificates',{'src':'user'})])])])])
    with zipfile.ZipFile(path,'w') as z:
        z.writestr('AndroidManifest.xml',build_axml(elements))
        z.writestr('classes.dex',dex)
        z.writestr('resources.arsc',arsc)
        z.writestr('res/xml/network_security_config.xml',nsc)
        # v1-only signing with a (fake) debug-certificate subject marker.
        z.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\n')
        z.writestr('META-INF/CERT.SF','Signature-Version: 1.0\n')
        z.writestr('META-INF/CERT.RSA',b'\x30\x82fake-pkcs7 CN=Android Debug O=Android C=US')
        z.writestr('lib/arm64-v8a/libdemo.so',b'\x7fELF fake native library')
        z.writestr('lib/armeabi-v7a/libdemo.so',b'\x7fELF fake native library')
    return path

def _load_for_diff(path,custom_rules=None,limits=None):
    """Load an APK or a JSON report into the report-dict shape diff uses."""
    with open(path,'rb') as fh:
        head=fh.read(4096)
    if path.lower().endswith('.json') or head.lstrip()[:1]==b'{':
        doc=json.loads(open(path,encoding='utf-8').read())
        if not isinstance(doc,dict) or 'manifest' not in doc or 'findings' not in doc:
            raise ValueError('%s is not an APK Auditor JSON report'%path)
        return doc
    manifest,findings,score,grade,urls=audit_apk(path,custom_rules,limits)
    return {'manifest':manifest,'findings':findings,'score':score,
            'grade':grade,'urls':urls}

def _run_diff(old_path,new_report,json_path,no_fail,custom_rules=None,limits=None):
    diff=compare(_load_for_diff(old_path,custom_rules,limits),new_report)
    print(format_diff(diff))
    if json_path:
        open(json_path,'w').write(json.dumps(diff,indent=2,default=str))
        print('JSON:',json_path)
    return 1 if diff['regression'] and not no_fail else 0

def _resolve_options(a):
    """Merge --config values under explicit CLI flags; load rules.

    Returns (options, custom_rules). Config path values resolve
    relative to the config file's directory; CLI paths are used as
    given. Raises ValueError/OSError with a user-facing message.
    """
    options={}
    if getattr(a,'config',None):
        config=load_config(a.config)
        base=os.path.dirname(os.path.abspath(a.config))
        for key,value in config.items():
            if key in ('json','html','sarif','rules') \
                    and not os.path.isabs(value):
                value=os.path.join(base,value)
            options[key]=value
    for key in ('json','html','sarif','fail_on','rules','no_fail')+LIMIT_KEYS:
        value=getattr(a,key,None)
        if value is not None: options[key]=value
    # Validate limits early so a bad value is a clean CLI error.
    resolve_limits({k:options[k] for k in LIMIT_KEYS if k in options})
    custom_rules=None
    if options.get('rules'):
        custom_rules=load_custom_rules(options['rules'])
    return options,custom_rules

def _options_limits(options):
    return {k:options[k] for k in LIMIT_KEYS if k in options} or None

def main(argv=None):
    ap=argparse.ArgumentParser(prog='apkauditor',description='Authorized Android APK security auditor')
    sub=ap.add_subparsers(dest='cmd',required=True)
    s=sub.add_parser('scan'); s.add_argument('apk')
    s.add_argument('--diff',metavar='OLD',
        help='compare against an older APK or JSON report; exit non-zero '
             'on regression (see diff subcommand)')
    s.add_argument('--no-fail',action='store_true',default=None,
        help='with --diff: always exit 0, even on regression')
    d=sub.add_parser('demo')
    df=sub.add_parser('diff',help='compare two APKs and/or JSON reports (old new); '
        'exit 1 on regression: score drop, new medium+ finding, new dangerous '
        'permission, newly exported component, or higher permission risk')
    df.add_argument('old'); df.add_argument('new')
    df.add_argument('--json'); df.add_argument('--no-fail',action='store_true',
        default=None,help='always exit 0, even on regression')
    for p in (s,d):
        p.add_argument('--json'); p.add_argument('--html')
        p.add_argument('--sarif',help='write SARIF 2.1.0 results to this path')
        p.add_argument('--fail-on',choices=list(ORDER),metavar='SEVERITY',
            help='exit non-zero if any finding is at this severity or higher '
                 '(critical>high>medium>low>info); for CI gates')
    for p in (s,d,df):
        for flag,key,helptext in (
                ('--max-apk-bytes','max_apk_bytes','reject APK files larger than N bytes'),
                ('--max-entry-bytes','max_entry_bytes','skip zip entries decompressing over N bytes'),
                ('--max-total-bytes','max_total_bytes','cap total decompressed bytes read'),
                ('--max-zip-entries','max_zip_entries','reject APKs with more than N zip entries'),
                ('--max-strings','max_strings','cap DEX string/type tables and resources.arsc strings')):
            p.add_argument(flag,dest=key,type=int,metavar='N',help=helptext+
                ' (default %d)'%_limit_defaults()[key])
        p.add_argument('--rules',metavar='RULES.json',
            help='custom detection rules (JSON regex rules over strings/classes)')
        p.add_argument('--config',metavar='CONFIG.toml',
            help='TOML config for common options; CLI flags override it')
    a=ap.parse_args(argv)
    try:
        options,custom_rules=_resolve_options(a)
    except (ValueError,OSError) as exc:
        print('error: %s'%exc,file=sys.stderr)
        return 2
    limits=_options_limits(options)
    try:
        return _dispatch(a,options,custom_rules,limits)
    except (ValueError,OSError,zipfile.BadZipFile) as exc:
        print('error: %s'%exc,file=sys.stderr)
        return 2

def _dispatch(a,options,custom_rules,limits):
    if a.cmd=='diff':
        return _run_diff(a.old,_load_for_diff(a.new,custom_rules,limits),
                         options.get('json'),options.get('no_fail'),
                         custom_rules,limits)
    path=a.apk if a.cmd=='scan' else build_demo_apk('/tmp/apkauditor-demo.apk')
    manifest,findings,score,grade,urls=audit_apk(path,custom_rules,limits)
    print(report.terminal(manifest,findings,score,grade,urls))
    if options.get('json'):
        open(options['json'],'w').write(report.to_json(manifest,findings,score,grade,urls))
        print('JSON:',options['json'])
    if options.get('html'):
        open(options['html'],'w').write(report.to_html(manifest,findings,score,grade,urls))
        print('HTML:',options['html'])
    if options.get('sarif'):
        open(options['sarif'],'w').write(report.to_sarif(
            manifest,findings,score,grade,urls,
            artifact=os.path.basename(path)))
        print('SARIF:',options['sarif'])
    if getattr(a,'diff',None):
        rc=_run_diff(a.diff,{'manifest':manifest,'findings':findings,
                             'score':score,'grade':grade,'urls':urls},
                     None,options.get('no_fail'),custom_rules,limits)
        if rc: return rc
    fail_on=options.get('fail_on')
    if fail_on and any(ORDER[x['severity']]<=ORDER[fail_on] for x in findings):
        print('FAIL: findings at or above %s severity'%fail_on)
        return 1
    return 0
if __name__=='__main__': sys.exit(main())
