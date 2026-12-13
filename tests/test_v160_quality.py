"""v1.6.0 quality release: confidence, benchmarks, resource limits,
and edge cases (corrupt/oversized/malformed inputs, invalid rules
and config, benchmark false positives). All fixtures are synthetic
and local; no network, no real APKs, no real secrets.
"""
import json,os,re,struct,sys,zipfile
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..'))
sys.path.insert(0,os.path.join(os.path.dirname(__file__),'..','benchmarks'))
import apkauditor
from apkauditor import report
from apkauditor.cli import audit_apk,build_demo_apk,main as cli_main,resolve_limits
from apkauditor.confidence import CONFIDENCE_LEVELS,classify
from apkauditor.config import parse_config_text
from apkauditor.dex import build_dex,parse_dex_inventory,parse_dex_method_refs,scan_text
from apkauditor.diff import compare
from apkauditor.manifest import build_axml,parse_manifest
from apkauditor.resources import build_arsc,parse_resources_arsc
from apkauditor.rules import parse_custom_rules

_MANIFEST=build_axml([('manifest',{'package':'com.example.edge',
                                   'versionName':'1.0'}),
    ('uses-sdk',{'minSdkVersion':24,'targetSdkVersion':34}),
    ('application',{'debuggable':False,'allowBackup':False,
                    'usesCleartextTraffic':False},
     [('activity',{'name':'.Main','exported':False})])])

def _write_apk(path,entries):
    with zipfile.ZipFile(str(path),'w') as z:
        for name,data in entries.items(): z.writestr(name,data)
    return str(path)

def _names(findings): return {f['name'] for f in findings}

# --- confidence -------------------------------------------------------

def test_version_is_160():
    assert apkauditor.__version__=='1.6.0'

def test_every_finding_has_confidence(tmp_path):
    build_demo_apk(str(tmp_path/'demo.apk'))
    m,f,score,g,urls=audit_apk(str(tmp_path/'demo.apk'))
    assert f
    for x in f:
        assert x['confidence'] in CONFIDENCE_LEVELS,x
        assert x['confidence_reason'] and x['verification'],x
    doc=json.loads(report.to_json(m,f,score,g,urls))
    assert sum(doc['summary']['by_confidence'].values())==len(f)
    assert all(x['confidence'] in CONFIDENCE_LEVELS
               for x in doc['findings'])
    page=report.to_html(m,f,score,g,urls)
    assert 'id="f-confidence"' in page and 'data-confidence=' in page
    sarif=json.loads(report.to_sarif(m,f,score,g,urls))
    for result in sarif['runs'][0]['results']:
        props=result['properties']
        assert props['confidence'] in CONFIDENCE_LEVELS
        assert props['confidence_reason'] and props['verification']
        assert 'Confidence:' in result['message']['text']
    assert 'By confidence:' in report.terminal(m,f,score,g,urls)

def test_confidence_classification_honesty():
    def conf(**kw):
        base={'name':'x','category':'manifest','type':'manifest',
              'severity':'high','detail':'','fix':'f','source':'s'}
        base.update(kw); return classify(base)[0]
    assert conf(name='Debuggable build')=='confirmed'
    assert conf(name='Dangerous permission: SEND_SMS',
                category='permission')=='confirmed'
    assert conf(name='AWS access key',category='secret',
                type='secret')=='likely'          # liveness untested
    assert conf(name='Private key block',category='secret',
                type='secret')=='confirmed'
    assert conf(name='Stripe publishable key',category='secret',
                type='secret')=='needs-review'    # public by design
    assert conf(name='Hardcoded key material (heuristic)',
                category='crypto',type='crypto')=='needs-review'
    assert conf(name='Frida marker',category='hardening',
                type='hardening')=='needs-review'
    assert conf(name='Custom rule x: y',category='custom',
                type='custom')=='needs-review'
    assert conf(name='Exported activity without permission',
                category='component',
                detail='.Main (exported inferred from intent-filter; '
                       'targetSdk<31 default)')=='likely'
    assert conf(name='Backup allowed by default')=='likely'
    assert conf(name='Command execution API reference',
                category='code-execution',type='dex-api')=='confirmed'
    assert conf(name='Cipher API reference (algorithm not visible)',
                category='crypto',type='dex-api')=='needs-review'
    assert conf(name='No network security config',
                category='network')=='needs-review'
    assert conf(name='SDK present: Firebase',category='sdk',
                type='sdk')=='confirmed'

def test_confidence_rendered_for_handbuilt_findings_and_scrubbed():
    m={'package':'com.x','version_name':'1','min_sdk':24,'target_sdk':34,
       'permissions':[],'components':[]}
    secret='AKIA'+'FAKE1234567890AB'
    findings=[{'name':'AWS access key','severity':'critical',
               'category':'secret','type':'secret','source':'classes.dex',
               'detail':secret+' in classes.dex','fix':'rotate'}]
    doc=json.loads(report.to_json(m,findings,50,'D',[]))
    x=doc['findings'][0]
    assert x['confidence']=='likely' and x['confidence_reason']
    assert 'FAKE1234567890AB' not in json.dumps(doc)
    assert 'FAKE1234567890AB' not in report.to_html(m,findings,50,'D',[])
    assert 'FAKE1234567890AB' not in report.to_sarif(m,findings,50,'D',[])

def test_diff_old_report_without_confidence(tmp_path):
    build_demo_apk(str(tmp_path/'demo.apk'))
    m,f,score,g,urls=audit_apk(str(tmp_path/'demo.apk'))
    new=json.loads(report.to_json(m,f,score,g,urls))
    old=json.loads(report.to_json(m,f,score,g,urls))
    for x in old['findings']:  # simulate a pre-1.6.0 report
        for key in ('confidence','confidence_reason','verification'):
            x.pop(key,None)
    diff=compare(old,new)
    assert diff['findings']['added']==[]
    assert diff['findings']['removed']==[]
    assert diff['regression'] is False

# --- placeholder false positives (benchmark-driven fix) ---------------

def test_placeholder_values_not_flagged_but_real_ones_are():
    for text in ('api_key="your_api_key_here_1234"',
                 'password="example-password-123"',
                 'api_key="placeholder-value-1234"',
                 'password="changeme-please-123"'):
        f,_u=scan_text(text,'classes.dex')
        assert not [x for x in f if x['type']=='secret'],text
    for text,name in (('password="fake-password-123"','Hardcoded password'),
                      ('password="test1234"','Hardcoded password'),
                      ('api_key="fakefakefake1234"','Hardcoded API key')):
        f,_u=scan_text(text,'classes.dex')
        assert name in _names(f),text

def test_benign_high_entropy_strings_stay_quiet():
    text=('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 '
          '550e8400-e29b-41d4-a716-446655440000 '
          'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')
    f,_u=scan_text(text,'classes.dex')
    assert f==[]

# --- benchmarks --------------------------------------------------------

def test_benchmark_metrics_and_doc_in_sync():
    from run_benchmarks import run
    rows,m=run()
    assert m['cases']>=24
    assert m['precision']>=0.85 and m['recall']>=0.93,m
    # Known weaknesses stay in the corpus, not tuned away.
    fp_cases={r['case'] for r in rows if r['fp']}
    fn_cases={r['case'] for r in rows if r['fn']}
    assert 'known-false-positives' in fp_cases
    assert 'known-false-negatives' in fn_cases
    doc=open(os.path.join(os.path.dirname(__file__),'..',
                          'BENCHMARKS.md'),encoding='utf-8').read()
    match=re.search(r'TP / FP / FN / TN \| (\d+) / (\d+) / (\d+) / (\d+)',
                    doc)
    assert match,'BENCHMARKS.md headline numbers missing'
    assert tuple(int(match.group(i)) for i in range(1,5))==(
        m['tp'],m['fp'],m['fn'],m['tn']),(
        'BENCHMARKS.md is stale; regenerate with '
        'python3 benchmarks/run_benchmarks.py --write')

# --- corrupt / malformed inputs ----------------------------------------

def test_corrupt_and_empty_apk_cli_errors(tmp_path):
    for name,data in (('empty.apk',b''),('junk.apk',b'not a zip at all'),
                      ('trunc.apk',b'PK\x03\x04'+b'\x00'*10)):
        path=tmp_path/name; path.write_bytes(data)
        assert cli_main(['scan',str(path)])==2,name
    assert cli_main(['scan',str(tmp_path/'missing.apk')])==2

def test_zip_without_manifest_and_garbage_manifest(tmp_path):
    path=_write_apk(tmp_path/'a.apk',{'classes.dex':b'dex\n035\x00'})
    assert cli_main(['scan',path])==2
    path=_write_apk(tmp_path/'b.apk',
                    {'AndroidManifest.xml':b'\x03\x00garbagegarbage'})
    assert cli_main(['scan',path])==2
    path=_write_apk(tmp_path/'c.apk',
                    {'AndroidManifest.xml':b'<manifest><unclosed>'})
    assert cli_main(['scan',path])==2

def test_empty_and_huge_entries_do_not_crash(tmp_path):
    path=_write_apk(tmp_path/'a.apk',{
        'AndroidManifest.xml':_MANIFEST,'classes.dex':b'',
        'resources.arsc':b'','assets/empty.txt':b'',
        'assets/big.txt':b'A'*2_000_000})
    m,f,score,g,urls=audit_apk(path)
    assert m['package']=='com.example.edge'
    assert cli_main(['scan',path])==0

def test_zip_bomb_and_entry_count_limits(tmp_path):
    # Highly compressible 5 MB entry: tiny on disk, over a small cap.
    path=_write_apk(tmp_path/'bomb.apk',{
        'AndroidManifest.xml':_MANIFEST,
        'classes.dex':b'AKIA'+b'FAKE1234567890AB'+b'\x00'*5_000_000})
    m,f,score,g,urls=audit_apk(path,limits={'max_entry_bytes':100_000})
    assert 'AWS access key' not in _names(f)  # skipped, not read
    m,f,score,g,urls=audit_apk(path)
    assert 'AWS access key' in _names(f)
    many=_write_apk(tmp_path/'many.apk',dict(
        [('AndroidManifest.xml',_MANIFEST)]+
        [('assets/f%d.txt'%i,b'x') for i in range(50)]))
    try:
        audit_apk(many,limits={'max_zip_entries':10}); assert False
    except ValueError as exc:
        assert 'zip entries' in str(exc)
    assert cli_main(['scan',many,'--max-zip-entries','10'])==2
    assert cli_main(['scan',many,'--max-apk-bytes','10'])==2
    assert cli_main(['scan',many,'--max-apk-bytes','0'])==2
    assert cli_main(['scan',many,'--max-total-bytes','10'])==0  # skips

def test_resolve_limits_validation():
    assert resolve_limits()['max_entry_bytes']==60_000_000
    for bad in ({'max_apk_bytes':0},{'max_apk_bytes':-1},
                {'max_strings':'many'},{'max_strings':True},
                {'nope':1},{'max_zip_entries':10**12}):
        try:
            resolve_limits(bad); assert False,bad
        except ValueError: pass

def test_max_strings_caps_arsc_and_dex(tmp_path):
    arsc=build_arsc(global_pool=('utf-8',['s%d'%i for i in range(50)]),
                    package_name='com.example.edge')
    parsed=parse_resources_arsc(arsc,max_strings=5)
    assert len(parsed['strings'])==5 and parsed['truncated']
    dex=build_dex(['Lcom/example/edge/Main;'],
                  extra_strings=['s%d'%i for i in range(50)])
    inv=parse_dex_inventory(dex,'classes.dex',max_strings=5)
    assert inv['valid'] is False and 'cap' in inv['reason']
    refs=parse_dex_method_refs(dex,'classes.dex',max_strings=5)
    assert refs['valid'] is False

def test_malformed_dex_variants(tmp_path):
    good=build_dex(['Lcom/example/edge/Main;'])
    variants=[b'',b'dex\n',b'not dex at all'+b'\x00'*200,
              good[:60],                       # truncated header
              bytearray(good),bytearray(good),bytearray(good)]
    struct.pack_into('<I',variants[4],40,0x78563412)   # reverse endian
    struct.pack_into('<I',variants[5],56,10**9)        # string count lie
    struct.pack_into('<I',variants[6],96,10**9)        # class count lie
    for i,data in enumerate(variants):
        inv=parse_dex_inventory(bytes(data),'classes.dex')
        assert inv['valid'] is False,i
        refs=parse_dex_method_refs(bytes(data),'classes.dex')
        # Variant 6 lies only about class_defs, which the method/type
        # parser does not read; it stays valid there by design.
        assert refs['valid'] is (i==6),i
        path=_write_apk(tmp_path/('d%d.apk'%i),
                        {'AndroidManifest.xml':_MANIFEST,
                         'classes.dex':bytes(data)})
        m,f,score,g,urls=audit_apk(path)  # audit completes, notes it
        assert m['dex_inventory']['malformed'],i

def test_malformed_arsc_variants(tmp_path):
    good=build_arsc(global_pool=('utf-8',['hello']),
                    package_name='com.example.edge')
    variants=[b'',b'\x02\x00',b'junkjunkjunk',good[:10]]
    lying=bytearray(good)
    struct.pack_into('<I',lying,4,10**9)  # declared size lie
    variants.append(bytes(lying))
    for i,data in enumerate(variants):
        parsed=parse_resources_arsc(data)  # never raises
        assert 'strings' in parsed
        path=_write_apk(tmp_path/('r%d.apk'%i),
                        {'AndroidManifest.xml':_MANIFEST,
                         'resources.arsc':data})
        audit_apk(path)

def test_malformed_manifest_variants():
    for data in (b'',b'\x03\x00',_MANIFEST[:20],
                 b'<manifest package="com.x"></manifest>'):
        try:
            m=parse_manifest(data)
            assert isinstance(m,dict)
        except Exception:
            pass  # raising is acceptable; crashing the CLI is not
            # (covered by test_zip_without_manifest_and_garbage_manifest)

# --- invalid rules / config ---------------------------------------------

def test_invalid_custom_rules():
    bad_docs=[
        'not a list',{'rules':'nope'},{'rules':[],'extra':1},
        [{'id':'Bad ID','pattern':'x','severity':'high',
          'recommendation':'r'}],
        [{'id':'ok-id','pattern':'[unclosed','severity':'high',
          'recommendation':'r'}],
        [{'id':'ok-id','pattern':'x*','severity':'high',
          'recommendation':'r'}],                      # matches empty
        [{'id':'ok-id','pattern':'x','severity':'severe',
          'recommendation':'r'}],
        [{'id':'ok-id','pattern':'x','severity':'high',
          'recommendation':'r','unknown':1}],
        [{'id':'dup','pattern':'x','severity':'high','recommendation':'r'},
         {'id':'dup','pattern':'y','severity':'low','recommendation':'r'}],
        [{'id':'ok-id','pattern':'x'*600,'severity':'high',
          'recommendation':'r'}],
        [{'id':'ok-id','pattern':'x','severity':'high'}],  # no recommendation
    ]
    for doc in bad_docs:
        try:
            parse_custom_rules(doc); assert False,doc
        except ValueError: pass

def test_invalid_config_and_limit_keys():
    for text in ('unknown_key = "x"\n','fail_on = "severe"\n',
                 'max_apk_bytes = -5\n','max_apk_bytes = "big"\n',
                 'max_strings = 1.5\n','max_zip_entries = 0\n',
                 'no_fail = "yes"\n','this is not toml\n',
                 'json = "a"\njson = "b"\n'):
        try:
            parse_config_text(text); assert False,text
        except ValueError: pass
    cfg=parse_config_text('max_apk_bytes = 1000\nmax_strings = 500\n')
    assert cfg=={'max_apk_bytes':1000,'max_strings':500}

def test_config_limits_and_cli_override(tmp_path):
    path=_write_apk(tmp_path/'a.apk',{'AndroidManifest.xml':_MANIFEST})
    cfg=tmp_path/'cfg.toml'; cfg.write_text('max_apk_bytes = 10\n')
    assert cli_main(['scan',path,'--config',str(cfg)])==2
    assert cli_main(['scan',path,'--config',str(cfg),
                     '--max-apk-bytes','10000000'])==0
