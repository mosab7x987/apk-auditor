"""Security checks and scoring.

Every finding carries a category and a concrete fix; REMEDIATION holds
the per-category guidance reports print alongside the sorted findings.
"""
from .fingerprint import fingerprint_sdks
from .confidence import annotate_all
DANGEROUS={
 'android.permission.SEND_SMS':('critical','Send SMS (premium-rate fraud risk)'),
 'android.permission.READ_SMS':('high','Read SMS (OTP theft)'),
 'android.permission.RECEIVE_SMS':('high','Receive SMS'),
 'android.permission.READ_CONTACTS':('high','Read contacts'),
 'android.permission.ACCESS_FINE_LOCATION':('high','Precise location'),
 'android.permission.RECORD_AUDIO':('high','Microphone'),
 'android.permission.CAMERA':('medium','Camera'),
 'android.permission.READ_EXTERNAL_STORAGE':('medium','Read external storage'),
 'android.permission.WRITE_EXTERNAL_STORAGE':('medium','Write external storage'),
 'android.permission.READ_CALL_LOG':('high','Read call log'),
 'android.permission.CALL_PHONE':('medium','Direct phone calls'),
 'android.permission.BIND_ACCESSIBILITY_SERVICE':('critical','Accessibility service (full UI control)'),
 'android.permission.BIND_DEVICE_ADMIN':('critical','Device admin'),
 'android.permission.SYSTEM_ALERT_WINDOW':('high','Draw over other apps (overlay attacks)'),
 'android.permission.REQUEST_INSTALL_PACKAGES':('high','Install other packages'),
 'android.permission.QUERY_ALL_PACKAGES':('medium','Enumerate installed apps'),
 'android.permission.BODY_SENSORS':('medium','Body sensors'),
 'android.permission.READ_PHONE_STATE':('medium','Phone state / identifiers'),
}
WEIGHT={'critical':25,'high':12,'medium':6,'low':2,'info':0}

ORDER={'critical':0,'high':1,'medium':2,'low':3,'info':4}
REMEDIATION={
 'permission':'Drop permissions the app does not strictly need; request the rest at runtime with a clear rationale.',
 'manifest':'Harden the application element: no debuggable/testOnly in release, backups off or rule-scoped, cleartext off.',
 'component':'Set android:exported=false unless other apps must call the component; otherwise guard it with a signature-level permission.',
 'deep-link':'Prefer verified https app links (autoVerify + assetlinks.json); treat every deep-link parameter as untrusted input.',
 'network':'Ship a network security config that forbids cleartext, trusts only system CAs in release, and pins certificates where feasible.',
 'secret':'Remove and rotate the secret; fetch credentials from a server or use the Android Keystore, never ship them in the APK.',
 'crypto':'Use AES-GCM with a Keystore-backed key and a fresh random IV per message; drop ECB/DES/MD5/SHA-1 and fixed key/IV material.',
 'webview':'Disable JavaScript unless required, never expose addJavascriptInterface to untrusted content, and validate loaded URLs.',
 'signing':'Sign releases with a private release key (never the Android debug key), prefer v2/v3 signing, and record the certificate fingerprint to detect unexpected re-signing.',
 'sdk':'Review each bundled SDK: confirm it is needed, check its data collection and privacy disclosures, and keep it updated.',
 'native':'Ship 64-bit native libraries, keep them updated, and do not rely on native code alone for secrets or tamper resistance.',
 'hardening':'Confirm whether these markers are detection code or bundled tooling; static strings alone cannot tell, so verify in the source/build.',
 'code-execution':'Avoid spawning processes from the app; never build shell commands from untrusted input.',
 'dynamic-loading':'Ship all code in the APK, or verify signature/hash before loading anything at runtime; allow-list reflection targets.',
 'privacy':'Collect the minimum identifier/location data, prefer resettable scoped IDs, and disclose collection accurately.',
 'custom':'Follow the recommendation attached to each custom rule; rules are local policy, not built-in checks.',
}

def grade(score):
    return 'A' if score>=90 else 'B' if score>=75 else 'C' if score>=60 else 'D' if score>=40 else 'F'

# --- Combined permission risk ----------------------------------------------
# Individual dangerous permissions are scored as findings above; this
# aggregates them into one triage number because combinations matter
# (read+send SMS is worse than either alone). It is a heuristic over
# the *declared* permission set only: it cannot see runtime grants,
# purpose, or data handling, so a high score is a prompt to justify
# the set, not evidence of misuse -- a messaging app legitimately
# needs SMS permissions.
_RISK_POINTS={'critical':30,'high':18,'medium':10}
_RISK_COMBOS=[
 ({'android.permission.READ_SMS','android.permission.SEND_SMS'},15,
  'read + send SMS (intercept and reply to messages/OTPs)'),
 ({'android.permission.CAMERA','android.permission.RECORD_AUDIO'},12,
  'camera + microphone (full audio/video capture)'),
 ({'android.permission.ACCESS_FINE_LOCATION','android.permission.RECORD_AUDIO'},12,
  'precise location + microphone (whereabouts plus ambient audio)'),
 ({'android.permission.READ_CONTACTS','android.permission.READ_SMS'},10,
  'contacts + SMS (social graph plus message content)'),
 ({'android.permission.READ_CONTACTS','android.permission.SEND_SMS'},10,
  'contacts + send SMS (message the whole address book)'),
 ({'android.permission.BIND_ACCESSIBILITY_SERVICE',
   'android.permission.SYSTEM_ALERT_WINDOW'},20,
  'accessibility + overlay (observe and impersonate other apps\' UI)'),
 ({'android.permission.REQUEST_INSTALL_PACKAGES',
   'android.permission.QUERY_ALL_PACKAGES'},10,
  'enumerate + install packages (targeted dropper behaviour)'),
 ({'android.permission.READ_CALL_LOG','android.permission.RECORD_AUDIO'},12,
  'call log + microphone'),
 ({'android.permission.ACCESS_FINE_LOCATION','android.permission.READ_CONTACTS'},8,
  'precise location + contacts'),
]

def permission_risk(permissions):
    """Aggregate dangerous-permission risk: score/level + explanation.

    Score is capped at 100. Only permissions in DANGEROUS contribute;
    the rest are counted as ``other_permissions``. The explanation
    names the largest contributors and any combination bonuses so the
    number is auditable rather than oracular.
    """
    perms=list(dict.fromkeys(permissions or []))  # dedupe, keep order
    dangerous=[]; score=0
    for p in perms:
        if p in DANGEROUS:
            sev,desc=DANGEROUS[p]
            points=_RISK_POINTS[sev]; score+=points
            dangerous.append({'permission':p,'severity':sev,
                              'points':points,'description':desc})
    dangerous.sort(key=lambda d:(-d['points'],d['permission']))
    held=set(perms); combos=[]
    for needed,points,why in _RISK_COMBOS:
        if needed<=held:
            score+=points
            combos.append({'permissions':sorted(needed),'points':points,
                           'explanation':why})
    score=min(100,score)
    level=('none' if score==0 else 'low' if score<20 else
           'moderate' if score<40 else 'high' if score<65 else 'very high')
    if not dangerous:
        explanation='No dangerous permissions declared.'
    else:
        top=', '.join('%s (+%d)'%(d['permission'].split('.')[-1],d['points'])
                      for d in dangerous[:4])
        if len(dangerous)>4: top+=' and %d more'%(len(dangerous)-4)
        explanation='%d dangerous permission(s): %s.'%(len(dangerous),top)
        if combos:
            explanation+=' Combination bonus: '+'; '.join(
                '%s (+%d)'%(c['explanation'],c['points']) for c in combos)+'.'
    return {'score':score,'level':level,'dangerous':dangerous,
            'combos':combos,
            'other_permissions':len(perms)-len(dangerous),
            'explanation':explanation,
            'disclaimer':'Heuristic over declared permissions only; it does '
                         'not prove misuse -- judge against the app\'s purpose '
                         'and runtime grant behaviour.'}

def _weak_permission(level):
    """True if a <permission> protectionLevel is normal/dangerous.

    Binary AXML stores the enum as int (normal=0, dangerous=1,
    signature=2, signatureOrSystem=3); text XML stores the name.
    Unknown/platform permissions return False: their level cannot be
    verified from this manifest alone, so they are not guessed at.
    """
    if isinstance(level,int): return level in (0,1)
    return str(level or '').split('|')[0].strip().lower() in ('normal','dangerous')

def _category(dex_finding):
    # Findings that carry their own category (DEX API references,
    # custom rules) keep it; string-scan findings are mapped here.
    if dex_finding.get('category'): return dex_finding['category']
    if dex_finding['type'] in ('secret','sdk','hardening'): return dex_finding['type']
    return 'webview' if dex_finding['name'].startswith('WebView') else 'crypto'

def audit(manifest,dex_findings,urls):
    f=[]
    def add(name,sev,detail,fix,category='manifest',source='AndroidManifest.xml'):
        f.append({'name':name,'severity':sev,'detail':detail,'fix':fix,'type':category,'category':category,'source':source})
    for p in manifest.get('permissions',[]):
        if p in DANGEROUS:
            sev,desc=DANGEROUS[p]
            add('Dangerous permission: '+p.split('.')[-1],sev,desc,'Request only if essential; justify in store listing.','permission')
    # Combined view of the same set (info only: the individual findings
    # above already carry the score weight, this must not double-count).
    risk=permission_risk(manifest.get('permissions',[]))
    manifest['permission_risk']=risk
    if risk['dangerous']:
        add('Combined permission risk: %s (%d/100)'%(risk['level'],risk['score']),
            'info',risk['explanation']+' '+risk['disclaimer'],
            'Justify the permission set as a whole, not just each permission.',
            'permission')
    if manifest.get('debuggable'):
        add('Debuggable build','critical','android:debuggable=true in release','Set debuggable=false for release builds.')
    if manifest.get('test_only'):
        add('Test-only build','high','android:testOnly=true (installable only via adb, weakens release assumptions)','Remove testOnly from release builds.')
    if manifest.get('allow_backup'):
        if manifest.get('backup_rules'):
            add('Backup allowed with rules','low','android:allowBackup=true with backup rules defined; verify the rules exclude secrets','Audit fullBackupContent/dataExtractionRules exclusions.')
        else:
            add('Backup allowed','medium','android:allowBackup=true exposes app data via adb backup','Set allowBackup=false or define backup rules.')
    elif manifest.get('allow_backup') is None and 'allow_backup' in manifest:
        # allowBackup defaults to true when the attribute is absent.
        add('Backup allowed by default','medium','android:allowBackup absent (defaults to true) exposes app data via adb backup','Set allowBackup=false explicitly or define backup rules.')
    nsc=manifest.get('nsc')
    if manifest.get('cleartext'):
        note=' (network security config takes precedence where it sets cleartextTrafficPermitted)' if nsc else ''
        add('Cleartext traffic allowed','high','usesCleartextTraffic=true permits HTTP'+note,'Disable cleartext; use HTTPS everywhere.','network')
    elif manifest.get('cleartext') is None and manifest.get('uses_cleartext_default'):
        add('Cleartext traffic allowed by default','high','usesCleartextTraffic absent and targetSdk<28 (defaults to true) permits HTTP','Set usesCleartextTraffic=false; use HTTPS everywhere.','network')
    if not manifest.get('network_security_config'):
        add('No network security config','low','No networkSecurityConfig (no pinning/custom trust)','Add network security config; consider certificate pinning.','network')
    elif 'nsc' in manifest and nsc is None:
        add('Network security config not inspected','low',
            'networkSecurityConfig=%r could not be resolved to a res/xml file in the APK'%manifest.get('network_security_config_ref'),
            'Verify the config manually: no cleartext, no user CAs in release.','network')
    if nsc:
        if nsc.get('cleartext_permitted'):
            domains=', '.join(nsc.get('cleartext_domains') or ['*'])
            sev='high' if '*' in (nsc.get('cleartext_domains') or []) else 'medium'
            add('Cleartext permitted in network config',sev,
                'cleartextTrafficPermitted=true for: '+domains,
                'Remove cleartextTrafficPermitted or scope it to the minimum legacy domain.','network')
        if 'user' in (nsc.get('trust_anchors') or []):
            add('User-installed CAs trusted','medium',
                'trust-anchors includes certificates src="user" outside debug-overrides',
                'Trust only system CAs in release; keep user CAs inside debug-overrides.','network')
        if nsc.get('debug_overrides'):
            add('Debug overrides in network config','low',
                'debug-overrides present (honoured only on debuggable builds)',
                'Confirm release builds are not debuggable so overrides stay inert.','network')
        if not nsc.get('pin_set'):
            add('No certificate pinning','info','Network config has no pin-set',
                'Consider pinning for first-party API domains, with a backup pin and expiry.','network')
    if isinstance(manifest.get('min_sdk'),int) and manifest['min_sdk']<23:
        add('Very old minSdk','medium','minSdkVersion=%s lacks runtime permissions/modern TLS'%manifest['min_sdk'],'Raise minSdk to 23+ if possible.')
    if isinstance(manifest.get('target_sdk'),int) and manifest['target_sdk']<33:
        add('Outdated targetSdk','low','targetSdkVersion=%s misses recent platform protections'%manifest['target_sdk'],'Target a recent API level.')
    definitions=manifest.get('permission_definitions') or {}
    for c in manifest.get('components',[]):
        if not c.get('exported'): continue
        guard=c.get('permission')
        read_write=[c.get('read_permission'),c.get('write_permission')]
        if not guard and c.get('type')=='provider' and any(read_write) and not all(read_write):
            add('Exported provider partially protected','medium',
                '%s sets only %s permission'%(c['name'],'read' if read_write[0] else 'write'),
                'Set both readPermission and writePermission, or exported=false.','component')
        elif not guard and not any(read_write):
            sev='high' if c.get('type') in ('provider','service','receiver') else 'medium'
            detail=c['name']
            if c.get('exported_inferred'):
                detail+=' (exported inferred from intent-filter; targetSdk<31 default)'
            add('Exported %s without permission'%c.get('type'),sev,detail,
                'Set exported=false or guard with a signature permission.','component')
        elif guard and guard in definitions and _weak_permission(definitions[guard]):
            add('Exported %s guarded by weak permission'%c.get('type'),'medium',
                '%s guarded by %s (protectionLevel=%s, any app can obtain it)'%(c['name'],guard,definitions[guard]),
                'Use protectionLevel="signature" for component guards.','component')
        if c.get('type')=='provider' and c.get('grant_uri_permissions'):
            add('Exported provider grants URI permissions','low',
                '%s has grantUriPermissions=true'%c['name'],
                'Scope URI grants narrowly and revoke them when done.','component')
    seen_links=set()
    for link in manifest.get('deep_links') or []:
        if not (link.get('browsable') and link.get('view')): continue
        if link.get('exported') is False: continue
        key=(link.get('component'),link.get('scheme'),link.get('host'))
        if key in seen_links: continue
        seen_links.add(key)
        target='%s://%s%s'%(link['scheme'],link.get('host') or '',link.get('path') or '')
        if link['scheme']=='https' and link.get('auto_verify'):
            add('Verified app link declared','info',
                '%s handles %s with autoVerify (assetlinks.json not checked offline)'%(link['component'],target),
                'Keep assetlinks.json valid so verification keeps succeeding.','deep-link')
        elif link['scheme']=='https':
            add('Browsable deep link without autoVerify','low',
                '%s handles %s; other apps can claim the same link'%(link['component'],target),
                'Add autoVerify and publish assetlinks.json, or validate link input strictly.','deep-link')
        elif link['scheme']=='http':
            add('Browsable http deep link','medium',
                '%s handles %s over cleartext; links can be intercepted or claimed'%(link['component'],target),
                'Move deep links to https with autoVerify.','deep-link')
        else:
            add('Browsable custom-scheme deep link','medium',
                '%s handles %s; any app or web page can invoke it with attacker-controlled parameters'%(link['component'],target),
                'Validate/sanitise all deep-link parameters; prefer verified https app links.','deep-link')

    # --- Signing (only when the caller inventoried it; see signing.py) ---
    signing=manifest.get('signing')
    if signing is not None:
        v1=signing.get('v1') or {}; block=signing.get('signing_block') or {}
        schemes=signing.get('schemes') or []
        certs=v1.get('cert_blocks') or []
        if not schemes and not block.get('present'):
            add('No signing signature found','high',
                'No META-INF v1 signature files and no APK Signing Block (v2/v3) detected; '
                'an unsigned APK normally cannot be installed, so treat this build as untrusted',
                'Sign the release with a private release key using v2/v3 (and v1 if needed).',
                'signing','META-INF/')
        else:
            fps=', '.join('%s sha256:%s'%(c['name'],c['sha256'][:16]+'…')
                          if c.get('sha256') else '%s (not fingerprinted: size cap)'%c['name']
                          for c in certs)
            detail='schemes: %s'%((', '.join(schemes)) or 'signing block (unrecognised pair IDs)')
            if fps: detail+='; v1 cert block '+fps
            if block.get('present'):
                detail+='; APK Signing Block present (%s bytes, pair IDs %s)'%(
                    block.get('size'),', '.join(block.get('pair_ids') or ['none read']))
            detail+=' (presence/fingerprint only; X.509 contents and signatures not verified)'
            add('Signing signature present','info',detail,
                'Record the fingerprint and compare it across releases to detect re-signing.',
                'signing',certs[0]['name'] if certs else 'APK Signing Block')
            if certs and not (v1.get('signature_files') and v1.get('manifest_files')):
                add('Incomplete v1 signature files','medium',
                    'META-INF has %s but is missing %s'%(
                        ', '.join(c['name'] for c in certs),
                        ' and '.join(x for x,present in
                            (('.MF manifest',v1.get('manifest_files')),
                             ('.SF signature file',v1.get('signature_files'))) if not present)),
                    'Re-sign the APK so META-INF contains matching .MF/.SF/certificate files.',
                    'signing','META-INF/')
            if schemes==['v1'] and not block.get('present'):
                add('v1-only signing','low',
                    'Only JAR (v1) signing detected, no v2/v3 APK Signing Block; '
                    'v1 does not protect the whole APK file',
                    'Enable APK Signature Scheme v2/v3 signing for release builds.',
                    'signing','META-INF/')
        if signing.get('debug_marker'):
            add('Possible Android debug signing certificate','high',
                'A META-INF certificate block contains the "Android Debug" subject string '
                '(heuristic: X.509 not parsed); debug keys are publicly known, so anyone '
                'could re-sign a modified build with the same identity',
                'Re-sign with a private release key and rotate any trust pinned to the debug key.',
                'signing',certs[0]['name'] if certs else 'META-INF/')
    # --- Native libraries (entry names only; contents not scanned) ---
    native=manifest.get('native_libraries')
    if native is not None and native.get('libraries'):
        libs=native['libraries']
        names=', '.join(sorted({l['name'] for l in libs})[:10])
        if len({l['name'] for l in libs})>10: names+=' …'
        add('Native libraries present','info',
            '%d .so file(s), ABIs: %s; libraries: %s (contents not scanned)'%(
                len(libs),', '.join(native.get('abis') or ['unknown']),names),
            'Keep native dependencies updated; audit them separately if they handle secrets.',
            'native',libs[0]['path'])
        if native.get('only_32bit'):
            add('No 64-bit native library','low',
                'Native libraries ship only for 32-bit ABIs (%s); 64-bit-only devices '
                'cannot load them and current stores require 64-bit support'%', '.join(native['abis']),
                'Build and ship arm64-v8a (and x86_64 if needed) native libraries.',
                'native',libs[0]['path'])
        if native.get('protection_libs'):
            add('Known protection/packer library filename','info',
                'Filename matches: %s (filename-only heuristic; presence of the file '
                'does not prove the protection is active)'%', '.join(native['protection_libs']),
                'Confirm the protection product/version in the build configuration.',
                'native',libs[0]['path'])
        else:
            add('No known protection library filename observed','info',
                'No .so filename matches the known packer/protection list. This does '
                'not prove the app lacks protection: it may live in DEX, use renamed '
                'libraries, or be enforced server-side',
                'Verify tamper/anti-debug controls in source if the threat model needs them.',
                'native',libs[0]['path'])
    # SDKs declared in the manifest (component/permission names); DEX-string
    # matches arrive via dex_findings and are de-duplicated by name below.
    manifest_text=' '.join([c.get('name','') for c in manifest.get('components',[])]
                           +list(manifest.get('permissions',[])))
    dex_findings=list(dex_findings)+fingerprint_sdks(manifest_text,'AndroidManifest.xml')
    # A method/type-table reference is stronger evidence than the same
    # name appearing in the string pool (method names and descriptors
    # are strings too), so suppress the overlapping string-scan
    # finding for the same source instead of double-counting it.
    _API_SUPERSEDES={'WebView JavaScript bridge API reference':'WebView JS interface',
                     'WebView JavaScript enabled API reference':'WebView JS enabled',
                     'Command execution API reference':'Runtime exec',
                     'Custom TrustManager type reference':'Trust-all certificates',
                     'Insecure Random type reference':'Insecure random'}
    superseded={(_API_SUPERSEDES[d['name']],d['source'])
                for d in dex_findings
                if d['type']=='dex-api' and d['name'] in _API_SUPERSEDES}
    if superseded:
        dex_findings=[d for d in dex_findings
                      if not (d['type']=='crypto'
                              and (d['name'],d['source']) in superseded)]
    seen=set()
    for d in dex_findings:
        # String-scan crypto/sdk/hardening signals de-duplicate by name
        # across files; API references and custom-rule matches keep
        # one finding per (name, source) so multidex stays visible.
        if d['type']=='custom':
            key=(d['name'],d['source'],d.get('evidence'))
        elif d['type']=='dex-api':
            key=(d['name'],d['source'])
        else:
            key=d['name']
        if d['type'] in ('crypto','sdk','hardening','dex-api','custom') \
                and key in seen: continue
        seen.add(key)
        cat=_category(d)
        finding={'name':d['name'],'severity':d['severity'],'type':d['type'],'category':cat,
                  'source':d['source'],
                  'detail':d.get('detail') or (d['evidence'] if d['type'] in ('sdk','hardening')
                           else '%s in %s'%(d['evidence'],d['source'])),
                  'fix':d.get('fix') or ('Remove/rotate the secret; move to server or secure storage.' if d['type']=='secret' else REMEDIATION[cat])}
        if d.get('rule_id'): finding['rule_id']=d['rule_id']
        f.append(finding)
    annotate_all(f)
    f.sort(key=lambda x:(ORDER[x['severity']],x['category'],x['name']))
    score=max(0,100-sum(WEIGHT[x['severity']] for x in f))
    return f,score,grade(score)
