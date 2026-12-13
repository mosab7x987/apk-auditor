"""Security checks and scoring.

Every finding carries a category and a concrete fix; REMEDIATION holds
the per-category guidance reports print alongside the sorted findings.
"""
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
}

def grade(score):
    return 'A' if score>=90 else 'B' if score>=75 else 'C' if score>=60 else 'D' if score>=40 else 'F'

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
    if dex_finding['type']=='secret': return 'secret'
    return 'webview' if dex_finding['name'].startswith('WebView') else 'crypto'

def audit(manifest,dex_findings,urls):
    f=[]
    def add(name,sev,detail,fix,category='manifest'):
        f.append({'name':name,'severity':sev,'detail':detail,'fix':fix,'type':category,'category':category})
    for p in manifest.get('permissions',[]):
        if p in DANGEROUS:
            sev,desc=DANGEROUS[p]
            add('Dangerous permission: '+p.split('.')[-1],sev,desc,'Request only if essential; justify in store listing.','permission')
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
    seen=set()
    for d in dex_findings:
        if d['type']=='crypto' and d['name'] in seen: continue
        seen.add(d['name'])
        cat=_category(d)
        f.append({'name':d['name'],'severity':d['severity'],'type':d['type'],'category':cat,
                  'detail':'%s in %s'%(d['evidence'],d['source']),
                  'fix':'Remove/rotate the secret; move to server or secure storage.' if d['type']=='secret' else REMEDIATION[cat]})
    f.sort(key=lambda x:(ORDER[x['severity']],x['category'],x['name']))
    score=max(0,100-sum(WEIGHT[x['severity']] for x in f))
    return f,score,grade(score)
