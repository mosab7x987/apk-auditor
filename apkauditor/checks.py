"""Security checks and scoring."""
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

def grade(score):
    return 'A' if score>=90 else 'B' if score>=75 else 'C' if score>=60 else 'D' if score>=40 else 'F'

def audit(manifest,dex_findings,urls):
    f=[]
    def add(name,sev,detail,fix):
        f.append({'name':name,'severity':sev,'detail':detail,'fix':fix,'type':'manifest'})
    for p in manifest['permissions']:
        if p in DANGEROUS:
            sev,desc=DANGEROUS[p]
            add('Dangerous permission: '+p.split('.')[-1],sev,desc,'Request only if essential; justify in store listing.')
    if manifest['debuggable']:
        add('Debuggable build','critical','android:debuggable=true in release','Set debuggable=false for release builds.')
    if manifest['allow_backup']:
        add('Backup allowed','medium','android:allowBackup=true exposes app data via adb backup','Set allowBackup=false or define backup rules.')
    if manifest['cleartext']:
        add('Cleartext traffic allowed','high','usesCleartextTraffic=true permits HTTP','Disable cleartext; use HTTPS everywhere.')
    if not manifest['network_security_config']:
        add('No network security config','low','No networkSecurityConfig (no pinning/custom trust)','Add network security config; consider certificate pinning.')
    if manifest['min_sdk'] and isinstance(manifest['min_sdk'],int) and manifest['min_sdk']<23:
        add('Very old minSdk','medium','minSdkVersion=%s lacks runtime permissions/modern TLS'%manifest['min_sdk'],'Raise minSdk to 23+ if possible.')
    if manifest['target_sdk'] and isinstance(manifest['target_sdk'],int) and manifest['target_sdk']<33:
        add('Outdated targetSdk','low','targetSdkVersion=%s misses recent platform protections'%manifest['target_sdk'],'Target a recent API level.')
    for c in manifest['components']:
        if c['exported'] and not c['permission']:
            sev='high' if c['type'] in ('provider','service','receiver') else 'medium'
            add('Exported %s without permission'%c['type'],sev,c['name'],'Set exported=false or guard with a signature permission.')
    seen=set()
    for d in dex_findings:
        if d['type']=='crypto' and d['name'] in seen: continue
        seen.add(d['name'])
        f.append({'name':d['name'],'severity':d['severity'],'type':d['type'],
                  'detail':'%s in %s'%(d['evidence'],d['source']),
                  'fix':'Remove/rotate the secret; move to server or secure storage.' if d['type']=='secret' else 'Replace with a modern, safe alternative.'})
    score=max(0,100-sum(WEIGHT[x['severity']] for x in f))
    return f,score,grade(score)
