"""SDK/tracker fingerprinting and native-library inventory.

Everything here is presence-only, from package-name strings (DEX string
pool, manifest component/permission names) and zip entry names. A match
shows code or a declaration naming that SDK is packaged; it does not prove
the SDK runs, collects data, or is configured any particular way. Native
library *contents* are not scanned.
"""
import re

# (display name, category, package prefixes). Focused, well-known SDKs;
# categories describe what the SDK is for, not observed behaviour.
SDKS=[
 ('Firebase','backend/analytics',['com.google.firebase']),
 ('Google Analytics','analytics',['com.google.android.gms.analytics','com.google.analytics']),
 ('Firebase Crashlytics','crash-reporting',['com.google.firebase.crashlytics','com.crashlytics']),
 ('Facebook SDK','social/ads',['com.facebook']),
 ('AppsFlyer','attribution',['com.appsflyer']),
 ('Adjust','attribution',['com.adjust.sdk']),
 ('Branch','attribution/deep-links',['io.branch']),
 ('OneSignal','push',['com.onesignal']),
 ('Firebase Cloud Messaging','push',['com.google.firebase.messaging']),
 ('Amplitude','analytics',['com.amplitude']),
 ('Mixpanel','analytics',['com.mixpanel']),
 ('Segment','analytics',['com.segment.analytics']),
 ('Braze','engagement/push',['com.braze','com.appboy']),
 ('Intercom','support',['io.intercom']),
 ('Sentry','crash-reporting',['io.sentry']),
 ('Bugsnag','crash-reporting',['com.bugsnag']),
 ('Google AdMob','ads',['com.google.android.gms.ads']),
 ('Unity Ads','ads',['com.unity3d.ads','com.unity3d.services']),
 ('AppLovin','ads',['com.applovin']),
 ('ironSource','ads',['com.ironsource']),
 ('Stripe','payments',['com.stripe.android']),
 ('PayPal','payments',['com.paypal']),
 ('Mapbox','maps',['com.mapbox']),
 ('Google Maps','maps',['com.google.android.gms.maps']),
]

def _prefix_re(prefix):
    # Package names appear dotted (manifest, some strings) and slashed
    # (DEX type descriptors: Lcom/google/firebase/...;). The trailing
    # lookahead stops com.facebook matching com.facebooker.
    body=r'[./]'.join(re.escape(p) for p in prefix.split('.'))
    # 'L' is allowed before the prefix: DEX descriptors are Lcom/...;
    return re.compile(r'(?<![A-KM-Za-z0-9_])'+body+r'(?=[./;\s"\']|$)')

_COMPILED=[(name,cat,[_prefix_re(p) for p in prefixes],prefixes)
           for name,cat,prefixes in SDKS]

def fingerprint_sdks(text,source):
    """Info findings for known SDK package prefixes present in text."""
    findings=[]
    for name,cat,patterns,prefixes in _COMPILED:
        for pat,prefix in zip(patterns,prefixes):
            if pat.search(text):
                findings.append({'type':'sdk','severity':'info',
                    'name':'SDK present: '+name,'source':source,
                    'evidence':'%s package prefix (%s) in %s'%(prefix,cat,source),
                    'sdk_category':cat})
                break
    return findings

# Strings naming hooking/root tooling. These appear both in apps that
# *detect* such tools and in apps that bundle them; static strings cannot
# distinguish the two, so findings are informational and worded that way.
HARDENING_MARKERS=[
 ('Frida marker','frida-gadget'),('Frida marker','frida-server'),
 ('Frida marker','libfrida'),('Frida marker','re.frida'),
 ('Xposed marker','de.robv.android.xposed'),('Xposed marker','org.lsposed'),
 ('Magisk marker','com.topjohnwu.magisk'),('Magisk marker','magisk'),
 ('Substrate marker','com.saurik.substrate'),
 ('Root-check marker','/system/xbin/su'),('Root-check marker','Superuser.apk'),
]

def scan_hardening_markers(text,source):
    findings=[]; seen=set()
    low=text.lower()
    for name,marker in HARDENING_MARKERS:
        if name in seen: continue
        if marker.lower() in low:
            seen.add(name)
            findings.append({'type':'hardening','severity':'info','name':name,
                'source':source,
                'evidence':'string %r in %s'%(marker,source)})
    return findings

# Native library filenames associated with known packers/protection
# products. Filename-only heuristic: a match suggests (does not prove)
# that product; absence proves nothing -- protection may live in DEX,
# use renamed libraries, or be server-side.
PROTECTION_LIBS={
 'libpairipcore.so':'Google PairIP',
 'libdexhelper.so':'known packer (DexHelper)',
 'libshella.so':'known packer (Tencent Legu family)',
 'libnesec.so':'known packer (NetEase)',
 'libexecmain.so':'known packer (iJiami family)',
 'libdexprotector.so':'DexProtector',
}
_ABIS_64={'arm64-v8a','x86_64'}
_ABIS_32={'armeabi','armeabi-v7a','x86','mips'}

def inventory_native(entries):
    """Native-library inventory from zip entries [(name,size),...]."""
    libs=[]
    for name,size in entries:
        if not name.lower().endswith('.so'): continue
        parts=name.split('/')
        abi=parts[1] if len(parts)>=3 and parts[0]=='lib' else None
        libs.append({'path':name,'name':parts[-1],'abi':abi,'size':size})
    libs.sort(key=lambda l:l['path'])
    abis=sorted({l['abi'] for l in libs if l['abi']})
    protection=sorted({PROTECTION_LIBS[l['name'].lower()] for l in libs
                       if l['name'].lower() in PROTECTION_LIBS})
    return {'libraries':libs,'abis':abis,'protection_libs':protection,
            'has_64bit':bool(set(abis)&_ABIS_64),
            'only_32bit':bool(abis) and not (set(abis)&_ABIS_64)
                         and bool(set(abis)&_ABIS_32)}
