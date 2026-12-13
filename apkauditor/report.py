"""Terminal / JSON / HTML reports.

Findings are always presented sorted by severity (critical first), then
category and name. Each finding carries its own fix, and every report
also prints the per-category remediation guidance for the categories
present, so a reader can act category by category.
"""
import html,json,re
from . import __version__
from .checks import ORDER,REMEDIATION
from .dex import redact_url

def _e(v): return html.escape(str(v),quote=True)

def _sorted(findings):
    return sorted(findings,key=lambda z:(ORDER.get(z.get('severity'),4),
                                         z.get('category') or z.get('type') or '',
                                         z.get('name') or ''))

def _summary(findings):
    by_severity={s:sum(1 for x in findings if x.get('severity')==s) for s in ORDER}
    by_category={}
    for x in findings:
        cat=x.get('category') or x.get('type') or 'manifest'
        by_category[cat]=by_category.get(cat,0)+1
    return {'by_severity':by_severity,'by_category':by_category,
            'remediation':{c:REMEDIATION[c] for c in sorted(by_category) if c in REMEDIATION}}

def terminal(manifest,findings,score,grade,urls):
    findings=_sorted(findings); summary=_summary(findings)
    lines=['APK Auditor — %s v%s (minSdk %s / targetSdk %s)'%(manifest['package'],manifest['version_name'],manifest['min_sdk'],manifest['target_sdk']),
           'Permissions: %d  Components: %d  URLs: %d'%(len(manifest['permissions']),len(manifest['components']),len(urls)),
           'Score %d/100  Grade %s  Findings %d'%(score,grade,len(findings)),
           'By severity: '+'  '.join('%s %d'%(s,summary['by_severity'][s]) for s in ORDER if summary['by_severity'][s]),
           'By category: '+'  '.join('%s %d'%(c,n) for c,n in sorted(summary['by_category'].items()))]
    signing=manifest.get('signing')
    if signing is not None:
        certs=(signing.get('v1') or {}).get('cert_blocks') or []
        fp=' '.join('sha256:%s…'%c['sha256'][:16] for c in certs if c.get('sha256'))
        lines.append('Signing: %s%s'%(', '.join(signing.get('schemes') or ['none detected']),
                                       '  '+fp if fp else ''))
    native=manifest.get('native_libraries')
    if native is not None:
        lines.append('Native libraries: %d (ABIs: %s)'%(
            len(native.get('libraries') or []),
            ', '.join(native.get('abis') or ['none'])))
    if manifest.get('sdks'):
        lines.append('SDKs detected (presence only): '+', '.join(manifest['sdks']))
    risk=manifest.get('permission_risk')
    if risk:
        lines.append('Permission risk: %s (%d/100) — %s'
                     %(risk['level'],risk['score'],risk['explanation']))
    dex=manifest.get('dex_inventory')
    if dex and (dex.get('files') or dex.get('malformed')):
        top=', '.join('%s %d'%(t['package'],t['classes'])
                      for t in dex.get('top_packages',[])[:5])
        line=('DEX classes: %d defined (%d unique) in %d package(s)'
              %(dex['total_classes'],dex['unique_classes'],
                dex['distinct_packages']))
        if top: line+='; largest: '+top
        if dex.get('malformed'):
            line+='; unparseable: '+', '.join(m['name'] for m in dex['malformed'])
        lines.append(line)
    res=manifest.get('resources')
    if res and res.get('present'):
        if res.get('parsed'):
            lines.append('resources.arsc: %d string(s) from %d pool(s) '
                         '(%d UTF-8, %d UTF-16)%s'
                         %(res['strings_extracted'],res['string_pools'],
                           res['utf8_pools'],res['utf16_pools'],
                           '; truncated at caps' if res.get('truncated') else ''))
        else:
            lines.append('resources.arsc: present but string pools not parsed '
                         '(%s)'%'; '.join(res.get('warnings') or ['unknown']))
    for x in findings:
        lines.append('[%-8s] (%s) %s — %s'%(x['severity'].upper(),
                     x.get('category') or x.get('type') or '',x['name'],x['detail']))
        lines.append('           fix: %s'%x['fix'])
    if summary['remediation']:
        lines.append('Remediation by category:')
        for cat,guidance in summary['remediation'].items():
            lines.append('  %s: %s'%(cat,guidance))
    return '\n'.join(lines)

def to_json(manifest,findings,score,grade,urls):
    # Redact again here so raw URLs passed by any caller never reach disk.
    return json.dumps({'manifest':manifest,'score':score,'grade':grade,
                       'findings':_sorted(findings),'summary':_summary(findings),
                       'urls':[redact_url(u) for u in urls]},indent=2,default=str)

def to_html(manifest,findings,score,grade,urls):
    findings=_sorted(findings); summary=_summary(findings)
    rows=''.join('<tr><td class="%s">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'%(
        _e(x['severity']),_e(str(x['severity']).upper()),
        _e(x.get('category') or x.get('type') or ''),_e(x['name']),_e(x['detail']),_e(x['fix']))
        for x in findings)
    counts=summary['by_severity']
    bars=''.join('<div class="bar"><span>%s</span><div class="track"><div class="fill %s" style="width:%d%%"></div></div><b>%d</b></div>'%(
        _e(s),_e(s),min(100,counts[s]*12),counts[s]) for s in ORDER if counts[s])
    remediation=''.join('<tr><td>%s</td><td>%d</td><td>%s</td></tr>'%(
        _e(cat),summary['by_category'][cat],_e(guidance))
        for cat,guidance in summary['remediation'].items())
    return '''<!doctype html><html><head><meta charset="utf-8"><title>APK Auditor Report</title>
<style>body{background:#0b1220;color:#e5e7eb;font-family:Arial;margin:40px}h1{color:#5eead4}
.score{font-size:64px;font-weight:800}.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:20px;margin:16px 0}
table{width:100%%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #1f2937;text-align:left}
.critical{color:#f87171}.high{color:#fb923c}.medium{color:#facc15}.low{color:#38bdf8}
.bar{display:flex;gap:10px;align-items:center;margin:6px 0}.track{flex:1;background:#1f2937;height:14px;border-radius:7px}
.fill{height:14px;border-radius:7px;background:#5eead4}.fill.critical{background:#ef4444}.fill.high{background:#f97316}.fill.medium{background:#eab308}</style></head>
<body><h1>📱 APK Auditor Report</h1><div class="card"><div class="score">%d/100 · %s</div>
<p>%s v%s · minSdk %s · targetSdk %s · %d permissions · %d components · %d URLs</p><p>%s</p>%s</div>
<div class="card"><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Fix</th></tr>%s</table></div>
<div class="card"><h2>Remediation by category</h2><table><tr><th>Category</th><th>Findings</th><th>Guidance</th></tr>%s</table></div>
<p>Authorized auditing only — APK Auditor by Musab (Erdem Seven X Hex)</p></body></html>'''%(
        score,_e(grade),_e(manifest['package']),_e(manifest['version_name']),_e(manifest['min_sdk']),
        _e(manifest['target_sdk']),len(manifest['permissions']),len(manifest['components']),len(urls),
        _e(_inventory_line(manifest)),bars,rows,remediation)


def _inventory_line(manifest):
    parts=[]
    signing=manifest.get('signing')
    if signing is not None:
        parts.append('Signing: '+(', '.join(signing.get('schemes') or ['none detected'])))
    native=manifest.get('native_libraries')
    if native is not None:
        parts.append('Native libraries: %d (ABIs: %s)'%(
            len(native.get('libraries') or []),', '.join(native.get('abis') or ['none'])))
    if manifest.get('sdks'):
        parts.append('SDKs (presence only): '+', '.join(manifest['sdks']))
    risk=manifest.get('permission_risk')
    if risk:
        parts.append('Permission risk: %s (%d/100)'%(risk['level'],risk['score']))
    dex=manifest.get('dex_inventory')
    if dex and dex.get('files'):
        top=', '.join('%s %d'%(t['package'],t['classes'])
                      for t in dex.get('top_packages',[])[:5])
        parts.append('DEX classes: %d in %d package(s)%s'
                     %(dex['total_classes'],dex['distinct_packages'],
                       '; largest: '+top if top else ''))
    res=manifest.get('resources')
    if res and res.get('present') and res.get('parsed'):
        parts.append('resources.arsc strings: %d from %d pool(s)'
                     %(res['strings_extracted'],res['string_pools']))
    return ' · '.join(parts)

# --- SARIF 2.1.0 export ---------------------------------------------------
_SARIF_LEVEL={'critical':'error','high':'error','medium':'warning',
              'low':'note','info':'note'}
# GitHub code-scanning "security-severity" scale (0-10), as strings.
_SARIF_SEVERITY={'critical':'9.5','high':'7.5','medium':'5.0','low':'2.0','info':'0.0'}

def _rule_id(finding):
    slug=re.sub(r'[^a-z0-9]+','-',finding['name'].lower()).strip('-')
    return '%s/%s'%(finding.get('category') or finding.get('type') or 'finding',slug)

def to_sarif(manifest,findings,score,grade,urls,artifact='app.apk'):
    """SARIF 2.1.0 log for code-scanning ingestion (e.g. GitHub).

    One rule per distinct finding name, one result per finding. Messages
    reuse the already-redacted finding detail/fix, so no secret material
    is introduced here. Locations point at the APK-internal entry the
    finding came from (manifest, DEX, META-INF, ...), not a source file.
    """
    findings=_sorted(findings)
    rules={}; results=[]
    for x in findings:
        rid=_rule_id(x); cat=x.get('category') or x.get('type') or 'manifest'
        if rid not in rules:
            rules[rid]={'id':rid,
                'name':re.sub(r'[^A-Za-z0-9]','',x['name'].title()),
                'shortDescription':{'text':x['name']},
                'fullDescription':{'text':'%s (%s, severity %s)'%(x['name'],cat,x['severity'])},
                'help':{'text':x['fix']},
                'properties':{'category':cat,'severity':x['severity'],
                    'security-severity':_SARIF_SEVERITY.get(x['severity'],'0.0'),
                    'tags':['security',cat]}}
        results.append({'ruleId':rid,
            'level':_SARIF_LEVEL.get(x['severity'],'note'),
            'message':{'text':'%s — %s Fix: %s'%(x['name'],x['detail'],x['fix'])},
            'locations':[{'physicalLocation':{'artifactLocation':
                {'uri':x.get('source') or artifact}}}],
            'properties':{'severity':x['severity'],'category':cat}})
    return json.dumps({
        '$schema':'https://json.schemastore.org/sarif-2.1.0.json',
        'version':'2.1.0',
        'runs':[{'tool':{'driver':{'name':'APK Auditor','version':__version__,
                    'informationUri':'https://github.com/mosab7x987/apk-auditor',
                    'rules':[rules[k] for k in sorted(rules)]}},
                 'results':results,
                 'properties':{'package':manifest.get('package'),
                               'score':score,'grade':grade,
                               'artifact':artifact}}]},
        indent=2)
