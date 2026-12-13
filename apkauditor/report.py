"""Terminal / JSON / HTML reports.

Findings are always presented sorted by severity (critical first), then
category and name. Each finding carries its own fix, and every report
also prints the per-category remediation guidance for the categories
present, so a reader can act category by category.
"""
import html,json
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
<p>%s v%s · minSdk %s · targetSdk %s · %d permissions · %d components · %d URLs</p>%s</div>
<div class="card"><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Fix</th></tr>%s</table></div>
<div class="card"><h2>Remediation by category</h2><table><tr><th>Category</th><th>Findings</th><th>Guidance</th></tr>%s</table></div>
<p>Authorized auditing only — APK Auditor by Musab (Erdem Seven X Hex)</p></body></html>'''%(
        score,_e(grade),_e(manifest['package']),_e(manifest['version_name']),_e(manifest['min_sdk']),
        _e(manifest['target_sdk']),len(manifest['permissions']),len(manifest['components']),len(urls),bars,rows,remediation)
