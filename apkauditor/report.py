import html,json
from .dex import redact_url
ORDER={'critical':0,'high':1,'medium':2,'low':3,'info':4}
def _e(v): return html.escape(str(v),quote=True)
def terminal(manifest,findings,score,grade,urls):
    lines=['APK Auditor — %s v%s (minSdk %s / targetSdk %s)'%(manifest['package'],manifest['version_name'],manifest['min_sdk'],manifest['target_sdk']),
           'Permissions: %d  Components: %d  URLs: %d'%(len(manifest['permissions']),len(manifest['components']),len(urls)),
           'Score %d/100  Grade %s  Findings %d'%(score,grade,len(findings))]
    for x in sorted(findings,key=lambda z:ORDER[z['severity']]):
        lines.append('[%-8s] %s — %s'%(x['severity'].upper(),x['name'],x['detail']))
    return '\n'.join(lines)
def to_json(manifest,findings,score,grade,urls):
    # Redact again here so raw URLs passed by any caller never reach disk.
    return json.dumps({'manifest':manifest,'score':score,'grade':grade,'findings':findings,
                       'urls':[redact_url(u) for u in urls]},indent=2,default=str)
def to_html(manifest,findings,score,grade,urls):
    rows=''.join('<tr><td class="%s">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'%(
        _e(x['severity']),_e(str(x['severity']).upper()),_e(x['name']),_e(x['detail']),_e(x['fix']))
        for x in sorted(findings,key=lambda z:ORDER[z['severity']]))
    counts={s:sum(1 for x in findings if x['severity']==s) for s in ORDER}
    bars=''.join('<div class="bar"><span>%s</span><div class="track"><div class="fill %s" style="width:%d%%"></div></div><b>%d</b></div>'%(
        _e(s),_e(s),min(100,counts[s]*12),counts[s]) for s in ORDER if counts[s])
    return '''<!doctype html><html><head><meta charset="utf-8"><title>APK Auditor Report</title>
<style>body{background:#0b1220;color:#e5e7eb;font-family:Arial;margin:40px}h1{color:#5eead4}
.score{font-size:64px;font-weight:800}.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:20px;margin:16px 0}
table{width:100%%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #1f2937;text-align:left}
.critical{color:#f87171}.high{color:#fb923c}.medium{color:#facc15}.low{color:#38bdf8}
.bar{display:flex;gap:10px;align-items:center;margin:6px 0}.track{flex:1;background:#1f2937;height:14px;border-radius:7px}
.fill{height:14px;border-radius:7px;background:#5eead4}.fill.critical{background:#ef4444}.fill.high{background:#f97316}.fill.medium{background:#eab308}</style></head>
<body><h1>📱 APK Auditor Report</h1><div class="card"><div class="score">%d/100 · %s</div>
<p>%s v%s · minSdk %s · targetSdk %s · %d permissions · %d components · %d URLs</p>%s</div>
<div class="card"><table><tr><th>Severity</th><th>Finding</th><th>Detail</th><th>Fix</th></tr>%s</table></div>
<p>Authorized auditing only — APK Auditor by Musab (Erdem Seven X Hex)</p></body></html>'''%(
        score,_e(grade),_e(manifest['package']),_e(manifest['version_name']),_e(manifest['min_sdk']),
        _e(manifest['target_sdk']),len(manifest['permissions']),len(manifest['components']),len(urls),bars,rows)
