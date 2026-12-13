"""Compare two audits (old -> new): what changed, and is it a regression?

Inputs are report dicts as produced by report.to_json (or the same
shape built in memory from an APK audit), so APK-vs-APK, JSON-vs-JSON
and mixed comparisons all share one code path. Reports from older
versions simply lack the newer fields (permission_risk, dex_inventory)
and those comparisons are skipped rather than guessed.

Finding identity is (category, name, source): detail text is not part
of the key because it embeds redacted evidence that legitimately
changes between builds. A finding whose severity changed under the
same key is reported as changed, not as one removal plus one addition.

A *regression* is any of: score decreased, a new finding at medium
severity or above, a newly declared dangerous permission, a component
that became exported (or a new exported component), or an increased
combined permission-risk score. The CLI exits non-zero on regression
unless --no-fail is given, so diff can gate a release pipeline.
"""
from .checks import DANGEROUS,ORDER
from .report import SCHEMA_VERSION


def _manifest(report): return report.get('manifest') or {}

def _finding_key(f):
    return (f.get('category') or f.get('type') or 'manifest',
            f.get('name') or '',f.get('source') or '')

def _component_key(c): return (c.get('type') or '',c.get('name') or '')

def _multiset_diff(old_items,new_items,key):
    """(added, removed, matched_pairs) by key, respecting duplicates."""
    old_by={}; new_by={}
    for item in old_items: old_by.setdefault(key(item),[]).append(item)
    for item in new_items: new_by.setdefault(key(item),[]).append(item)
    added=[]; removed=[]; matched=[]
    for k in sorted(set(old_by)|set(new_by)):
        olds=old_by.get(k,[]); news=new_by.get(k,[])
        matched.extend(zip(olds,news))
        removed.extend(olds[len(news):])
        added.extend(news[len(olds):])
    return added,removed,matched


def compare(old,new):
    """Diff two report dicts. Returns a JSON-serialisable dict."""
    om,nm=_manifest(old),_manifest(new)
    old_perms=set(om.get('permissions') or [])
    new_perms=set(nm.get('permissions') or [])
    perms_added=sorted(new_perms-old_perms)
    perms_removed=sorted(old_perms-new_perms)
    dangerous_added=[p for p in perms_added if p in DANGEROUS]

    comps_added,comps_removed,comps_matched=_multiset_diff(
        om.get('components') or [],nm.get('components') or [],_component_key)
    exported_changes=[]
    for oc,nc in comps_matched:
        if bool(oc.get('exported'))!=bool(nc.get('exported')):
            exported_changes.append({
                'component':'%s %s'%(nc.get('type'),nc.get('name')),
                'from':oc.get('exported'),'to':nc.get('exported')})
    new_exported=[c for c in comps_added if c.get('exported')]
    became_exported=[c for c in exported_changes if c['to']]

    f_added,f_removed,f_matched=_multiset_diff(
        old.get('findings') or [],new.get('findings') or [],_finding_key)
    severity_changes=[{'name':n.get('name'),'category':_finding_key(n)[0],
                       'from':o.get('severity'),'to':n.get('severity')}
                      for o,n in f_matched
                      if o.get('severity')!=n.get('severity')]
    sev_key=lambda f:(ORDER.get(f.get('severity'),4),f.get('name') or '')
    f_added.sort(key=sev_key); f_removed.sort(key=sev_key)

    old_score,new_score=old.get('score'),new.get('score')
    score_delta=(new_score-old_score
                 if isinstance(old_score,(int,float))
                 and isinstance(new_score,(int,float)) else None)
    old_risk=(om.get('permission_risk') or {}).get('score')
    new_risk=(nm.get('permission_risk') or {}).get('score')
    risk_delta=(new_risk-old_risk
                if isinstance(old_risk,(int,float))
                and isinstance(new_risk,(int,float)) else None)

    reasons=[]
    if score_delta is not None and score_delta<0:
        reasons.append('score decreased by %d (%s -> %s)'
                       %(-score_delta,old_score,new_score))
    serious=[f for f in f_added
             if ORDER.get(f.get('severity'),4)<=ORDER['medium']]
    if serious:
        reasons.append('%d new finding(s) at medium severity or above '
                       '(worst: %s %s)'%(len(serious),
                       serious[0].get('severity'),serious[0].get('name')))
    if dangerous_added:
        reasons.append('new dangerous permission(s): %s'
                       %', '.join(p.split('.')[-1] for p in dangerous_added))
    if became_exported:
        reasons.append('component(s) became exported: %s'
                       %', '.join(c['component'] for c in became_exported))
    if new_exported:
        reasons.append('new exported component(s): %s'
                       %', '.join('%s %s'%(c.get('type'),c.get('name'))
                                   for c in new_exported))
    if risk_delta is not None and risk_delta>0:
        reasons.append('combined permission risk increased by %d (%s -> %s)'
                       %(risk_delta,old_risk,new_risk))

    def dex_total(m):
        inv=m.get('dex_inventory') or {}
        return inv.get('total_classes')
    return {
        'schema_version':SCHEMA_VERSION,
        'old':{'package':om.get('package'),'version_name':om.get('version_name'),
               'score':old_score,'grade':old.get('grade')},
        'new':{'package':nm.get('package'),'version_name':nm.get('version_name'),
               'score':new_score,'grade':new.get('grade')},
        'score_delta':score_delta,
        'permission_risk':{'old':old_risk,'new':new_risk,'delta':risk_delta},
        'permissions':{'added':perms_added,'removed':perms_removed,
                       'dangerous_added':dangerous_added},
        'components':{
            'added':['%s %s'%(c.get('type'),c.get('name')) for c in comps_added],
            'removed':['%s %s'%(c.get('type'),c.get('name')) for c in comps_removed],
            'exported_changes':exported_changes},
        'findings':{'added':f_added,'removed':f_removed,
                    'severity_changes':severity_changes},
        'urls':{'added':sorted(set(new.get('urls') or [])-set(old.get('urls') or [])),
                'removed':sorted(set(old.get('urls') or [])-set(new.get('urls') or []))},
        'sdks':{'added':sorted(set(nm.get('sdks') or [])-set(om.get('sdks') or [])),
                'removed':sorted(set(om.get('sdks') or [])-set(nm.get('sdks') or []))},
        'dex_classes':{'old':dex_total(om),'new':dex_total(nm)},
        'regression':bool(reasons),'regression_reasons':reasons}


def format_diff(diff):
    """Human-readable rendering of compare() output."""
    def label(side):
        s=diff[side]
        return '%s v%s (score %s, grade %s)'%(s['package'],s['version_name'],
                                              s['score'],s['grade'])
    lines=['APK Auditor diff','  old: '+label('old'),'  new: '+label('new')]
    if diff['score_delta'] is not None:
        lines.append('Score delta: %+d'%diff['score_delta'])
    risk=diff['permission_risk']
    if risk['delta'] is not None:
        lines.append('Combined permission risk: %s -> %s (%+d)'
                     %(risk['old'],risk['new'],risk['delta']))
    dex=diff['dex_classes']
    if dex['old'] is not None and dex['new'] is not None:
        lines.append('DEX classes: %s -> %s'%(dex['old'],dex['new']))
    def section(title,items,fmt=str):
        lines.append('%s (%d):'%(title,len(items)))
        lines.extend('  '+fmt(i) for i in items)
    section('Permissions added',diff['permissions']['added'])
    section('Permissions removed',diff['permissions']['removed'])
    section('Components added',diff['components']['added'])
    section('Components removed',diff['components']['removed'])
    section('Exported changes',diff['components']['exported_changes'],
            lambda c:'%s: exported %s -> %s'%(c['component'],c['from'],c['to']))
    section('Findings added',diff['findings']['added'],
            lambda f:'[%s] (%s) %s'%(str(f.get('severity')).upper(),
                     f.get('category') or f.get('type') or '',f.get('name')))
    section('Findings removed',diff['findings']['removed'],
            lambda f:'[%s] (%s) %s'%(str(f.get('severity')).upper(),
                     f.get('category') or f.get('type') or '',f.get('name')))
    section('Finding severity changes',diff['findings']['severity_changes'],
            lambda c:'%s: %s -> %s'%(c['name'],c['from'],c['to']))
    section('URLs added',diff['urls']['added'])
    section('URLs removed',diff['urls']['removed'])
    section('SDKs added',diff['sdks']['added'])
    section('SDKs removed',diff['sdks']['removed'])
    if diff['regression']:
        lines.append('REGRESSION:')
        lines.extend('  - '+r for r in diff['regression_reasons'])
    else:
        lines.append('No regression detected.')
    return '\n'.join(lines)
