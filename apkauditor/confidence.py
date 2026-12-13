"""Unified confidence rating for every finding (v1.6.0).

Severity says how bad a finding would be *if true*; confidence says
how strongly the evidence in the APK supports it. Three levels:

- ``confirmed``    -- read directly from APK structure: a declared
  permission/attribute/component, a parsed network-security-config
  value, a signing/native inventory fact, an SDK package prefix, or a
  method/type table reference. The *fact* is confirmed; its impact
  may still depend on runtime behaviour the tool cannot see (a DEX
  API reference does not prove the call executes).
- ``likely``       -- a strong static signal whose truth needs one
  human check: a string matching a known credential format (liveness
  and scope are not tested offline), a crypto-misuse literal, an
  exported component inferred from a platform default, or a
  manifest attribute that takes its platform default value.
- ``needs-review`` -- a heuristic or absence signal that is wrong
  often enough to require judgement before acting: fixed key/IV
  heuristics, hardening/packer markers, public-by-design keys and
  endpoints, custom user regexes, "not inspected" gaps, and
  informational aggregates.

Every finding gains ``confidence``, ``confidence_reason`` (why this
level) and ``verification`` (how a human confirms it and what to do
next). Classification is a pure function of the finding's
name/category/type/detail, so reports built by hand and findings
from older versions are annotated the same way at render time.
Confidence is deliberately *not* part of the diff identity key
(category, name, source): an old report without confidence fields
diffs cleanly against a new one.
"""

CONFIDENCE_LEVELS=('confirmed','likely','needs-review')

# Secret-shaped strings that are public by design in many apps; the
# finding is a prompt to check the provider-side restrictions, not
# evidence of a leaked credential.
_PUBLIC_BY_DESIGN={'Stripe publishable key','Firebase URL','S3 bucket URL'}
# Label-based secret patterns: a human must confirm the value is a
# real credential and not a placeholder/test fixture.
_LABELLED_SECRETS={'Hardcoded password','Hardcoded API key',
                   'Generic high-entropy secret','Bearer token'}
# Findings that report a gap, an aggregate, or an unverifiable
# declaration rather than an observed weakness.
_NEEDS_REVIEW_NAMES={
    'No network security config','No certificate pinning',
    'Network security config not inspected',
    'Backup allowed with rules','Verified app link declared',
    'Known protection/packer library filename',
    'No known protection library filename observed',
    'Settings.Secure lookup API reference',
}
_VERIFICATION={
 'permission':'Confirm the permission is required by a shipped feature; '
              'check runtime request behaviour and store declarations.',
 'manifest':'Confirm the attribute in the merged release manifest and '
            'build variants, then fix it at the source manifest/Gradle config.',
 'component':'Confirm the component must be reachable by other apps; '
             'test invocation from a second app if it stays exported.',
 'deep-link':'Invoke the link with crafted parameters in a test build; '
             'verify autoVerify/assetlinks.json on a device for https links.',
 'network':'Confirm the effective config in the release build (merged '
           'manifest + res/xml) and test traffic with a proxy you control.',
 'secret':'Confirm in the provider console whether the credential is live '
          'and what it can access, then rotate it; never test a found '
          'credential against a third-party system without authorization.',
 'crypto':'Trace the literal/reference to its call site in source; '
          'confirm the algorithm, mode and key handling actually used.',
 'webview':'Confirm which content the WebView loads and whether '
           'untrusted pages can reach the bridge/settings.',
 'signing':'Compare the fingerprint with previous releases and your '
           'release-key records; verify signatures with apksigner.',
 'sdk':'Confirm the SDK is intentionally bundled, its version, and that '
       'its data collection matches your privacy disclosures.',
 'native':'Confirm the libraries/ABIs in the build output; audit native '
          'code separately if it handles secrets.',
 'hardening':'Check the source/build: detection code and bundled tooling '
             'produce identical strings.',
 'code-execution':'Trace the call site; confirm no argument is built '
                  'from untrusted input.',
 'dynamic-loading':'Confirm what is loaded at runtime, from where, and '
                   'that its signature/hash is verified first.',
 'privacy':'Confirm the identifier/location use, consent flow and '
           'privacy disclosures match what the code collects.',
 'custom':'Inspect the match in context; the rule is local policy, so '
          'confirm the pattern means what you intended.',
}
_DEFAULT_VERIFICATION=('Inspect the evidence in context (source or a '
                       'decompiler) before acting on this finding.')

def classify(finding):
    """Return (confidence, reason, verification) for one finding dict."""
    name=str(finding.get('name') or '')
    category=finding.get('category') or finding.get('type') or ''
    ftype=finding.get('type') or ''
    detail=str(finding.get('detail') or '')
    verify=_VERIFICATION.get(category,_DEFAULT_VERIFICATION)
    def out(level,reason): return level,reason,verify
    if ftype=='custom' or category=='custom':
        return out('needs-review',
                   'matched a user-supplied regex; what the match means '
                   'depends on the rule and its context')
    if category=='hardening':
        return out('needs-review',
                   'marker string only; detection code and bundled '
                   'tooling look identical statically')
    if '(heuristic)' in name or name.startswith('Possible '):
        return out('needs-review',
                   'heuristic match; the string pattern alone cannot '
                   'prove the weakness')
    if name in _NEEDS_REVIEW_NAMES or name.startswith('Combined permission risk'):
        return out('needs-review',
                   'absence/aggregate/unverifiable-offline signal; '
                   'judgement required before acting')
    if 'algorithm not visible' in name:
        return out('needs-review',
                   'API referenced, but the algorithm argument is not '
                   'in the DEX tables')
    if ftype=='secret' or category=='secret':
        if name=='Private key block':
            return out('confirmed',
                       'private-key PEM header present in the APK; '
                       'whether the key is still trusted needs checking')
        if name in _PUBLIC_BY_DESIGN:
            return out('needs-review',
                       'this value is public by design in many apps; '
                       'risk depends on provider-side restrictions')
        if name in _LABELLED_SECRETS:
            return out('likely',
                       'labelled credential-shaped literal; confirm it '
                       'is a real, live credential and not a fixture')
        return out('likely',
                   'string matches a known credential format; liveness '
                   'and scope are not tested offline')
    if ftype=='dex-api':
        return out('confirmed',
                   'reference present in the DEX method/type tables; '
                   'reachability and execution are not proven')
    if category=='sdk' or ftype=='sdk':
        return out('confirmed',
                   'SDK package prefix present in the APK; presence '
                   'only, behaviour not observed')
    if 'exported inferred' in detail or 'by default' in name:
        return out('likely',
                   'derived from the platform default for this '
                   'targetSdk, not an explicit declaration')
    if category in ('manifest','permission','component','deep-link',
                    'network','signing','native'):
        return out('confirmed',
                   'read directly from the manifest/APK structure')
    if category in ('crypto','webview','code-execution',
                    'dynamic-loading','privacy') or ftype=='crypto':
        return out('likely',
                   'static string/reference signal; reachability and '
                   'purpose need a source check')
    return out('needs-review','unclassified signal; inspect manually')

def annotate(finding):
    """Add confidence fields to a finding in place (idempotent).

    An existing valid confidence is preserved, so annotated findings
    pass through unchanged; missing/invalid values are classified.
    """
    if finding.get('confidence') not in CONFIDENCE_LEVELS:
        level,reason,verify=classify(finding)
        finding['confidence']=level
        finding.setdefault('confidence_reason',reason)
        finding.setdefault('verification',verify)
    else:
        _level,reason,verify=classify(finding)
        finding.setdefault('confidence_reason',reason)
        finding.setdefault('verification',verify)
    return finding

def annotate_all(findings):
    for finding in findings: annotate(finding)
    return findings
