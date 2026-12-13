![cover](assets/cover.webp)

![APK Auditor](assets/banner.svg)

# 📱 APK Auditor

![tests](https://github.com/mosab7x987/apk-auditor/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**Authorized Android APK security auditor** — parses the binary `AndroidManifest.xml`
with a built-in AXML parser (no apktool, no Java, no dependencies), scans DEX and
resources for hardcoded secrets and crypto misuse, and produces a scored report
with concrete fixes.

## Report preview

![APK Auditor report](assets/report.png)

## Features

- **Binary AXML parser** — string pool (UTF-8/UTF-16), elements, typed attributes
- **Manifest audit** — package, SDK levels, debuggable/testOnly, allowBackup and
  usesCleartextTraffic *including their platform defaults when absent* (backup
  defaults on; cleartext defaults on before targetSdk 28), exported
  activities/services/receivers/providers — inferred from intent-filters on
  targetSdk < 31, with provider read/write permissions and the protection
  level of manifest-defined guard permissions taken into account
- **Deep links** — browsable VIEW intent-filters: custom-scheme and http links
  flagged, https links without `autoVerify` noted (assetlinks.json itself is
  not fetched or verified offline)
- **Network security config** — the referenced `res/xml` config is extracted
  and parsed (cleartext domains, user-CA trust anchors outside
  debug-overrides, pin-set presence, debug-overrides); see Limits below
- **Dangerous permissions** — 18 scored permissions (SMS, accessibility, device admin, overlay…)
- **Secret hunting** — 24 patterns in DEX/assets: AWS, Google/Firebase, Stripe, GitHub,
  JWT, private keys, webhooks, DB URIs, hardcoded passwords/API keys (always redacted)
- **Crypto misuse** — ECB, DES, MD5/SHA-1, trust-all certs, hostname bypass, plus
  a *heuristic* fixed key/IV scan of DEX strings: labelled key/IV literals of
  plausible length (hex/base64/ASCII) and a small list of known constant
  strings, always redacted (see Limits)
- **Categorised findings** — every finding has a category (permission, manifest,
  component, deep-link, network, secret, crypto, webview) and its own fix;
  reports sort by severity and print remediation guidance per category
- **WebView risks** — JavaScript interfaces and JS-enabled detection
- **Endpoint extraction** — URLs found in code and assets, with basic-auth passwords,
  secret query parameters (token/key/password/…), and webhook path secrets redacted
  before they reach any report
- **Zip-bomb guard** — per-entry (60 MB) and total (256 MB) decompressed-size caps
  checked before scanning any APK entry
- **Scored reports** — terminal, JSON (with severity/category summary), and dark
  HTML with severity bars; score 0–100, grade A–F
- **Offline demo** — builds a synthetic vulnerable APK and audits it, no network needed

## Quick start

```bash
git clone https://github.com/mosab7x987/apk-auditor
cd apk-auditor
python3 -m apkauditor demo
python3 -m apkauditor scan app.apk --html report.html --json report.json
```

## Sample output

```text
APK Auditor — com.demo.vulnerable v2.1 (minSdk 21 / targetSdk 30)
Permissions: 7  Components: 4  URLs: 2
Score 0/100  Grade F  Findings 30
By severity: critical 4  high 12  medium 10  low 3  info 1
By category: component 4  crypto 4  deep-link 2  manifest 4  network 5  permission 6  secret 4  webview 1
[CRITICAL] (manifest) Debuggable build — android:debuggable=true in release
           fix: Set debuggable=false for release builds.
[CRITICAL] (permission) Dangerous permission: SEND_SMS — Send SMS (premium-rate fraud risk)
           fix: Request only if essential; justify in store listing.
[CRITICAL] (secret) AWS access key — AKIAFA****(len=20) in classes.dex
           fix: Remove/rotate the secret; move to server or secure storage.
…
```

## Checks

| Area | Examples |
|---|---|
| Manifest | debuggable/testOnly, allowBackup (+default), cleartext (+default), old SDK |
| Network config | cleartext domains, user CAs, debug-overrides, no pinning |
| Components | exported (explicit or inferred) without/weak/partial permission |
| Deep links | browsable custom-scheme/http, https without autoVerify |
| Permissions | SEND_SMS, accessibility, device admin, overlay, install packages |
| Secrets | cloud keys, tokens, JWT, private keys, DB URIs, hardcoded passwords |
| Crypto | ECB/DES, MD5/SHA-1, fixed key/IV heuristic, trust-all TLS |
| WebView | addJavascriptInterface, JavaScript enabled |

## Limits (honest ones)

- **Static strings only.** No decompilation or data-flow analysis: a flagged
  fixed key/IV is a labelled literal or known constant in the string pool,
  not proof it reaches a cipher. Split, encoded, or obfuscated material
  evades the scan, and unlabelled hex/base64 is deliberately not flagged
  (hashes and IDs look identical).
- **Network config resolution.** A text manifest names its config
  (`@xml/...`) and it is parsed directly. A binary manifest stores a numeric
  resource id that cannot be mapped without parsing `resources.arsc`, so
  `res/xml/*.xml` is searched and the config is used only when exactly one
  candidate is a `<network-security-config>`; otherwise the report says it
  was not inspected rather than guessing.
- **Permission levels** are only judged for permissions defined in the same
  manifest; platform/other-app guard permissions are not verified.
- **`autoVerify`** is read from the manifest only; `assetlinks.json` is never
  fetched (the tool is offline), so a declared verified link may still fail
  verification on a device.
- Scores are a triage heuristic (fixed weights per severity), not a risk rating.

## Ethics — authorized use only

Only audit APKs you own or have explicit authorization to test (your own apps,
bug-bounty scope, client engagements). Findings are redacted by design; rotate
any real secret you discover.

## Roadmap

- [ ] Signing certificate analysis (v1/v2/v3, debug cert detection)
- [ ] Native library (.so) string scanning
- [x] Intent-filter deep-link analysis
- [ ] Obfuscation / packer detection
- [ ] Arabic report template

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher working on Android
security, CSRF, and prompt injection; active on HackerOne, Gray Swan, and Genbounty.

## License

MIT
