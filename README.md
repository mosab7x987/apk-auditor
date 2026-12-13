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
- **Dangerous permissions** — 18 scored permissions (SMS, accessibility, device admin, overlay…),
  plus a **combined permission-risk score** (0–100, none→very high) that adds
  combination bonuses (read+send SMS, camera+microphone, accessibility+overlay…)
  with a written explanation of the largest contributors. It is a heuristic
  over *declared* permissions only — a prompt to justify the set, not proof
  of misuse — and it is reported as info so it never double-counts the
  individual permission findings
- **resources.arsc string pools** — the compiled resource table's string pools
  (global + per-package type/key pools, UTF-8 **and** UTF-16) are decoded with
  bounds/caps and scanned with the same secret/URL patterns, so secrets hidden
  in UTF-16 resource strings are found and redacted; only pool/string counts
  enter the report, never the strings themselves (see Limits)
- **DEX class inventory** — structural parse of header/string_ids/type_ids/
  class_defs per DEX file (multidex aggregated): defined/unique class counts,
  distinct packages and the largest packages. No method code is read;
  obfuscated package names are reported as packaged
- **Secret hunting** — 24 patterns in DEX/assets/resources: AWS, Google/Firebase, Stripe, GitHub,
  JWT, private keys, webhooks, DB URIs, hardcoded passwords/API keys (always redacted)
- **Crypto misuse** — ECB, DES, MD5/SHA-1, trust-all certs, hostname bypass, plus
  a *heuristic* fixed key/IV scan of DEX strings: labelled key/IV literals of
  plausible length (hex/base64/ASCII) and a small list of known constant
  strings, always redacted (see Limits)
- **Signing inventory** — META-INF v1 files (.MF/.SF/.RSA/.DSA/.EC) with a
  SHA-256 fingerprint of each certificate-block file, APK Signing Block
  (v2/v3/v3.1) presence and pair IDs read from before the central directory,
  warnings for unsigned/incomplete/v1-only signing, and a heuristic
  "possible Android debug certificate" flag (the `CN=Android Debug` subject
  string inside the block). Presence/fingerprint only — X.509 contents and
  signatures are **not** parsed or verified (see Limits)
- **SDK / tracker fingerprinting** — 24 known SDKs (Firebase, Facebook,
  AppsFlyer, Adjust, OneSignal, AdMob, Sentry, Stripe…) matched by package
  prefix in DEX strings (dotted and `Lcom/...;` forms) and manifest
  component/permission names, as informational findings by SDK category.
  Presence only: it does not prove the SDK runs or collects anything
- **Native libraries** — `.so` inventory with ABIs, a note when only 32-bit
  ABIs ship, known packer/protection library *filenames* (e.g. PairIP), and
  a carefully-worded note when none is observed (absence of a filename does
  not prove absence of protection). Library contents are not scanned.
  Frida/Xposed/Magisk/root-check marker strings are reported as info —
  they appear in detection code as often as in bundled tooling
- **Diff mode** — `apk-auditor diff old new` (or `scan new.apk --diff old`)
  compares two APKs and/or JSON reports: permissions, components (including
  exported changes), findings added/removed/severity-changed, URLs, SDKs,
  score and permission-risk deltas. It exits `1` on regression (score drop,
  new medium+ finding, new dangerous permission, newly exported component,
  higher permission risk) unless `--no-fail` is given; `--json` writes the
  diff as JSON
- **CI gate** — `--fail-on <severity>` exits non-zero when any finding is at
  that severity or higher (`critical>high>medium>low>info`)
- **SARIF export** — `--sarif report.sarif` writes SARIF 2.1.0 (rules +
  results, severity mapped to level and GitHub `security-severity`) for
  code-scanning ingestion; messages reuse the redacted finding text
- **Categorised findings** — every finding has a category (permission, manifest,
  component, deep-link, network, secret, crypto, webview, signing, sdk,
  native, hardening) and its own fix; reports sort by severity and print
  remediation guidance per category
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
python3 -m apkauditor scan app.apk --sarif report.sarif --fail-on high  # CI gate
python3 -m apkauditor diff old.apk new.apk          # exit 1 on regression
python3 -m apkauditor scan new.apk --diff old.json  # APK vs saved JSON report
```

`--fail-on` exits `1` if any finding is at the given severity or higher,
`0` otherwise — suitable as a CI step. `--sarif` can be combined with
`--json`/`--html`.

## Sample output

```text
APK Auditor — com.demo.vulnerable v2.1 (minSdk 21 / targetSdk 30)
Permissions: 7  Components: 4  URLs: 3
Score 0/100  Grade F  Findings 40
By severity: critical 4  high 14  medium 10  low 4  info 8
By category: component 4  crypto 4  deep-link 2  hardening 1  manifest 4  native 2  network 5  permission 7  sdk 2  secret 5  signing 3  webview 1
Signing: v1  sha256:7fdbd238598a80ff…
Native libraries: 2 (ABIs: arm64-v8a, armeabi-v7a)
SDKs detected (presence only): AppsFlyer, Firebase
Permission risk: very high (100/100) — 6 dangerous permission(s): SEND_SMS (+30), ACCESS_FINE_LOCATION (+18), READ_CONTACTS (+18), READ_SMS (+18) and 2 more. Combination bonus: read + send SMS (intercept and reply to messages/OTPs) (+15); camera + microphone (full audio/video capture) (+12); precise location + microphone (whereabouts plus ambient audio) (+12); contacts + SMS (social graph plus message content) (+10); contacts + send SMS (message the whole address book) (+10); precise location + contacts (+8).
DEX classes: 5 defined (5 unique) in 3 package(s); largest: com.demo.vulnerable 3, com.appsflyer 1, com.google.firebase.analytics 1
resources.arsc: 5 string(s) from 2 pool(s) (1 UTF-8, 1 UTF-16)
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
| Permissions | SEND_SMS, accessibility, device admin, overlay, install packages; combined risk score + combos |
| Resources | resources.arsc string pools (UTF-8/UTF-16) scanned for secrets/URLs |
| DEX inventory | defined/unique classes, largest packages, malformed DEX noted |
| Diff | permissions/components/findings added-removed, regression exit code |
| Secrets | cloud keys, tokens, JWT, private keys, DB URIs, hardcoded passwords |
| Crypto | ECB/DES, MD5/SHA-1, fixed key/IV heuristic, trust-all TLS |
| WebView | addJavascriptInterface, JavaScript enabled |
| Signing | unsigned, incomplete v1, v1-only, possible debug certificate, fingerprint |
| SDKs | Firebase/Facebook/AppsFlyer/Adjust/OneSignal/AdMob/… presence by package prefix |
| Native | .so ABIs, 32-bit-only, known protection filenames, Frida/Xposed markers |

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
- **Signing is inventoried, not verified.** The SHA-256 is over the whole
  v1 certificate-block file (stable for comparing builds, not the X.509
  certificate fingerprint `keytool` prints). Certificates are not parsed,
  expiry/issuer/key size are not reported, and no signature — v1 or
  v2/v3 — is cryptographically verified. The debug-certificate flag is a
  subject-string heuristic. An APK signed only with v2/v3 (no META-INF)
  is reported as such, with block size and pair IDs only.
- **SDK/native findings are presence-only.** A package prefix or `.so`
  filename shows something is packaged, not that it executes, is
  configured, or collects data; renamed/shaded SDKs and renamed native
  libraries evade the lists, and native code itself is not scanned.
- **resources.arsc is string pools only.** Type entries, configurations,
  styled-string spans and resource-id → name mapping are not decoded, so an
  extracted string cannot be attributed to a named resource, and values
  stored outside string pools (raw file resources, `res/` XML other than the
  network config) are not scanned. Pool/string counts are capped; truncation
  is reported, not hidden. (This also means a numeric `networkSecurityConfig`
  resource id still cannot be resolved by name — see above.)
- **DEX inventory is structural.** Class counts/packages come from
  `class_defs`; methods, fields and code are not analysed, and a class that
  is defined but never loaded still counts.
- **Permission risk and diff are heuristics.** The risk score sees declared
  permissions, not runtime grants or purpose. Diff identifies findings by
  (category, name, source), so a renamed finding shows as removed+added;
  reports from older versions lack permission-risk/DEX fields and those
  deltas are skipped rather than guessed.
- Scores are a triage heuristic (fixed weights per severity), not a risk rating.

## Ethics — authorized use only

Only audit APKs you own or have explicit authorization to test (your own apps,
bug-bounty scope, client engagements). Findings are redacted by design; rotate
any real secret you discover.

## Roadmap

- [x] Signing inventory (v1 files + fingerprint, v2/v3 block presence, debug-cert heuristic)
- [ ] Full X.509 certificate parsing and signature verification
- [ ] Native library (.so) string scanning
- [x] Intent-filter deep-link analysis
- [ ] Obfuscation / packer detection
- [x] resources.arsc string-pool scanning, DEX class inventory, permission-risk score, diff mode
- [ ] Arabic report template

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher working on Android
security, CSRF, and prompt injection; active on HackerOne, Gray Swan, and Genbounty.

## License

MIT
