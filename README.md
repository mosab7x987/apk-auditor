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
- **Manifest audit** — package, SDK levels, debuggable, allowBackup, cleartext traffic,
  network security config, exported activities/services/receivers/providers
- **Dangerous permissions** — 18 scored permissions (SMS, accessibility, device admin, overlay…)
- **Secret hunting** — 24 patterns in DEX/assets: AWS, Google/Firebase, Stripe, GitHub,
  JWT, private keys, webhooks, DB URIs, hardcoded passwords/API keys (always redacted)
- **Crypto misuse** — ECB, DES, MD5/SHA-1, hardcoded IV/key, trust-all certs, hostname bypass
- **WebView risks** — JavaScript interfaces and JS-enabled detection
- **Endpoint extraction** — URLs found in code and assets, with basic-auth passwords,
  secret query parameters (token/key/password/…), and webhook path secrets redacted
  before they reach any report
- **Zip-bomb guard** — per-entry (60 MB) and total (256 MB) decompressed-size caps
  checked before scanning any APK entry
- **Scored reports** — terminal, JSON, and dark HTML with severity bars; score 0–100, grade A–F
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
Permissions: 7  Components: 3  URLs: 2
Score 0/100  Grade F  Findings 22
[CRITICAL] Dangerous permission: SEND_SMS — Send SMS (premium-rate fraud risk)
[CRITICAL] Debuggable build — android:debuggable=true in release
[CRITICAL] AWS access key — AKIAFA****(len=20) in classes.dex
[HIGH    ] Exported provider without permission — .DataProvider
[HIGH    ] ECB mode — ECB mode in classes.dex
```

## Checks

| Area | Examples |
|---|---|
| Manifest | debuggable, allowBackup, cleartext, old SDK, no NSC |
| Components | exported provider/service/receiver/activity without permission |
| Permissions | SEND_SMS, accessibility, device admin, overlay, install packages |
| Secrets | cloud keys, tokens, JWT, private keys, DB URIs, hardcoded passwords |
| Crypto | ECB/DES, MD5/SHA-1, hardcoded IV/key, trust-all TLS |
| WebView | addJavascriptInterface, JavaScript enabled |

## Ethics — authorized use only

Only audit APKs you own or have explicit authorization to test (your own apps,
bug-bounty scope, client engagements). Findings are redacted by design; rotate
any real secret you discover.

## Roadmap

- [ ] Signing certificate analysis (v1/v2/v3, debug cert detection)
- [ ] Native library (.so) string scanning
- [ ] Intent-filter deep-link analysis
- [ ] Obfuscation / packer detection
- [ ] Arabic report template

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher working on Android
security, CSRF, and prompt injection; active on HackerOne, Gray Swan, and Genbounty.

## License

MIT
