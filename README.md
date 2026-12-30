![cover](assets/cover.webp)

![APK Auditor](assets/banner.svg)

# 📱 APK Auditor

![tests](https://github.com/mosab7x987/apk-auditor/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**Authorized Android APK security auditor** — parses the binary `AndroidManifest.xml`
with a built-in AXML parser (no apktool, no Java, no dependencies), scans DEX and
resources for hardcoded secrets and crypto misuse, and produces a scored report
with concrete fixes.

Every finding also carries a **confidence** rating —
`confirmed` (read directly from APK structure), `likely` (strong
static signal, one human check needed) or `needs-review` (heuristic
or absence signal) — with the reason and how to verify it, in the
terminal, JSON, HTML and SARIF reports. Detection quality is
measured, not asserted: see [BENCHMARKS.md](BENCHMARKS.md) for
TP/FP/FN/TN, precision and recall on a synthetic corpus, including
the known false positives and blind spots. Release history:
[CHANGELOG.md](CHANGELOG.md).

## When to use it — and when not

**Use it when** you want a fast, offline, zero-dependency first pass
over an APK you are authorized to audit: manifest hardening,
exported components, dangerous permissions, hardcoded-secret and
crypto-misuse signals, signing/SDK/native inventory, a CI gate
(`--fail-on`, SARIF, diff-on-regression), or a triage score with
concrete fixes before deeper manual review.

**It is not a fit when** you need proof of runtime behaviour,
decompilation or data-flow analysis, cryptographic signature
verification, native-code auditing, or a verdict on whether a found
credential is live. It reads structure and strings only: split,
encoded or obfuscated secrets and renamed SDKs evade it, and
public-by-design values are flagged for review. The measured
consequences are in [BENCHMARKS.md](BENCHMARKS.md); the full list is
under [Limits](#limits-honest-ones) below. For those needs, pair it
with a decompiler/dynamic analysis — do not treat a clean report
as proof an app is safe.

## Quick start

```bash
git clone https://github.com/mosab7x987/apk-auditor
cd apk-auditor
python3 -m apkauditor demo            # synthetic vulnerable APK, offline
python3 -m apkauditor scan app.apk --html report.html --json report.json
python3 -m apkauditor scan app.apk --sarif report.sarif --fail-on high
python3 -m apkauditor diff old.apk new.apk          # exit 1 on regression
python3 -m apkauditor scan new.apk --diff old.json  # APK vs saved JSON report
python3 -m apkauditor scan app.apk --rules examples/custom-rules.json --fail-on high
python3 -m apkauditor scan app.apk --config examples/apk-auditor.toml  # CLI flags override
```

Python 3.10+, standard library only, no network access at runtime.

## CI example

```yaml
# GitHub Actions
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with: {python-version: "3.12"}
- name: Audit APK (fail on high+, upload SARIF)
  run: |
    python3 -m apkauditor scan app.apk \
      --sarif report.sarif --json report.json --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: {sarif_file: report.sarif}
```

`--fail-on` exits `1` if any finding is at the given severity or
higher, `0` otherwise, `2` on usage/input errors (corrupt APK,
invalid config/rules/limits). Resource limits are adjustable per
run (`--max-apk-bytes`, `--max-entry-bytes`, `--max-total-bytes`,
`--max-zip-entries`, `--max-strings`) or in the TOML config; see
[Resource limits](#resource-limits).

## Responsible, authorized use only

Only audit APKs you own or have explicit authorization to test —
your own apps, in-scope bug-bounty targets, or client engagements.
Findings are redacted by design; if you discover a real secret,
rotate it and disclose through the owner's channel. Never test a
found credential against a third-party system without
authorization. This tool is defensive: it reports weaknesses so
they can be fixed, and it contains no exploitation functionality.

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
- **DEX sensitive API references** — structural parse of the method_ids and
  type_ids tables: command execution (`Runtime.exec`, `ProcessBuilder`),
  dynamic code loading (`DexClassLoader`…), reflection, weak DES key specs,
  custom `TrustManager`/`Random` types, WebView JavaScript bridge/file
  access, device-identifier and location APIs, each categorised with its own
  fix. A table entry proves the API is *referenced* by the DEX, not that it
  is reachable or executed, and argument values (e.g. the
  `Cipher.getInstance` transformation) are not in these tables, so those are
  info findings, not weakness claims. Where a table reference exists, the
  overlapping string-pool signal for the same file is suppressed instead of
  double-counted
- **Custom rules** — `--rules rules.json`: your own regex rules over strings
  (`target: "strings"`), defined classes (`"classes"`, descriptor and dotted
  forms) or `"both"`, each with severity and recommendation, merged into
  terminal/JSON/HTML/SARIF and the `--fail-on` gate. Strictly validated
  (unknown keys, duplicate ids, empty-matching patterns rejected), bounded
  (file/rule/pattern/text/match caps), never executed as code, and matches
  that look like secrets are redacted. See `examples/custom-rules.json`
- **TOML config** — `--config apk-auditor.toml` for common options
  (`fail_on`, `json`, `html`, `sarif`, `rules`, `no_fail`); explicit only
  (no auto-discovery), strictly validated, CLI flags override it, and
  relative paths resolve against the config file's directory. See
  `examples/apk-auditor.toml`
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
  native, hardening, code-execution, dynamic-loading, privacy, custom) and
  its own fix; reports sort by severity and print remediation guidance per
  category
- **WebView risks** — JavaScript interfaces and JS-enabled detection
- **Endpoint extraction** — URLs found in code and assets, with basic-auth passwords,
  secret query parameters (token/key/password/…), and webhook path secrets redacted
  before they reach any report
- **Confidence on every finding** — `confirmed` / `likely` / `needs-review`
  with a reason and verification step, in terminal/JSON/HTML (filterable)
  and SARIF; not part of the diff identity key, so old JSON reports still diff
- **Measured quality** — `benchmarks/` synthetic corpus with known ground
  truth; [BENCHMARKS.md](BENCHMARKS.md) publishes TP/FP/FN/TN, precision
  and recall with the known false positives/negatives named
- **Resource limits** — APK size, per-entry/total decompressed size, zip
  entry count and string-table caps, adjustable via `--max-*` flags or
  TOML config (see below); corrupt APKs are clean errors, not tracebacks
- **Scored reports** — terminal, JSON (with `schema_version`, tool version and
  severity/category summary; diff JSON carries `schema_version` too), and a
  self-contained **interactive HTML** report (inline CSS/JS only, no external
  resources, works offline) with severity/category filters and text search;
  score 0–100, grade A–F. Report rendering re-scrubs secret-shaped text as
  defence in depth
- **Offline demo** — builds a synthetic vulnerable APK and audits it, no network needed

## Sample output

```text
APK Auditor — com.demo.vulnerable v2.1 (minSdk 21 / targetSdk 30)
Permissions: 7  Components: 4  URLs: 3
Score 0/100  Grade F  Findings 46
By severity: critical 4  high 15  medium 13  low 5  info 9
By category: code-execution 1  component 4  crypto 6  deep-link 2  dynamic-loading 1  hardening 1  manifest 4  native 2  network 5  permission 7  privacy 1  sdk 2  secret 5  signing 3  webview 2
By confidence: confirmed 30  likely 8  needs-review 8
Signing: v1  sha256:7fdbd238598a80ff…
Native libraries: 2 (ABIs: arm64-v8a, armeabi-v7a)
SDKs detected (presence only): AppsFlyer, Firebase
Permission risk: very high (100/100) — 6 dangerous permission(s): SEND_SMS (+30), ACCESS_FINE_LOCATION (+18), READ_CONTACTS (+18), READ_SMS (+18) and 2 more. Combination bonus: read + send SMS (intercept and reply to messages/OTPs) (+15); camera + microphone (full audio/video capture) (+12); precise location + microphone (whereabouts plus ambient audio) (+12); contacts + SMS (social graph plus message content) (+10); contacts + send SMS (message the whole address book) (+10); precise location + contacts (+8).
DEX classes: 5 defined (5 unique) in 3 package(s); largest: com.demo.vulnerable 3, com.appsflyer 1, com.google.firebase.analytics 1
DEX API references: 7 sensitive reference(s) in 7 method_id(s); code-execution 1, crypto 2, dynamic-loading 1, privacy 1, webview 2 (references, not proof of execution)
resources.arsc: 5 string(s) from 2 pool(s) (1 UTF-8, 1 UTF-16)
[CRITICAL] (manifest) Debuggable build — android:debuggable=true in release
           confidence: confirmed (read directly from the manifest/APK structure)
           fix: Set debuggable=false for release builds.
[CRITICAL] (permission) Dangerous permission: SEND_SMS — Send SMS (premium-rate fraud risk)
           fix: Request only if essential; justify in store listing.
[CRITICAL] (secret) AWS access key — AKIAFA****(len=20) in classes.dex
           confidence: likely (string matches a known credential format; liveness and scope are not tested offline)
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
| DEX API references | Runtime.exec/ProcessBuilder, DexClassLoader, DES key specs, WebView bridge, device IDs, location (references, not proof of execution) |
| Custom rules | user JSON regex rules over strings/classes, in reports/SARIF/`--fail-on` |
| Diff | permissions/components/findings added-removed, regression exit code |
| Secrets | cloud keys, tokens, JWT, private keys, DB URIs, hardcoded passwords |
| Crypto | ECB/DES, MD5/SHA-1, fixed key/IV heuristic, trust-all TLS |
| WebView | addJavascriptInterface, JavaScript enabled |
| Signing | unsigned, incomplete v1, v1-only, possible debug certificate, fingerprint |
| SDKs | Firebase/Facebook/AppsFlyer/Adjust/OneSignal/AdMob/… presence by package prefix |
| Native | .so ABIs, 32-bit-only, known protection filenames, Frida/Xposed markers |

## Architecture

Stdlib-only Python package (`apkauditor/`), one module per concern,
no network and no subprocesses at runtime:

| Module | Role |
|---|---|
| `manifest.py` | Binary AXML parser (+ text-XML fallback), manifest facts, network-security-config parsing |
| `dex.py` | Secret/crypto string scanning and redaction; DEX class inventory and method/type API references (structural parse, no code) |
| `resources.py` | `resources.arsc` string-pool decoding (UTF-8/UTF-16) |
| `signing.py` | META-INF v1 inventory + fingerprint, APK Signing Block presence |
| `fingerprint.py` | SDK package-prefix and hardening-marker matching, native-library inventory |
| `checks.py` | Findings, severity weights, score/grade, permission-risk heuristic |
| `confidence.py` | `confirmed`/`likely`/`needs-review` classification with reason + verification |
| `rules.py` / `config.py` | Custom JSON rules and TOML config: strict validation, bounded scanning |
| `report.py` | Terminal/JSON/HTML/SARIF rendering; secret re-scrub and HTML escaping at render time |
| `diff.py` | Old-vs-new comparison and regression decision |
| `cli.py` | Argument parsing, zip reading under resource limits, demo APK builder |

Honest shape of the analysis: the APK is opened as a zip, entries
are read under the caps below, the manifest/DEX/ARSC structures are
parsed defensively (hostile counts/offsets degrade to "malformed"
notes, not crashes), strings are pattern-scanned, and findings are
scored by fixed severity weights. There is no decompilation, no
data-flow or reachability analysis, no signature verification and
no execution of anything in the APK.

## Resource limits

Hostile or accidental zip bombs are bounded by default and every
limit is adjustable per run (CLI flag wins over TOML config key of
the same name; effective values are recorded in `manifest.limits`
in the JSON report):

| Limit | Flag / config key | Default | On exceed |
|---|---|---:|---|
| APK file size | `--max-apk-bytes` / `max_apk_bytes` | 1,000,000,000 | reject (exit 2) |
| One decompressed entry | `--max-entry-bytes` / `max_entry_bytes` | 60,000,000 | entry skipped (manifest: reject) |
| Total decompressed read | `--max-total-bytes` / `max_total_bytes` | 256,000,000 | further entries skipped |
| Zip entries | `--max-zip-entries` / `max_zip_entries` | 200,000 | reject (exit 2) |
| DEX string/type tables + ARSC strings | `--max-strings` / `max_strings` | 2,000,000 | DEX noted malformed / ARSC truncated (reported) |

Decompressed caps are checked from zip headers before reading and
enforced again while reading in case headers lie. Other internal
caps (DEX classes/methods, ARSC pools/chars, custom-rule
file/count/pattern/matches, config file size, URLs kept) are
documented in the modules that enforce them. Raising a limit is an
explicit operator decision: a bigger cap means more memory/time on
untrusted input, and custom-rule regexes have no timeout (see
Limits).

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
  `class_defs`; fields and code are not analysed, and a class that
  is defined but never loaded still counts.
- **API references are references.** method_ids/type_ids entries show an API
  is named by the DEX, not that the call is reachable, executed, or fed
  attacker-controlled data; argument values (cipher/digest algorithms,
  `Settings.Secure` keys, shell commands) are not in these tables.
  Reflection, native code and dynamically loaded DEX files can use the same
  APIs with no entry here, and a referenced-but-dead library class still
  counts. Table sizes are capped; truncation is reported.
- **Custom rules are regexes.** They are validated and bounded, but Python
  `re` has no timeout, so a pathological pattern can still be slow on
  crafted input — only load rule files you trust. Matches are redacted when
  they look secret-shaped; a pattern that matches innocuous-looking secret
  fragments can still surface them, so review rule output before sharing.
- **Config is explicit.** Nothing is auto-discovered; without `--config`
  only CLI flags apply. Keys that do not apply to a subcommand (e.g. `html`
  with `diff`) are ignored for that run.
- **Permission risk and diff are heuristics.** The risk score sees declared
  permissions, not runtime grants or purpose. Diff identifies findings by
  (category, name, source), so a renamed finding shows as removed+added;
  reports from older versions lack permission-risk/DEX fields and those
  deltas are skipped rather than guessed.
- Scores are a triage heuristic (fixed weights per severity), not a risk rating.

## Roadmap

- [x] Signing inventory (v1 files + fingerprint, v2/v3 block presence, debug-cert heuristic)
- [ ] Full X.509 certificate parsing and signature verification
- [ ] Native library (.so) string scanning
- [x] Intent-filter deep-link analysis
- [ ] Obfuscation / packer detection
- [x] resources.arsc string-pool scanning, DEX class inventory, permission-risk score, diff mode
- [x] DEX method/type API references, custom JSON rules, TOML config, JSON `schema_version`, interactive HTML
- [x] Confidence ratings, benchmark corpus with published precision/recall, configurable resource limits (v1.6.0)
- [ ] Arabic report template

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher working on Android
security, CSRF, and prompt injection; active on HackerOne, Gray Swan, and Genbounty.

## License

MIT

---

**[Mosab Ammar Al Ahmed — portfolio](https://mosab7x987.github.io/)** · [All six tools](https://github.com/mosab7x987/security-toolkit) · [QLink app](https://mosab7x987.github.io/qlink-download/)
