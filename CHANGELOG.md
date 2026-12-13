# Changelog

All notable changes to APK Auditor. Versions follow semantic
versioning; the JSON report carries its own `schema_version`
(currently `1.0`) so consumers can gate on shape, not tool version.
Detection quality is measured in [BENCHMARKS.md](BENCHMARKS.md).

## v1.6.0 — quality & measured accuracy

- **Benchmark corpus** (`benchmarks/`): 24 synthetic APKs with known
  ground truth (clean/dangerous manifests, exported components,
  synthetic secrets, benign high-entropy strings, signing, SDKs,
  native libraries), scored TP/FP/FN/TN with precision/recall in
  [BENCHMARKS.md](BENCHMARKS.md). Known false positives
  (public-by-design values, benign lookalikes) and false negatives
  (split/encoded secrets, shaded SDK) are kept in the corpus and
  listed by name, with the measurement limits stated plainly.
- **Unified confidence** on every finding: `confirmed` / `likely` /
  `needs-review`, each with `confidence_reason` and `verification`
  (how a human confirms it). Present in terminal, JSON (plus
  `summary.by_confidence`), HTML (column + filter) and SARIF
  (result/rule properties and message). Confidence is not part of
  the diff identity key, so pre-1.6.0 JSON reports diff cleanly
  against new ones.
- **Placeholder false-positive fix** (found via the benchmark):
  labelled values like `api_key="your_api_key_here…"` or
  `password="example-…"` are no longer reported as hardcoded
  secrets. `test`/`demo` values are still reported — they can be
  real weak credentials.
- **Configurable resource limits**: `--max-apk-bytes`,
  `--max-entry-bytes`, `--max-total-bytes`, `--max-zip-entries`,
  `--max-strings`, also settable in the TOML config (CLI overrides).
  Defaults: 1 GB APK, 60 MB per decompressed entry, 256 MB total,
  200k zip entries, 2M DEX/ARSC strings. Effective limits are
  recorded in the JSON report (`manifest.limits`).
- **Corrupt-input hardening**: a garbage/truncated manifest with no
  `<manifest>` element is rejected instead of audited as an empty
  app; corrupt/missing APKs and invalid limits are clean CLI errors
  (exit 2), not tracebacks.
- **Edge-case tests**: corrupt/empty/truncated APKs, zip bombs,
  empty and multi-MB entries, malformed manifest/DEX/ARSC variants,
  invalid custom rules and config, benchmark false positives.
  Test suite: 58 → 78 tests.

## v1.5.0 — DEX API references, custom rules, config, HTML

- DEX method/type table references for sensitive APIs (command
  execution, dynamic loading, WebView bridge, device identifiers,
  location, weak DES, custom TrustManager/Random), categorised with
  per-rule fixes; references are reported as references, not proof
  of execution, and supersede the overlapping string-pool signal.
- Custom detection rules (`--rules rules.json`): validated JSON regex
  rules over strings and/or defined classes, merged into all
  reports, SARIF and the `--fail-on` gate; secret-shaped matches
  redacted.
- TOML config (`--config`): explicit only, strictly validated, CLI
  flags override, relative paths resolve against the config file.
- Interactive self-contained HTML report (severity/category filters,
  text search, no external resources); JSON `schema_version`;
  per-category remediation guidance in every report.

## v1.4.0 — resources.arsc, DEX inventory, permission risk, diff

- `resources.arsc` string pools (global + per-package, UTF-8 and
  UTF-16) decoded with bounds/caps and scanned for secrets/URLs;
  only counts enter the report, never the strings.
- DEX class inventory: structural header/string/type/class-def parse
  per DEX (multidex aggregated), defined/unique classes and largest
  packages; malformed DEX files noted, never fatal.
- Combined permission-risk score (0–100) with combination bonuses
  and a written explanation; reported as info so individual
  permission findings are not double-counted.
- Diff mode (`diff old new`, `scan --diff`): permissions,
  components/exported changes, findings added/removed/
  severity-changed, URLs, SDKs, score and risk deltas; exit 1 on
  regression unless `--no-fail`.

## v1.3.0 — signing, SDK fingerprinting, native, CI/SARIF

- Signing inventory: META-INF v1 files with SHA-256 fingerprint of
  each certificate-block file, APK Signing Block (v2/v3/v3.1)
  presence and pair IDs, unsigned/incomplete/v1-only warnings, and a
  heuristic possible-debug-certificate flag. Presence/fingerprint
  only — signatures are not cryptographically verified.
- SDK/tracker fingerprinting by package prefix (24 known SDKs) in
  DEX strings and manifest names, as presence-only info findings.
- Native library inventory: `.so` ABIs, 32-bit-only note, known
  packer/protection filenames, Frida/Xposed/Magisk marker strings.
- CI gate (`--fail-on <severity>`) and SARIF 2.1.0 export for
  code-scanning ingestion.

## v1.2.0 — manifest depth, network config, fixed key/IV

- Manifest audit depth: debuggable/testOnly, allowBackup and
  usesCleartextTraffic including platform defaults when absent,
  exported components inferred from intent-filters on targetSdk
  < 31, provider read/write permissions, protection level of
  manifest-defined guard permissions, browsable deep links
  (custom-scheme/http/https/autoVerify).
- Network security config extraction and parsing: cleartext
  domains, user-CA trust anchors outside debug-overrides, pin-set
  presence, debug-overrides; unresolved configs reported as not
  inspected instead of guessed.
- Heuristic fixed key/IV scan of DEX strings: labelled literals of
  plausible key/IV length and known constant strings, always
  redacted; unlabelled hex/base64 deliberately not flagged.

## v1.1.0 — redaction, HTML escaping, zip-bomb guards

- URL redaction: basic-auth passwords, secret query/fragment
  parameters and webhook path secrets masked before any report;
  secret evidence redacted everywhere, with a defence-in-depth
  re-scrub at report render time.
- HTML report escapes every interpolated field, attributes
  included.
- Zip-bomb guards: per-entry (60 MB) and total (256 MB)
  decompressed-size caps checked before reading and enforced while
  reading.
