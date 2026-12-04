# Entropy Calibration Acceptance Harness

This directory contains the reproducible acceptance evaluation for the
context-aware entropy calibration feature
(`detect_secrets/calibration/`, rules in
`detect_secrets/calibration/default_rules.yaml`).

## Layout

- `build_fixtures.py` -- deterministically generates three labeled project
  repositories under `repos/` (realistic file trees with a
  `ground_truth.json` manifest in each). All credentials are synthetic,
  format-valid test vectors (some reuse the well-known detect-secrets
  documentation examples); they are not real secrets.
- `run_acceptance.py` -- runs the real scanning pipeline twice per repository
  (stock legacy thresholds vs the shipped calibrated ruleset), matches every
  finding to the labels, computes quantifiable false-positive reduction and
  false-negative checks, runs CLI end-to-end smoke scans, and writes the
  evidence bundle to `../artifacts/acceptance/`.
- `repos/<repo>/ground_truth.json` -- labels:
  - `real_secrets`: planted true secrets (AWS key id/secret, GitHub/OpenAI/
    Slack/Stripe tokens, JWTs, PEM markers, generic high-entropy credentials
    in `password`/`api_key`/`token`/`client_secret` fields, a base64-encoded
    private key) that the calibrated scan must keep detecting;
  - `benign_high_entropy`: normal high-entropy configuration values
    (generated resource names with random suffixes, hex/base64 digests and
    checksums, commit SHAs, ETags, encoded config/integrity blobs) across
    Terraform, YAML/JSON, ENV/INI/PROPERTIES/TOML, Python/JS, shell and
    Dockerfile files.

## Reproduce

```bash
# From the repository root, with a Python that has pyyaml + requests + pytest
# (the package runtime dependencies):
python acceptance/build_fixtures.py
python acceptance/run_acceptance.py

# Skip the CLI subprocess smoke runs (library metrics only):
python acceptance/run_acceptance.py --skip-cli
```

The runner exits non-zero if any acceptance gate fails. Outputs:

- `../artifacts/acceptance/acceptance_report.md` -- human-readable report with
  per-repository metrics, safety checks and gates;
- `../artifacts/acceptance/rules_review.md` -- reviewable rendering of every
  rule (matchers, group adjustments, rationale) plus the rules file SHA-256;
- `../artifacts/acceptance/metrics.json` -- full machine-readable metrics and
  gate results;
- `../artifacts/acceptance/calibration_decisions.jsonl` -- every entropy
  decision (entropy, base/effective limit, group, matched rule ids,
  reported/suppressed);
- `../artifacts/acceptance/findings_audit.json` -- every stock/calibrated
  finding with label matching;
- `../artifacts/acceptance/cli_calibrated_<repo>.baseline.json` and
  `cli_report_<repo>.json` -- CLI end-to-end artifacts (including multiprocess
  worker scans).

## Results (current shipped ruleset)

| Repository | Real labels | Benign labels | Stock FP findings | Calibrated FP findings | FP reduction | Real secrets missed (cal) |
| --- | --- | --- | --- | --- | --- | --- |
| `repo-infra-terraform` | 7 | 71 | 68 | 0 | 100.0% | 0 |
| `repo-app-config` | 9 | 79 | 67 | 0 | 100.0% | 0 |
| `repo-k8s-platform` | 9 | 67 | 64 | 0 | 100.0% | 0 |
| **Total** | **25** | **217** | **199** | **0** | **100.0%** | **0** |

Safety properties enforced/verified:

- Every finding removed by calibration maps to a labeled benign item;
  **zero** real-secret findings were removed (the calibrated result set is a
  monotonic subset of the stock entropy decisions).
- All 25 labeled real secrets are detected by the calibrated scan (dedicated
  format plugins plus the credential-field safety net keeping the stock
  entropy cutoff).
- CLI smoke (`detect-secrets scan --calibration-rules ...
  --calibration-report ...`, including the multiprocessing pool) exits 0 and
  produces baseline findings counts identical to the in-process evaluation
  (11 / 16 / 13 after excluding the `ground_truth.json` metadata manifest).

The 100% reduction on these fixtures reflects that the shipped rules cover
the labeled context archetypes; the rules are general field/file-family
patterns with no value-specific matching, and the decision log records the
measured margins so thresholds can be reviewed and re-tuned against additional
real repositories.
