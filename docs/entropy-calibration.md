# Entropy Context Calibration

The entropy plugins (`Base64HighEntropyString`, `HexHighEntropyString`) apply a
single Shannon-entropy cutoff (`--base64-limit` / `--hex-limit`, default `4.5`
and `3.0`) to every quoted string they find. That one-size-fits-all cutoff
produces false positives on normal high-entropy **configuration** values:
generated resource names with random suffixes, content digests / commit SHAs,
ETags, and encoded integrity blobs in Terraform, YAML, JSON, ENV, INI,
TOML and shell files.

The context-calibration layer added in `detect_secrets/calibration/` replaces
the fixed cutoff with **named threshold groups** chosen from two reviewable
context dimensions:

1. **file type / path context** -- coarse file kind (terraform, yaml, json,
   env, ini, properties, toml, python, javascript, shell, dockerfile, ...)
   plus glob patterns against the basename and full path;
2. **field name** -- the assignment key associated with the candidate value
   (`bucket = "..."` -> `bucket`, `imageDigest: "..."` -> `image_digest`,
   `"checksum": "..."` -> `checksum`, `checksum/config: "..."` ->
   `checksum/config`), with camelCase/snake_case normalization.

Every decision records the ruleset id/version/SHA-256, the matched rule ids,
the group, the raw entropy, the base and effective limits, and the rationale.

## Enabling it

The feature is **opt-in**; with no configuration the entropy plugins behave
exactly as before and existing baselines/tests are unaffected.

### CLI

```bash
# Use the shipped, reviewed ruleset (detect_secrets/calibration/default_rules.yaml)
detect-secrets scan --calibration-rules

# Use your own reviewable rules file (YAML or JSON)
detect-secrets scan --calibration-rules rules/entropy-calibration.yaml \
                    --calibration-report calibration-basis.json

# Works with the pre-commit hook as well
detect-secrets-hook --baseline .secrets.baseline --calibration-rules \
    detect_secrets/calibration/default_rules.yaml
```

Every calibrated finding in the scan JSON/baseline carries a `calibration`
block (rule ids, group, entropy, effective threshold, rationale).
`--calibration-report` writes the same basis for every reported finding to a
JSON file.

### Baseline / configuration

Calibration is configured per entropy plugin through the normal plugin
configuration (this survives baseline JSON round-trips and multiprocess
scans):

```json
{
  "plugins_used": [
    {"name": "Base64HighEntropyString", "limit": 4.5,
     "calibration": {"enabled": true, "rules_file": "detect_secrets/calibration/default_rules.yaml"}},
    {"name": "HexHighEntropyString", "limit": 3.0,
     "calibration": {"enabled": true, "rules_file": "detect_secrets/calibration/default_rules.yaml"}}
  ]
}
```

`rules_file: null` (or `true` as the constructor value) selects the shipped
default ruleset. Programmatic use:

```python
from detect_secrets.calibration import EntropyCalibrator, CalibrationRecorder
from detect_secrets.plugins.high_entropy_strings import HexHighEntropyString

recorder = CalibrationRecorder()
calibrator = EntropyCalibrator.default(recorder=recorder)
plugin = HexHighEntropyString(calibration=calibrator)
# recorder.decisions contains every evaluated candidate, including suppressed ones
```

## Ruleset schema

The shipped ruleset is `detect_secrets/calibration/default_rules.yaml`. It is
versioned (`schema_version`, `ruleset_id`, `version`) and the engine hashes the
exact file bytes with SHA-256; that hash is attached to every decision so a
finding can be traced to the exact rules text.

```yaml
schema_version: 1
ruleset_id: detect-secrets-context-calibration-default
version: 1.0.0
defaults:
  group: legacy-default
groups:
  resource-identifier:
    adjustment: 0.7                 # effective = plugin.limit + adjustment
    adjustment_by_plugin:          # optional per-plugin scale overrides
      HexHighEntropyString: 0.9
    min_length: 16
rules:
  - id: terraform-resource-identifiers
    priority: 10                   # ascending first-match, then rule id
    group: resource-identifier
    when:
      file_globs: ['*.tf', '*.tf.json', '*.tfvars', '*.hcl']
      field_names: [bucket, cluster_name, random_suffix]
      field_patterns: ['(?i)(^|[_./-])(bucket|...|name)([_./-]|$)']
    rationale: |
      Why this context is benign ...
    evidence: |
      Measured entropy windows / acceptance fixture pointers ...
```

Matcher semantics: within each dimension the alternatives are OR
(`file_globs` OR `file_kinds`; `field_names` OR `field_patterns`); the file
and field dimensions are AND. A rule must specify at least one matcher
dimension. The loader validates the schema, group references, regexes and
duplicate rule ids and raises `CalibrationRulesError`.

## Safety contract (zero false negatives by construction)

- A built-in credential-field safety net
  (`SAFETY_SECRET_FIELD_PATTERNS` in `detect_secrets/calibration/rules.py`)
  always routes fields like `password`, `passwd`, `pwd`, `secret`,
  `api_key`, `token`, `private_key`, `client_secret`, `credentials`, ... to
  the `secret-field` group with adjustment `0.0`. User rules can never raise
  the cutoff for those fields.
- Every shipped group adjustment is non-negative: calibration only raises the
  entropy bar for contexts explicitly classified as benign. Unmatched
  contexts fall back to `legacy-default` (the plugin's configured limit).
  Hence a calibrated scan is a **monotonic subset** of the stock entropy
  decisions: it can only remove candidates that matched a benign rule.
- All dedicated format plugins (AWS, GitHub, OpenAI, JWT, private key,
  Slack, Stripe, ...) are untouched by the entropy calibration, so
  format-recognizable secrets keep being detected regardless of context.

The acceptance harness verifies this property directly against labeled ground
truth (see `acceptance/` and `artifacts/acceptance/acceptance_report.md`):
across three labeled repositories, calibration removed 199 stock false
positive findings and removed **zero** real-secret findings; all 25 labeled
real secrets were still detected.

## Reviewing and tuning rules

- Read the human-readable rule table generated from the YAML:
  `artifacts/acceptance/rules_review.md` (regenerated by the acceptance
  runner).
- Inspect every decision (including suppressed candidates) in
  `artifacts/acceptance/calibration_decisions.jsonl`: each record has the
  filename, line context kind, field, entropy, base/effective limit, group,
  matched rule ids and the rules SHA-256.
- To add a new benign context, add/extend a rule with a precise field pattern
  and a documented `rationale`/`evidence`, then re-run
  `python acceptance/build_fixtures.py && python acceptance/run_acceptance.py`
  and the unit tests in `tests/calibration/`.
- Keep adjustments conservative and anchored to measured entropy margins;
  prefer adding a field family to an existing group over introducing large
  deltas. Never add credential-shaped field names to a raising group.

## Validation

- Unit tests: `tests/calibration/` (context extraction, rules validation,
  engine decisions, plugin integration, CLI wiring).
- Acceptance (three generated, labeled repositories; stock vs calibrated):
  see [`acceptance/README.md`](../acceptance/README.md) and the generated
  report under `artifacts/acceptance/`.
