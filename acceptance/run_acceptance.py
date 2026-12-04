#!/usr/bin/env python3
"""Quantified acceptance evaluation for entropy context calibration.

Runs the real detect-secrets scanning pipeline twice on each labeled fixture
repository:

* **stock**  -- all built-in plugins and default filters, legacy single limits;
* **calibrated** -- the same pipeline with the shipped reviewable ruleset
  attached to Base64/Hex entropy plugins and a recording engine that captures
  every threshold decision (including suppressed candidates).

Findings are matched to ``ground_truth.json`` labels by exact secret value.
The script writes machine-readable metrics, a Markdown report, the full
calibration decision log and a rendered rule review under
``artifacts/acceptance/``.

Exit code is non-zero when the acceptance gates fail:

* zero labeled real secrets missed by the calibrated scan (zero FN);
* every repository shows a material stock false-positive baseline;
* aggregate false-positive finding reduction is at least 60% and every
  repository reduces its labeled benign findings by at least 40%.

Run: ``python acceptance/run_acceptance.py``
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

HERE = Path(__file__).resolve().parent
TASK_ROOT = HERE.parent
REPOS_ROOT = HERE / 'repos'
ARTIFACTS = TASK_ROOT / 'artifacts' / 'acceptance'
RULES_PATH = (
    TASK_ROOT
    / 'detect_secrets'
    / 'calibration'
    / 'default_rules.yaml'
)

sys.path.insert(0, str(TASK_ROOT))

from detect_secrets.calibration import CalibrationRecorder  # noqa: E402
from detect_secrets.calibration import EntropyCalibrator  # noqa: E402
from detect_secrets.calibration import load_rules  # noqa: E402
from detect_secrets.core import scan as scan_module  # noqa: E402
from detect_secrets.core.plugins.util import (  # noqa: E402
    get_mapping_from_secret_type_to_class,
)
from detect_secrets.settings import get_plugins  # noqa: E402
from detect_secrets.settings import get_settings  # noqa: E402
from detect_secrets.settings import transient_settings  # noqa: E402


REPO_NAMES = [
    'repo-infra-terraform',
    'repo-app-config',
    'repo-k8s-platform',
]

MIN_AGGREGATE_FP_REDUCTION_PCT = 60.0
MIN_PER_REPO_FP_REDUCTION_PCT = 40.0


def iter_repo_files(repo_dir: Path):
    for path in sorted(repo_dir.rglob('*')):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo_dir).parts
        if any(part == '.git' or part == '__pycache__' for part in rel_parts):
            continue
        if path.name == 'ground_truth.json':
            # Metadata manifest carries all labeled values; it is not a scanned
            # source file of the fixture repository.
            continue
        yield path


def plugin_class_names() -> List[str]:
    return [
        plugin_class.__name__
        for plugin_class in get_mapping_from_secret_type_to_class().values()
    ]


def scan_repo(
    repo_dir: Path,
    calibrator: Optional[EntropyCalibrator] = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    config = {'plugins_used': [{'name': name} for name in plugin_class_names()]}

    with transient_settings(config):
        if calibrator is not None:
            settings = get_settings()
            for classname in ('Base64HighEntropyString', 'HexHighEntropyString'):
                settings.plugins.setdefault(classname, {})['calibration'] = calibrator
            get_plugins.cache_clear()

        for path in iter_repo_files(repo_dir):
            for secret in scan_module.scan_file(str(path)):
                findings.append({
                    'file': str(path.relative_to(repo_dir)),
                    'line_number': secret.line_number,
                    'type': secret.type,
                    'value': secret.secret_value,
                    'secret_hash': secret.secret_hash,
                    'calibration': getattr(secret, 'calibration', None),
                })

    return findings


def load_ground_truth(repo_dir: Path) -> Dict[str, Any]:
    return json.loads((repo_dir / 'ground_truth.json').read_text(encoding='utf-8'))


def build_label_maps(ground_truth: Dict[str, Any]):
    real_by_value: Dict[str, Dict[str, Any]] = {}
    benign_by_value: Dict[str, Dict[str, Any]] = {}
    for item in ground_truth['real_secrets']:
        if item['value'] in real_by_value:
            raise RuntimeError(f'duplicate real label value in {ground_truth["repo"]}')
        real_by_value[item['value']] = item
    for item in ground_truth['benign_high_entropy']:
        if item['value'] in benign_by_value:
            raise RuntimeError(f'duplicate benign label value in {ground_truth["repo"]}')
        benign_by_value[item['value']] = item
    return real_by_value, benign_by_value


def classify_findings(
    findings: List[Dict[str, Any]],
    real_by_value: Dict[str, Dict[str, Any]],
    benign_by_value: Dict[str, Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    real_findings: List[Dict[str, Any]] = []
    benign_findings: List[Dict[str, Any]] = []
    unlabeled_findings: List[Dict[str, Any]] = []

    for finding in findings:
        value = finding['value'] or ''
        label, match_mode = match_label(value, real_by_value, benign_by_value)
        finding['match_mode'] = match_mode
        if label is None:
            finding['label_id'] = None
            unlabeled_findings.append(finding)
        elif label in real_by_value.values():
            finding['label_id'] = label['id']
            real_findings.append(finding)
        else:
            finding['label_id'] = label['id']
            benign_findings.append(finding)

    return {
        'real': real_findings,
        'benign': benign_findings,
        'unlabeled': unlabeled_findings,
    }


def match_label(
    value: str,
    real_by_value: Dict[str, Dict[str, Any]],
    benign_by_value: Dict[str, Dict[str, Any]],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Match a scanner finding value to a ground-truth label.

    Exact equality is preferred. Some built-in plugins yield a capturing group
    or a marker substring rather than the full planted vector (e.g. the GitHub
    plugin yields the ``ghp`` prefix group, the private-key plugin yields the
    ``BEGIN OPENSSH PRIVATE KEY`` marker, and the JWT regex's lazy tail yields
    a prefix). Containment matching covers those cases without weakening the
    value-based audit.
    """
    if value in real_by_value:
        return real_by_value[value], 'exact'
    if value in benign_by_value:
        return benign_by_value[value], 'exact'

    for label_map in (real_by_value, benign_by_value):
        for label_value, item in label_map.items():
            if value and (value in label_value or label_value in value):
                return item, 'containment'

    return None, None


def finding_key(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    return (finding['file'], finding['type'], finding['secret_hash'])


def evaluate_repo(repo_name: str, rules) -> Dict[str, Any]:
    repo_dir = REPOS_ROOT / repo_name
    ground_truth = load_ground_truth(repo_dir)
    real_by_value, benign_by_value = build_label_maps(ground_truth)

    stock_findings = scan_repo(repo_dir)
    recorder = CalibrationRecorder()
    calibrator = EntropyCalibrator(rules, recorder=recorder)
    cal_findings = scan_repo(repo_dir, calibrator=calibrator)

    stock_classified = classify_findings(stock_findings, real_by_value, benign_by_value)
    cal_classified = classify_findings(cal_findings, real_by_value, benign_by_value)

    real_label_ids = {item['id'] for item in ground_truth['real_secrets']}

    stock_real_detected = {f['label_id'] for f in stock_classified['real']}
    cal_real_detected = {f['label_id'] for f in cal_classified['real']}
    stock_benign_flagged = {f['label_id'] for f in stock_classified['benign']}
    cal_benign_flagged = {f['label_id'] for f in cal_classified['benign']}

    stock_keys = {finding_key(f) for f in stock_findings}
    cal_keys = {finding_key(f) for f in cal_findings}
    removed_keys = stock_keys - cal_keys
    removed_findings = [f for f in stock_findings if finding_key(f) in removed_keys]
    removed_classified = classify_findings(
        removed_findings, real_by_value, benign_by_value,
    )
    safety_violations = [
        {'file': f['file'], 'type': f['type'], 'value': f['value'],
         'label_id': f.get('label_id')}
        for f in removed_classified['real']
    ]
    removed_unlabeled = removed_classified['unlabeled']

    stock_fp = len(stock_classified['benign'])
    cal_fp = len(cal_classified['benign'])
    reduction_pct = (
        (stock_fp - cal_fp) / stock_fp * 100.0 if stock_fp else 0.0
    )

    def fp_rate(classified: Dict[str, List[Dict[str, Any]]]) -> float:
        denominator = len(classified['real']) + len(classified['benign'])
        return len(classified['benign']) / denominator if denominator else 0.0

    return {
        'repo': repo_name,
        'description': ground_truth['description'],
        'labels': {
            'real_secrets': len(ground_truth['real_secrets']),
            'benign_high_entropy': len(ground_truth['benign_high_entropy']),
        },
        'stock': {
            'total_findings': len(stock_findings),
            'real_findings': len(stock_classified['real']),
            'benign_fp_findings': stock_fp,
            'unlabeled_findings': len(stock_classified['unlabeled']),
            'real_labels_detected': len(stock_real_detected),
            'real_labels_missed': sorted(real_label_ids - stock_real_detected),
            'benign_items_flagged': len(stock_benign_flagged),
            'fp_rate': round(fp_rate(stock_classified), 4),
        },
        'calibrated': {
            'total_findings': len(cal_findings),
            'real_findings': len(cal_classified['real']),
            'benign_fp_findings': cal_fp,
            'unlabeled_findings': len(cal_classified['unlabeled']),
            'real_labels_detected': len(cal_real_detected),
            'real_labels_missed': sorted(real_label_ids - cal_real_detected),
            'benign_items_flagged': len(cal_benign_flagged),
            'benign_items_suppressed': len(stock_benign_flagged - cal_benign_flagged),
            'fp_rate': round(fp_rate(cal_classified), 4),
            'fp_reduction_pct': round(reduction_pct, 2),
        },
        'safety': {
            'removed_findings': len(removed_findings),
            'removed_benign_findings': len(removed_classified['benign']),
            'removed_unlabeled_findings': len(removed_unlabeled),
            'real_secrets_removed': safety_violations,
        },
        'decision_summary': recorder.summary(),
        '_stock_findings': stock_findings,
        '_cal_findings': cal_findings,
        '_decisions': recorder.as_records(),
        '_unlabeled_cal': cal_classified['unlabeled'],
    }


def run_cli_smoke(repo_name: str) -> Dict[str, Any]:
    repo_dir = REPOS_ROOT / repo_name
    report_path = ARTIFACTS / f'cli_report_{repo_name}.json'
    baseline_path = ARTIFACTS / f'cli_calibrated_{repo_name}.baseline.json'
    cmd = [
        sys.executable, '-m', 'detect_secrets', 'scan',
        str(repo_dir), '--all-files', '--no-verify',
        '--exclude-files', r'ground_truth\.json$',
        '--calibration-rules', str(RULES_PATH),
        '--calibration-report', str(report_path),
    ]
    proc = subprocess.run(
        cmd, cwd=str(TASK_ROOT), capture_output=True, text=True, timeout=300,
    )
    baseline_path.write_text(proc.stdout, encoding='utf-8')
    parsed: Dict[str, Any] = {}
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        pass
    finding_count = (
        sum(len(items) for items in parsed.get('results', {}).values())
        if parsed else None
    )
    return {
        'returncode': proc.returncode,
        'stdout_baseline': str(baseline_path.relative_to(TASK_ROOT)),
        'report': str(report_path.relative_to(TASK_ROOT)),
        'findings_in_baseline': finding_count,
        'stderr_tail': proc.stderr[-800:],
    }


def render_report(metrics: Dict[str, Any], cli_results: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append('# Entropy Context Calibration -- Acceptance Report')
    lines.append('')
    lines.append('Generated by `acceptance/run_acceptance.py`. All fixture secrets are '
                 'synthetic format-valid test vectors; the three repositories are '
                 'deterministically generated by `acceptance/build_fixtures.py`.')
    lines.append('')
    rules = metrics['_rules']
    lines.append('## Ruleset Under Test')
    lines.append('')
    lines.append(f"- ruleset id: `{rules.ruleset_id}`")
    lines.append(f"- version: `{rules.version}`")
    lines.append(f"- rules SHA-256: `{rules.rules_sha256}`")
    lines.append(f"- source: `{RULES_PATH.relative_to(TASK_ROOT)}`")
    lines.append('')
    lines.append('## Per-Repository Metrics')
    lines.append('')
    lines.append('| Repository | Labels (real/benign) | Stock FP findings | Cal FP findings | FP reduction | Stock FP rate | Cal FP rate | Real missed (cal) |')
    lines.append('| --- | --- | --- | --- | --- | --- | --- | --- |')
    for repo in metrics['repos']:
        stock = repo['stock']
        cal = repo['calibrated']
        lines.append(
            f"| `{repo['repo']}` | {repo['labels']['real_secrets']}/"
            f"{repo['labels']['benign_high_entropy']} | {stock['benign_fp_findings']} | "
            f"{cal['benign_fp_findings']} | {cal['fp_reduction_pct']}% | "
            f"{stock['fp_rate']:.3f} | {cal['fp_rate']:.3f} | "
            f"{len(cal['real_labels_missed'])} |",
        )
    agg = metrics['aggregate']
    lines.append(
        f"| **Total** | **{agg['real_labels']}/{agg['benign_labels']}** | "
        f"**{agg['stock_fp']}** | **{agg['cal_fp']}** | "
        f"**{agg['fp_reduction_pct']}%** | **{agg['stock_fp_rate']:.3f}** | "
        f"**{agg['cal_fp_rate']:.3f}** | **{agg['cal_real_missed']}** |",
    )
    lines.append('')
    lines.append('## Zero-FN and Safety Checks')
    lines.append('')
    for repo in metrics['repos']:
        safety = repo['safety']
        lines.append(
            f"- `{repo['repo']}`: calibrated missed real labels = "
            f"{repo['calibrated']['real_labels_missed'] or 'none'}; "
            f"findings removed by calibration = {safety['removed_findings']} "
            f"({safety['removed_benign_findings']} benign, "
            f"{safety['removed_unlabeled_findings']} unlabeled); "
            f"real secrets removed = {len(safety['real_secrets_removed'])}",
        )
    lines.append('')
    lines.append('## Calibration Decision Summary (entropy evaluations)')
    lines.append('')
    lines.append('| Repository | Evaluated | Reported | Suppressed |')
    lines.append('| --- | --- | --- | --- |')
    for repo in metrics['repos']:
        summary = repo['decision_summary']
        lines.append(
            f"| `{repo['repo']}` | {summary['evaluated']} | "
            f"{summary['reported']} | {summary['suppressed']} |",
        )
    lines.append('')
    lines.append('## CLI End-to-End Smoke (`detect-secrets scan --calibration-rules`)')
    lines.append('')
    lines.append('| Repository | Exit code | Baseline findings | Calibration report |')
    lines.append('| --- | --- | --- | --- |')
    for name, result in cli_results.items():
        lines.append(
            f"| `{name}` | {result['returncode']} | "
            f"{result['findings_in_baseline']} | `{result['report']}` |",
        )
    lines.append('')
    lines.append('## Acceptance Gates')
    lines.append('')
    for check in metrics['gates']:
        mark = 'PASS' if check['passed'] else 'FAIL'
        lines.append(f"- [{mark}] {check['name']}: {check['detail']}")
    lines.append('')
    return '\n'.join(lines)


def render_rules_review(rules) -> str:
    lines = [
        '# Calibration Rules Review',
        '',
        f"- ruleset id: `{rules.ruleset_id}`",
        f"- version: `{rules.version}`",
        f"- SHA-256 of rules file: `{rules.rules_sha256}`",
        '- source: `detect_secrets/calibration/default_rules.yaml`',
        '',
        'Every rule below is declarative and editable; the engine validates '
        'references and regexes at load time and records the rules SHA-256 '
        'with every decision. The built-in credential-field safety net '
        '(`SAFETY_SECRET_FIELD_PATTERNS` in '
        '`detect_secrets/calibration/rules.py`) always forces the '
        '`secret-field` group (delta 0) and cannot be overridden by rules.',
        '',
        '| Rule | Priority | Group (adjustments) | Matchers | Rationale |',
        '| --- | --- | --- | --- | --- |',
    ]
    for row in rules.review_table():
        deltas = f"delta={row['group_adjustment']}"
        by_plugin = row['group_adjustment_by_plugin']
        if by_plugin:
            deltas += '; ' + ', '.join(
                f'{name}={value}' for name, value in sorted(by_plugin.items())
            )
        when = row['when']
        matcher_parts = []
        if when['file_globs']:
            matcher_parts.append('files=' + ','.join(when['file_globs']))
        if when['file_kinds']:
            matcher_parts.append('kinds=' + ','.join(when['file_kinds']))
        if when['field_names']:
            matcher_parts.append('fields=' + ','.join(when['field_names']))
        if when['field_patterns']:
            matcher_parts.append('field_re=' + ' | '.join(when['field_patterns']))
        rationale = (row['rationale'] or '').replace('|', '\\|').replace('\n', ' ')
        matcher = '; '.join(matcher_parts).replace('|', '\\|')
        lines.append(
            f"| `{row['rule_id']}` | {row['priority']} | `{row['group']}` "
            f"({deltas}) | {matcher} | {rationale} |",
        )
    lines.append('')
    return '\n'.join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--skip-cli', action='store_true',
        help='skip CLI subprocess smoke runs',
    )
    args = parser.parse_args(argv)

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    rules = load_rules(str(RULES_PATH))

    repo_results: List[Dict[str, Any]] = []
    all_decisions: List[Dict[str, Any]] = []
    for name in REPO_NAMES:
        print(f'Evaluating {name} ...', flush=True)
        result = evaluate_repo(name, rules)
        all_decisions.extend(result['_decisions'])
        repo_results.append(result)
        cal = result['calibrated']
        print(
            f"  stock FP={result['stock']['benign_fp_findings']} "
            f"cal FP={cal['benign_fp_findings']} "
            f"reduction={cal['fp_reduction_pct']}% "
            f"real missed={len(cal['real_labels_missed'])} "
            f"unlabeled cal={len(result['_unlabeled_cal'])}",
            flush=True,
        )

    agg_stock_fp = sum(r['stock']['benign_fp_findings'] for r in repo_results)
    agg_cal_fp = sum(r['calibrated']['benign_fp_findings'] for r in repo_results)
    agg_stock_real = sum(r['stock']['real_findings'] for r in repo_results)
    agg_cal_real = sum(r['calibrated']['real_findings'] for r in repo_results)
    agg_real_labels = sum(r['labels']['real_secrets'] for r in repo_results)
    agg_benign_labels = sum(r['labels']['benign_high_entropy'] for r in repo_results)
    agg_cal_missed = sum(len(r['calibrated']['real_labels_missed']) for r in repo_results)
    agg_stock_missed = sum(len(r['stock']['real_labels_missed']) for r in repo_results)
    agg_reduction = (
        (agg_stock_fp - agg_cal_fp) / agg_stock_fp * 100.0 if agg_stock_fp else 0.0
    )
    agg_stock_fp_rate = (
        agg_stock_fp / (agg_stock_real + agg_stock_fp)
        if (agg_stock_real + agg_stock_fp) else 0.0
    )
    agg_cal_fp_rate = (
        agg_cal_fp / (agg_cal_real + agg_cal_fp)
        if (agg_cal_real + agg_cal_fp) else 0.0
    )

    gates = [
        {
            'name': 'zero-false-negative (calibrated)',
            'passed': agg_cal_missed == 0,
            'detail': f'{agg_real_labels} labeled real secrets; '
                      f'{agg_cal_missed} missed by calibrated scan '
                      f'(stock missed {agg_stock_missed})',
        },
        {
            'name': 'material stock false-positive baseline per repo',
            'passed': all(r['stock']['benign_fp_findings'] >= 10 for r in repo_results),
            'detail': ', '.join(
                f"{r['repo']}={r['stock']['benign_fp_findings']}"
                for r in repo_results
            ),
        },
        {
            'name': f'aggregate FP reduction >= {MIN_AGGREGATE_FP_REDUCTION_PCT}%',
            'passed': agg_reduction >= MIN_AGGREGATE_FP_REDUCTION_PCT,
            'detail': f'stock FP findings={agg_stock_fp}, calibrated={agg_cal_fp}, '
                      f'reduction={agg_reduction:.2f}%',
        },
        {
            'name': f'each repo FP reduction >= {MIN_PER_REPO_FP_REDUCTION_PCT}%',
            'passed': all(
                r['calibrated']['fp_reduction_pct'] >= MIN_PER_REPO_FP_REDUCTION_PCT
                or r['stock']['benign_fp_findings'] == 0
                for r in repo_results
            ),
            'detail': ', '.join(
                f"{r['repo']}={r['calibrated']['fp_reduction_pct']}%"
                for r in repo_results
            ),
        },
        {
            'name': 'no real-secret finding removed by calibration',
            'passed': all(
                not r['safety']['real_secrets_removed'] for r in repo_results
            ),
            'detail': 'removed real findings='
                      + str(sum(
                          len(r['safety']['real_secrets_removed'])
                          for r in repo_results
                      )),
        },
    ]

    cli_results: Dict[str, Any] = {}
    if not args.skip_cli:
        for name in REPO_NAMES:
            print(f'CLI smoke {name} ...', flush=True)
            cli_results[name] = run_cli_smoke(name)
            print(
                f"  exit={cli_results[name]['returncode']} "
                f"findings={cli_results[name]['findings_in_baseline']}",
                flush=True,
            )

    serializable_repos = [
        {key: value for key, value in result.items() if not key.startswith('_')}
        for result in repo_results
    ]

    metrics = {
        'rules': {
            'ruleset_id': rules.ruleset_id,
            'version': rules.version,
            'rules_sha256': rules.rules_sha256,
            'source': str(RULES_PATH.relative_to(TASK_ROOT)),
        },
        'repos': serializable_repos,
        'aggregate': {
            'real_labels': agg_real_labels,
            'benign_labels': agg_benign_labels,
            'stock_fp': agg_stock_fp,
            'cal_fp': agg_cal_fp,
            'stock_real_findings': agg_stock_real,
            'cal_real_findings': agg_cal_real,
            'stock_fp_rate': round(agg_stock_fp_rate, 4),
            'cal_fp_rate': round(agg_cal_fp_rate, 4),
            'fp_reduction_pct': round(agg_reduction, 2),
            'cal_real_missed': agg_cal_missed,
            'stock_real_missed': agg_stock_missed,
        },
        'gates': gates,
        'cli_smoke': cli_results,
    }
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    (ARTIFACTS / 'metrics.json').write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + '\n', encoding='utf-8',
    )

    with (ARTIFACTS / 'calibration_decisions.jsonl').open('w', encoding='utf-8') as handle:
        for record in all_decisions:
            handle.write(json.dumps(record, sort_keys=True) + '\n')

    findings_audit = {
        repo['repo']: {
            'stock': repo['_stock_findings'],
            'calibrated': repo['_cal_findings'],
            'unlabeled_calibrated': repo['_unlabeled_cal'],
        }
        for repo in repo_results
    }
    (ARTIFACTS / 'findings_audit.json').write_text(
        json.dumps(findings_audit, indent=2, sort_keys=True) + '\n',
        encoding='utf-8',
    )

    report_metrics = dict(metrics)
    report_metrics['_rules'] = rules
    (ARTIFACTS / 'acceptance_report.md').write_text(
        render_report(report_metrics, cli_results) + '\n', encoding='utf-8',
    )
    (ARTIFACTS / 'rules_review.md').write_text(
        render_rules_review(rules) + '\n', encoding='utf-8',
    )

    print('\n=== Acceptance summary ===')
    print(json.dumps(metrics['aggregate'], indent=2, sort_keys=True))
    for gate in gates:
        print(f"[{'PASS' if gate['passed'] else 'FAIL'}] {gate['name']}: {gate['detail']}")

    if not all(gate['passed'] for gate in gates):
        print('\nACCEPTANCE GATES FAILED', file=sys.stderr)
        return 1
    print('\nACCEPTANCE PASSED')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
