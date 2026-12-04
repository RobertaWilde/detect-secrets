"""Serialization helpers for calibration basis output."""

import json
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Optional


def build_calibration_report(secrets: Iterable[Any]) -> Dict[str, Any]:
    """Build a JSON-serializable calibration report from a SecretsCollection.

    ``SecretsCollection`` iterates as ``(filename, PotentialSecret)`` tuples;
    a flat iterable of ``PotentialSecret`` is also accepted.
    """
    entries: List[Dict[str, Any]] = []
    ruleset: Optional[Dict[str, Any]] = None

    for item in secrets:
        secret = item[1] if isinstance(item, tuple) else item
        basis = getattr(secret, 'calibration', None)
        if not basis:
            continue
        entries.append({
            'filename': secret.filename,
            'line_number': secret.line_number,
            'type': secret.type,
            'hashed_secret': secret.secret_hash,
            'calibration': basis,
        })
        if ruleset is None:
            ruleset = {
                'ruleset_id': basis.get('ruleset_id'),
                'rules_version': basis.get('rules_version'),
                'rules_sha256': basis.get('rules_sha256'),
            }

    return {
        'report_type': 'detect-secrets-calibration-basis',
        'ruleset': ruleset or {},
        'reported_findings': len(entries),
        'decisions': entries,
    }


def write_calibration_report(path: str, secrets: Iterable[Any]) -> None:
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(build_calibration_report(secrets), handle, indent=2, sort_keys=True)
        handle.write('\n')
