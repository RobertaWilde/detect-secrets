"""
Every alert produced by a scan carries an ordered list of human-readable
reasons explaining *why* the string was flagged (and why it survived the
filters). This module centralizes the bookkeeping for that evidence, so that
triage no longer has to guess at what the scanner was thinking.

The evidence is intentionally kept separate from the fields used for secret
identity (``fields_to_compare``): two occurrences of the same secret in the
same file are still the same alert regardless of how much evidence we managed
to collect for each one.
"""
from typing import Any
from typing import Dict
from typing import List


def add_evidence(obj: Any, reason: str, **details: Any) -> None:
    """Attach a judgment reason to an object (typically a PotentialSecret).

    :param reason: short, stable identifier of the rule that fired,
        e.g. ``entropy`` or ``filter:sequential_string``.
    :param details: optional structured context (entropy value, limit, ...)
        rendered alongside the reason.
    """
    evidence: List[Dict[str, Any]] = getattr(obj, 'evidence', None) or []
    entry: Dict[str, Any] = {'reason': reason}
    entry.update(details)
    evidence.append(entry)
    setattr(obj, 'evidence', evidence)


def get_evidence(obj: Any) -> List[Dict[str, Any]]:
    return getattr(obj, 'evidence', None) or []


def format_evidence(obj: Any) -> str:
    """Render the evidence chain as a single human-readable string."""
    evidence = get_evidence(obj)
    if not evidence:
        return ''

    lines = []
    for entry in evidence:
        reason = entry['reason']
        details = ', '.join(
            f'{key}={value}'
            for key, value in entry.items()
            if key != 'reason'
        )
        lines.append(f'- {reason} ({details})' if details else f'- {reason}')

    return '\n'.join(lines)
