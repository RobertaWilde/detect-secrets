"""Context-aware calibration for entropy-based secret detection.

The stock entropy plugins apply a single cutoff (``limit``) regardless of the
surrounding context. This package adds a reviewable calibration layer that:

* classifies the file type / path context of a candidate,
* extracts the associated field name (the assignment key),
* resolves a named threshold group from a declarative, versioned ruleset,
* records the full basis of every decision (rule ids, group, entropy and the
  effective threshold) so that every suppression or alert is auditable.

The calibration layer is opt-in: when no ruleset / calibrator is configured,
the entropy plugins behave exactly as before.
"""

from .context import FileContext
from .context import build_file_context
from .context import classify_file_kind
from .context import extract_field_name
from .rules import CalibrationDecision
from .rules import CalibrationRecorder
from .rules import CalibrationRules
from .rules import CalibrationRulesError
from .rules import ContextMatcher
from .rules import ContextRule
from .rules import EntropyCalibrator
from .rules import ThresholdGroup
from .rules import load_default_rules
from .rules import load_rules

__all__ = [
    'CalibrationDecision',
    'CalibrationRecorder',
    'CalibrationRules',
    'CalibrationRulesError',
    'ContextMatcher',
    'ContextRule',
    'EntropyCalibrator',
    'FileContext',
    'ThresholdGroup',
    'build_file_context',
    'classify_file_kind',
    'extract_field_name',
    'load_default_rules',
    'load_rules',
]
