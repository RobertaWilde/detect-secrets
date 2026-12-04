"""Declarative, reviewable calibration rules and the entropy decision engine.

A ruleset is a versioned YAML/JSON document with two concepts:

* **threshold groups** -- named entropy cutoffs expressed as adjustments to
  the plugin's configured ``limit`` (with optional per-plugin overrides and a
  minimum value length);
* **context rules** -- matchers over file globs / file kinds and field-name
  patterns, each mapping a context to a group and carrying a human-readable
  rationale and evidence note.

The engine never lowers the bar for credential-looking field names: a
built-in safety net routes them to the ``secret-field`` group (adjustment
``0``) regardless of the loaded rules. All other threshold adjustments are
non-negative, so calibration can only suppress candidates that the ruleset
explicitly classifies as benign context -- a monotonicity property that the
acceptance suite verifies against labeled ground truth.
"""

import fnmatch
import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Optional
from typing import Pattern
from typing import Sequence
from typing import Tuple
from typing import Union

import yaml

from .context import FileContext
from .context import build_file_context


DEFAULT_RULES_FILENAME = 'default_rules.yaml'
SCHEMA_VERSION = 1

#: Field names that always denote credentials. This safety net is built into
#: the engine and cannot be widened/removed by a user ruleset. Patterns are
#: matched (search) against the normalized, lower-cased field name.
SAFETY_SECRET_FIELD_PATTERNS: Sequence[str] = (
    r'(^|[_-])(api[_-]?key|apikey)([_-]?$|[_-])',
    r'(^|[_-])(secret|client[_-]?secret|secret[_-]?key|access[_-]?key)'
    r'([_-]|$)',
    r'(^|[_-])(private[_-]?key|privatekey|signing[_-]?key|encryption[_-]?key'
    r'|master[_-]?key|hmac[_-]?key|symmetric[_-]?key)([_-]|$)',
    r'(^|[_-])(password|passwd|pwd|passphrase|credential|credentials)'
    r'([_-]|$)',
    r'(^|[_-])(token|access[_-]?token|refresh[_-]?token|auth[_-]?token'
    r'|bearer|authorization|auth|webhook[_-]?secret)([_-]|$)',
    r'(^|[_-])(connection[_-]?string|database[_-]?url|db[_-]?url|redis[_-]?url)'
    r'([_-]|$)',
    r'^(authorization|proxy[_-]?authorization)$',
)

_SAFETY_REGEXES: List[Pattern[str]] = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in SAFETY_SECRET_FIELD_PATTERNS
]


class CalibrationRulesError(ValueError):
    """Raised when a calibration rules document is invalid."""


@dataclass(frozen=True)
class ThresholdGroup:
    """A named entropy cutoff profile.

    The effective cutoff for a plugin is ``plugin.entropy_limit + adjustment``
    (clamped to the valid ``[0, 8]`` entropy range). ``adjustment_by_plugin``
    allows the same group to use plugin-specific deltas because the Base64 and
    Hex entropy measures have different scales.
    """

    name: str
    description: str = ''
    adjustment: float = 0.0
    adjustment_by_plugin: Dict[str, float] = field(default_factory=dict)
    min_length: Optional[int] = None

    def adjustment_for(self, plugin_classname: str) -> float:
        return float(
            self.adjustment_by_plugin.get(plugin_classname, self.adjustment),
        )


@dataclass(frozen=True)
class ContextMatcher:
    """Declarative context match. Empty dimensions act as wildcards."""

    file_globs: Tuple[str, ...] = ()
    file_kinds: Tuple[str, ...] = ()
    field_names: Tuple[str, ...] = ()
    field_patterns: Tuple[Pattern[str], ...] = ()

    def matches(self, context: FileContext) -> bool:
        file_constraints = bool(self.file_kinds or self.file_globs)
        if file_constraints:
            file_matched = False
            if self.file_kinds and context.file_kind in self.file_kinds:
                file_matched = True
            if self.file_globs:
                targets = (context.basename, context.filename.replace('\\', '/'))
                if any(
                    fnmatch.fnmatch(target, pattern)
                    for pattern in self.file_globs
                    for target in targets
                ):
                    file_matched = True
            if not file_matched:
                return False

        field_constraints = bool(self.field_names or self.field_patterns)
        if field_constraints:
            if context.field_name is None:
                return False
            field_matched = context.field_name in self.field_names
            if not field_matched and self.field_patterns:
                field_matched = any(
                    regex.search(context.field_name)
                    for regex in self.field_patterns
                )
            if not field_matched:
                return False
        return True

    def describe(self) -> Dict[str, Any]:
        return {
            'file_globs': list(self.file_globs),
            'file_kinds': list(self.file_kinds),
            'field_names': list(self.field_names),
            'field_patterns': [pattern.pattern for pattern in self.field_patterns],
        }


@dataclass(frozen=True)
class ContextRule:
    rule_id: str
    group: str
    matcher: ContextMatcher
    priority: int = 100
    rationale: str = ''
    evidence: str = ''


@dataclass
class CalibrationRules:
    schema_version: int
    ruleset_id: str
    version: str
    default_group: str
    groups: Dict[str, ThresholdGroup]
    rules: List[ContextRule]
    rules_sha256: str
    source_path: Optional[str] = None

    def ordered_rules(self) -> List[ContextRule]:
        return sorted(self.rules, key=lambda rule: (rule.priority, rule.rule_id))

    def review_table(self) -> List[Dict[str, Any]]:
        """Return a JSON-serializable, human-reviewable rule listing."""
        rows: List[Dict[str, Any]] = []
        for rule in self.ordered_rules():
            group = self.groups.get(rule.group)
            rows.append({
                'rule_id': rule.rule_id,
                'priority': rule.priority,
                'group': rule.group,
                'group_adjustment': (
                    None if group is None else group.adjustment
                ),
                'group_adjustment_by_plugin': (
                    {} if group is None else dict(group.adjustment_by_plugin)
                ),
                'min_length': None if group is None else group.min_length,
                'when': rule.matcher.describe(),
                'rationale': rule.rationale,
                'evidence': rule.evidence,
            })
        return rows


@dataclass
class CalibrationDecision:
    """The full basis of one entropy threshold decision."""

    ruleset_id: str
    rules_version: str
    rules_sha256: str
    plugin: str
    filename: str
    file_kind: str
    field_name: Optional[str]
    secret_hash: str
    value_length: int
    entropy: float
    base_limit: float
    group: str
    threshold_delta: float
    effective_limit: float
    matched_rule_ids: List[str]
    rationales: List[str]
    length_guard_applied: bool
    safety_override: bool
    passes: bool

    @property
    def decision(self) -> str:
        return 'reported' if self.passes else 'suppressed'

    def basis(self) -> Dict[str, Any]:
        """Compact basis block attached to a reported ``PotentialSecret``."""
        return {
            'ruleset_id': self.ruleset_id,
            'rules_version': self.rules_version,
            'rules_sha256': self.rules_sha256,
            'plugin': self.plugin,
            'file_kind': self.file_kind,
            'field_name': self.field_name,
            'entropy': round(self.entropy, 4),
            'base_limit': self.base_limit,
            'group': self.group,
            'threshold_delta': round(self.threshold_delta, 4),
            'effective_limit': round(self.effective_limit, 4),
            'matched_rule_ids': list(self.matched_rule_ids),
            'rationale': list(self.rationales),
            'safety_override': self.safety_override,
            'length_guard_applied': self.length_guard_applied,
            'decision': self.decision,
        }

    def to_record(self) -> Dict[str, Any]:
        record = self.basis()
        record.update({
            'filename': self.filename,
            'secret_hash': self.secret_hash,
            'value_length': self.value_length,
        })
        return record


class CalibrationRecorder:
    """Collects every decision (including suppressed candidates) in-process."""

    def __init__(self) -> None:
        self.decisions: List[CalibrationDecision] = []

    def record(self, decision: CalibrationDecision) -> None:
        self.decisions.append(decision)

    def as_records(self) -> List[Dict[str, Any]]:
        return [decision.to_record() for decision in self.decisions]

    def write_jsonl(self, path: str) -> None:
        with open(path, 'w', encoding='utf-8') as handle:
            for record in self.as_records():
                handle.write(json.dumps(record, sort_keys=True) + '\n')

    def summary(self) -> Dict[str, Any]:
        reported = [d for d in self.decisions if d.passes]
        suppressed = [d for d in self.decisions if not d.passes]
        by_group: Dict[str, Dict[str, int]] = {}
        for decision in self.decisions:
            bucket = by_group.setdefault(
                decision.group,
                {'evaluated': 0, 'reported': 0, 'suppressed': 0},
            )
            bucket['evaluated'] += 1
            bucket['reported' if decision.passes else 'suppressed'] += 1
        by_rule: Dict[str, int] = {}
        for decision in self.decisions:
            for rule_id in decision.matched_rule_ids:
                by_rule[rule_id] = by_rule.get(rule_id, 0) + 1
        return {
            'evaluated': len(self.decisions),
            'reported': len(reported),
            'suppressed': len(suppressed),
            'by_group': by_group,
            'by_rule': by_rule,
        }


class EntropyCalibrator:
    """Resolves context-specific entropy thresholds for entropy plugins."""

    def __init__(
        self,
        rules: CalibrationRules,
        recorder: Optional[CalibrationRecorder] = None,
        enabled: bool = True,
    ) -> None:
        self.rules = rules
        self.recorder = recorder or CalibrationRecorder()
        self.enabled = enabled

    @classmethod
    def default(
        cls,
        recorder: Optional[CalibrationRecorder] = None,
    ) -> 'EntropyCalibrator':
        return cls(load_default_rules(), recorder=recorder)

    @classmethod
    def coerce(
        cls,
        calibration: Optional[Union['EntropyCalibrator', Mapping[str, Any], str, bool]],
        recorder: Optional[CalibrationRecorder] = None,
    ) -> Optional['EntropyCalibrator']:
        """Normalize the ``calibration`` plugin constructor argument.

        Accepted forms:

        * ``None`` / ``False`` -- calibration disabled (legacy behavior);
        * ``True`` -- use the shipped default ruleset;
        * a path string (``.yaml``/``.yml``/``.json``) -- load that ruleset;
        * a mapping with ``rules_file`` (path or ``None`` for built-in) and
          optional ``enabled`` -- the form persisted in baselines;
        * an existing :class:`EntropyCalibrator` (shared recorder support).
        """
        if calibration is None or calibration is False:
            return None

        if isinstance(calibration, EntropyCalibrator):
            return calibration

        if calibration is True:
            return cls.default(recorder=recorder)

        if isinstance(calibration, str):
            return cls(load_rules(calibration), recorder=recorder)

        if isinstance(calibration, Mapping):
            config = dict(calibration)
            if config.get('enabled', True) is False:
                return None
            rules_file = config.get('rules_file')
            if not rules_file:
                return cls.default(recorder=recorder)
            return cls(load_rules(str(rules_file)), recorder=recorder)

        raise CalibrationRulesError(
            f'Unsupported calibration configuration: {calibration!r}',
        )

    def config_for_serialization(self) -> Dict[str, Any]:
        """Constructor-compatible config that survives baseline JSON round-trips."""
        # The shipped ruleset lives inside the package and is resolved by the
        # constructor when ``rules_file`` is None; serializing its absolute
        # checkout/install path would make baselines non-portable.
        rules_file = self.rules.source_path
        if rules_file and os.path.abspath(rules_file) == default_rules_path():
            rules_file = None

        return {
            'enabled': True,
            'rules_file': rules_file,
            'ruleset_id': self.rules.ruleset_id,
            'rules_version': self.rules.version,
            'rules_sha256': self.rules.rules_sha256,
        }

    def evaluate(
        self,
        *,
        filename: str,
        line: str,
        value: str,
        plugin: Any,
    ) -> CalibrationDecision:
        context = build_file_context(filename, line, value)
        entropy = float(plugin.calculate_shannon_entropy(value))
        base_limit = float(plugin.entropy_limit)
        plugin_name = type(plugin).__name__
        secret_hash = _hash_secret(value)

        matched_rule_ids: List[str] = []
        rationales: List[str] = []
        safety_override = False
        length_guard = False

        chosen_group_name = self.rules.default_group
        chosen_group = self.rules.groups.get(
            chosen_group_name,
            ThresholdGroup(name=chosen_group_name),
        )

        # Built-in safety net: credential-looking fields always use the stock
        # cutoff. This takes precedence over every user rule.
        if context.field_name and any(
            regex.search(context.field_name) for regex in _SAFETY_REGEXES
        ):
            safety_override = True
            matched_rule_ids.append('__builtin__:secret-field-safety')
            rationales.append(
                f'Field {context.field_name!r} denotes a credential; '
                'built-in safety rule keeps the stock entropy cutoff.',
            )
            chosen_group_name = 'secret-field'
            chosen_group = self.rules.groups.get(
                'secret-field',
                ThresholdGroup(name='secret-field', adjustment=0.0),
            )
        else:
            for rule in self.rules.ordered_rules():
                if rule.matcher.matches(context):
                    matched_rule_ids.append(rule.rule_id)
                    if rule.rationale:
                        rationales.append(rule.rationale)
                    chosen_group_name = rule.group
                    chosen_group = self.rules.groups.get(
                        rule.group,
                        ThresholdGroup(name=rule.group),
                    )
                    break

        delta = chosen_group.adjustment_for(plugin_name)
        effective_limit = base_limit + delta
        effective_limit = max(0.0, min(8.0, effective_limit))

        if chosen_group.min_length is not None and len(value) < chosen_group.min_length:
            length_guard = True
            effective_limit = base_limit

        passes = entropy > effective_limit

        decision = CalibrationDecision(
            ruleset_id=self.rules.ruleset_id,
            rules_version=self.rules.version,
            rules_sha256=self.rules.rules_sha256,
            plugin=plugin_name,
            filename=filename,
            file_kind=context.file_kind,
            field_name=context.field_name,
            secret_hash=secret_hash,
            value_length=len(value),
            entropy=entropy,
            base_limit=base_limit,
            group=chosen_group_name,
            threshold_delta=round(effective_limit - base_limit, 6),
            effective_limit=effective_limit,
            matched_rule_ids=matched_rule_ids,
            rationales=rationales,
            length_guard_applied=length_guard,
            safety_override=safety_override,
            passes=passes,
        )
        self.recorder.record(decision)
        return decision


def _hash_secret(secret: str) -> str:
    return hashlib.sha1(secret.encode('utf-8')).hexdigest()


def default_rules_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), DEFAULT_RULES_FILENAME)


def load_default_rules() -> CalibrationRules:
    return load_rules(default_rules_path())


def load_rules(path: str) -> CalibrationRules:
    """Load and validate a YAML/JSON ruleset from ``path``."""
    if not os.path.isfile(path):
        raise CalibrationRulesError(f'Calibration rules file does not exist: {path}')

    with open(path, 'r', encoding='utf-8') as handle:
        raw_bytes = handle.read()

    try:
        document = yaml.safe_load(raw_bytes)
    except yaml.YAMLError as exc:
        raise CalibrationRulesError(f'Invalid YAML in {path}: {exc}') from exc

    if not isinstance(document, Mapping):
        raise CalibrationRulesError(
            f'Calibration rules {path} must contain a mapping at the top level',
        )

    rules_sha256 = hashlib.sha256(raw_bytes.encode('utf-8')).hexdigest()
    return parse_rules(document, rules_sha256=rules_sha256, source_path=os.path.abspath(path))


def parse_rules(
    document: Mapping[str, Any],
    *,
    rules_sha256: Optional[str] = None,
    source_path: Optional[str] = None,
) -> CalibrationRules:
    """Validate a rules mapping and build a :class:`CalibrationRules`."""
    schema_version = document.get('schema_version', SCHEMA_VERSION)
    if schema_version != SCHEMA_VERSION:
        raise CalibrationRulesError(
            f'Unsupported calibration schema_version {schema_version!r}; '
            f'expected {SCHEMA_VERSION}',
        )

    ruleset_id = str(document.get('ruleset_id', 'unnamed-ruleset'))
    version = str(document.get('version', '0.0.0'))
    default_group = str(document.get('defaults', {}).get('group', 'legacy-default'))

    groups_raw = document.get('groups', {})
    if not isinstance(groups_raw, Mapping):
        raise CalibrationRulesError('`groups` must be a mapping of group name to config')

    groups: Dict[str, ThresholdGroup] = {}
    for group_name, group_config in groups_raw.items():
        if not isinstance(group_config, Mapping):
            raise CalibrationRulesError(f'Group {group_name!r} must be a mapping')
        adjustment = float(group_config.get('adjustment', 0.0))
        if not -8.0 <= adjustment <= 8.0:
            raise CalibrationRulesError(
                f'Group {group_name!r} adjustment {adjustment} out of range [-8, 8]',
            )
        by_plugin_raw = group_config.get('adjustment_by_plugin', {})
        if not isinstance(by_plugin_raw, Mapping):
            raise CalibrationRulesError(
                f'Group {group_name!r} `adjustment_by_plugin` must be a mapping',
            )
        by_plugin = {
            str(name): float(delta)
            for name, delta in by_plugin_raw.items()
        }
        min_length = group_config.get('min_length')
        groups[str(group_name)] = ThresholdGroup(
            name=str(group_name),
            description=str(group_config.get('description', '')),
            adjustment=adjustment,
            adjustment_by_plugin=by_plugin,
            min_length=None if min_length is None else int(min_length),
        )

    if default_group not in groups:
        groups[default_group] = ThresholdGroup(name=default_group)

    rules_raw = document.get('rules', [])
    if not isinstance(rules_raw, Sequence) or isinstance(rules_raw, (str, bytes)):
        raise CalibrationRulesError('`rules` must be a list of rule mappings')

    rules: List[ContextRule] = []
    seen_ids = set()
    for index, rule_raw in enumerate(rules_raw):
        if not isinstance(rule_raw, Mapping):
            raise CalibrationRulesError(f'Rule #{index} must be a mapping')
        rule_id = str(rule_raw.get('id') or f'rule-{index}')
        if rule_id in seen_ids:
            raise CalibrationRulesError(f'Duplicate calibration rule id: {rule_id}')
        seen_ids.add(rule_id)

        group_name = str(rule_raw.get('group', default_group))
        if group_name not in groups:
            raise CalibrationRulesError(
                f'Rule {rule_id!r} references unknown group {group_name!r}',
            )

        when = rule_raw.get('when', {})
        if not isinstance(when, Mapping):
            raise CalibrationRulesError(f'Rule {rule_id!r} `when` must be a mapping')

        file_globs = tuple(str(item) for item in when.get('file_globs', ()))
        file_kinds = tuple(str(item) for item in when.get('file_kinds', ()))
        field_names = tuple(
            str(item).lower() for item in when.get('field_names', ())
        )
        field_patterns: List[Pattern[str]] = []
        for pattern in when.get('field_patterns', ()):
            try:
                field_patterns.append(re.compile(str(pattern), re.IGNORECASE))
            except re.error as exc:
                raise CalibrationRulesError(
                    f'Rule {rule_id!r} has invalid field pattern {pattern!r}: {exc}',
                ) from exc

        if not (file_globs or file_kinds or field_names or field_patterns):
            raise CalibrationRulesError(
                f'Rule {rule_id!r} must specify at least one matcher dimension',
            )

        rules.append(
            ContextRule(
                rule_id=rule_id,
                group=group_name,
                matcher=ContextMatcher(
                    file_globs=file_globs,
                    file_kinds=file_kinds,
                    field_names=field_names,
                    field_patterns=tuple(field_patterns),
                ),
                priority=int(rule_raw.get('priority', 100)),
                rationale=str(rule_raw.get('rationale', '')),
                evidence=str(rule_raw.get('evidence', '')),
            ),
        )

    if rules_sha256 is None:
        canonical = json.dumps(document, sort_keys=True, default=str).encode('utf-8')
        rules_sha256 = hashlib.sha256(canonical).hexdigest()

    return CalibrationRules(
        schema_version=SCHEMA_VERSION,
        ruleset_id=ruleset_id,
        version=version,
        default_group=default_group,
        groups=groups,
        rules=rules,
        rules_sha256=rules_sha256,
        source_path=source_path,
    )


def iter_rule_ids(rules: CalibrationRules) -> Iterable[str]:
    return (rule.rule_id for rule in rules.ordered_rules())
