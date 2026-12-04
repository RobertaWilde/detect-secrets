import json
import re

import pytest

from detect_secrets.calibration import CalibrationRecorder
from detect_secrets.calibration import CalibrationRulesError
from detect_secrets.calibration import ContextMatcher
from detect_secrets.calibration import EntropyCalibrator
from detect_secrets.calibration import load_default_rules
from detect_secrets.calibration import load_rules
from detect_secrets.calibration.rules import parse_rules
from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString
from detect_secrets.plugins.high_entropy_strings import HexHighEntropyString


HEX_SECRET = '2b00042f7481c7b056c4b410d28f33cf'
LONG_B64_SECRET = (
    'I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL_vNkW6CRas4Lo42vqJMT0M6riJf'
    'ma_f-pTAuoX2U='
)


class TestShippedRuleset:
    @staticmethod
    def test_loads_and_validates():
        rules = load_default_rules()
        assert rules.schema_version == 1
        assert rules.ruleset_id == 'detect-secrets-context-calibration-default'
        assert len(rules.rules) >= 6
        assert len(rules.rules_sha256) == 64

        for rule in rules.rules:
            assert rule.group in rules.groups
            assert rule.matcher.file_globs or rule.matcher.file_kinds or (
                rule.matcher.field_names or rule.matcher.field_patterns
            )

    @staticmethod
    def test_sha_is_stable_across_loads():
        assert load_default_rules().rules_sha256 == load_default_rules().rules_sha256

    @staticmethod
    def test_review_table_is_json_serializable():
        rows = load_default_rules().review_table()
        assert rows and all('rule_id' in row and 'rationale' in row for row in rows)
        json.dumps(rows)


class TestRulesValidation:
    @staticmethod
    def _write(tmp_path, document):
        path = tmp_path / 'rules.yaml'
        path.write_text(json.dumps(document), encoding='utf-8')
        return str(path)

    def test_unknown_group_reference_rejected(self, tmp_path):
        document = {
            'schema_version': 1,
            'groups': {'g': {'adjustment': 0.1}},
            'rules': [
                {'id': 'r1', 'group': 'missing', 'when': {'field_names': ['x']}},
            ],
        }
        with pytest.raises(CalibrationRulesError):
            load_rules(self._write(tmp_path, document))

    def test_duplicate_rule_id_rejected(self, tmp_path):
        document = {
            'groups': {'g': {}},
            'rules': [
                {'id': 'dup', 'group': 'g', 'when': {'field_names': ['a']}},
                {'id': 'dup', 'group': 'g', 'when': {'field_names': ['b']}},
            ],
        }
        with pytest.raises(CalibrationRulesError):
            load_rules(self._write(tmp_path, document))

    def test_invalid_field_regex_rejected(self, tmp_path):
        document = {
            'groups': {'g': {}},
            'rules': [
                {'id': 'r1', 'group': 'g', 'when': {'field_patterns': ['(']}},
            ],
        }
        with pytest.raises(CalibrationRulesError):
            load_rules(self._write(tmp_path, document))

    def test_rule_without_matcher_dimension_rejected(self, tmp_path):
        document = {
            'groups': {'g': {}},
            'rules': [{'id': 'r1', 'group': 'g', 'when': {}}],
        }
        with pytest.raises(CalibrationRulesError):
            load_rules(self._write(tmp_path, document))

    def test_unsupported_schema_version_rejected(self):
        with pytest.raises(CalibrationRulesError):
            parse_rules({'schema_version': 99, 'groups': {}, 'rules': []})

    def test_missing_file_raises(self):
        with pytest.raises(CalibrationRulesError):
            load_rules('/nonexistent/calibration-rules.yaml')


class TestMatcherSemantics:
    @staticmethod
    def _context(field_name='checksum', file_kind='yaml', basename='c.yaml', filename='c.yaml'):
        from detect_secrets.calibration.context import FileContext

        return FileContext(
            filename=filename, basename=basename, extension='.yaml',
            file_kind=file_kind, file_type_enum=None, field_name=field_name,
        )

    def test_field_dimension_alternatives_are_or(self):
        matcher = ContextMatcher(
            field_names=('bucket',),
            field_patterns=(re.compile(r'checksum'),),
        )
        assert matcher.matches(self._context(field_name='bucket'))
        assert matcher.matches(self._context(field_name='content_checksum'))
        assert not matcher.matches(self._context(field_name='password'))

    def test_file_dimension_alternatives_are_or(self):
        matcher = ContextMatcher(file_globs=('*.tf',), file_kinds=('yaml',))
        assert matcher.matches(self._context(file_kind='terraform', basename='a.tf', filename='a.tf'))
        assert matcher.matches(self._context(file_kind='yaml', basename='a.yaml', filename='a.yaml'))
        assert not matcher.matches(self._context(file_kind='python', basename='a.py', filename='a.py'))

    def test_dimensions_are_and(self):
        matcher = ContextMatcher(file_globs=('*.tf',), field_names=('bucket',))
        assert matcher.matches(self._context(field_name='bucket', basename='a.tf', filename='a.tf'))
        assert not matcher.matches(self._context(field_name='bucket', basename='a.yaml', filename='a.yaml'))
        assert not matcher.matches(self._context(field_name='secret', basename='a.tf', filename='a.tf'))


class TestEngineDecisions:
    @staticmethod
    def _engine(recorder=None):
        return EntropyCalibrator(load_default_rules(), recorder=recorder)

    def test_hex_digest_in_checksum_field_is_raised_and_suppressed(self):
        engine = self._engine()
        plugin = HexHighEntropyString()
        decision = engine.evaluate(
            filename='manifests/c.yaml',
            line=f'checksum: "{HEX_SECRET}"',
            value=HEX_SECRET,
            plugin=plugin,
        )
        assert decision.field_name == 'checksum'
        assert decision.group == 'content-digest'
        assert decision.matched_rule_ids == ['content-digest-fields']
        assert decision.base_limit == 3.0
        assert decision.effective_limit == pytest.approx(4.2)
        assert 3.0 < decision.entropy < 4.2
        assert decision.passes is False
        assert decision.decision == 'suppressed'
        assert decision.rules_sha256 and len(decision.rules_sha256) == 64

    def test_credential_field_uses_stock_cutoff_via_safety_net(self):
        engine = self._engine()
        plugin = HexHighEntropyString()
        decision = engine.evaluate(
            filename='secret.yaml',
            line=f'api_key: "{HEX_SECRET}"',
            value=HEX_SECRET,
            plugin=plugin,
        )
        assert decision.safety_override is True
        assert decision.group == 'secret-field'
        assert decision.threshold_delta == 0.0
        assert decision.effective_limit == 3.0
        assert decision.passes is True
        assert decision.decision == 'reported'
        assert decision.basis()['decision'] == 'reported'

    def test_unmatched_context_falls_back_to_legacy_group(self):
        engine = self._engine()
        plugin = Base64HighEntropyString()
        decision = engine.evaluate(
            filename='notes.txt',
            line=f'"{LONG_B64_SECRET}"',
            value=LONG_B64_SECRET,
            plugin=plugin,
        )
        assert decision.field_name is None
        assert decision.group == 'legacy-default'
        assert decision.matched_rule_ids == []
        assert decision.effective_limit == 4.5
        assert decision.passes is True

    def test_bucket_rule_uses_plugin_specific_delta(self):
        engine = self._engine()
        plugin = Base64HighEntropyString()
        decision = engine.evaluate(
            filename='buckets.tf',
            line='bucket = "acme-assets-0123456789abcdef"',
            value='acme-assets-0123456789abcdef',
            plugin=plugin,
        )
        assert decision.group == 'resource-identifier'
        assert decision.matched_rule_ids == ['terraform-resource-identifiers']
        assert decision.threshold_delta == pytest.approx(0.7)
        assert decision.effective_limit == pytest.approx(5.2)

    def test_recorder_captures_every_decision(self):
        recorder = CalibrationRecorder()
        engine = self._engine(recorder)
        plugin = HexHighEntropyString()
        engine.evaluate(
            filename='c.yaml', line=f'checksum: "{HEX_SECRET}"',
            value=HEX_SECRET, plugin=plugin,
        )
        engine.evaluate(
            filename='s.yaml', line=f'password: "{HEX_SECRET}"',
            value=HEX_SECRET, plugin=plugin,
        )
        assert len(recorder.decisions) == 2
        summary = recorder.summary()
        assert summary['evaluated'] == 2
        assert summary['suppressed'] == 1
        assert summary['reported'] == 1

    def test_calibrated_acceptance_is_monotonic_subset_of_stock(self):
        engine = self._engine()
        plugin = Base64HighEntropyString()
        lines = [
            ('buckets.tf', 'bucket = "acme-assets-0123456789abcdef0123"',
             'acme-assets-0123456789abcdef0123'),
            ('c.yaml', 'checksum: "2b00042f7481c7b056c4b410d28f33cf"',
             '2b00042f7481c7b056c4b410d28f33cf'),
            ('s.yaml', f'api_key: "{LONG_B64_SECRET}"', LONG_B64_SECRET),
        ]
        for filename, line, value in lines:
            entropy = plugin.calculate_shannon_entropy(value)
            stock_passes = entropy > plugin.entropy_limit
            decision = engine.evaluate(
                filename=filename, line=line, value=value, plugin=plugin,
            )
            if decision.passes:
                assert stock_passes is True


class TestCoerceConfig:
    @staticmethod
    def test_none_and_false_disable():
        assert EntropyCalibrator.coerce(None) is None
        assert EntropyCalibrator.coerce(False) is None

    @staticmethod
    def test_true_uses_builtin_ruleset():
        calibrator = EntropyCalibrator.coerce(True)
        assert isinstance(calibrator, EntropyCalibrator)
        assert calibrator.rules.ruleset_id == load_default_rules().ruleset_id

    @staticmethod
    def test_path_string_loads_file(tmp_path):
        rules_path = tmp_path / 'custom.yaml'
        rules_path.write_text(
            'schema_version: 1\nruleset_id: custom\nversion: 0.1.0\n'
            'groups: {g: {adjustment: 0.0}}\n'
            'rules: []\n',
            encoding='utf-8',
        )
        calibrator = EntropyCalibrator.coerce(str(rules_path))
        assert calibrator.rules.ruleset_id == 'custom'

    @staticmethod
    def test_mapping_config_roundtrip():
        calibrator = EntropyCalibrator.coerce(
            {'enabled': True, 'rules_file': None, 'rules_sha256': 'deadbeef'},
        )
        assert calibrator is not None
        serialized = calibrator.config_for_serialization()
        assert serialized['enabled'] is True
        # Built-in rules serialize as a portable null path.
        assert serialized['rules_file'] is None
        assert len(serialized['rules_sha256']) == 64

    @staticmethod
    def test_mapping_disabled():
        assert EntropyCalibrator.coerce({'enabled': False, 'rules_file': None}) is None

    @staticmethod
    def test_existing_calibrator_is_shared():
        recorder = CalibrationRecorder()
        calibrator = EntropyCalibrator.default(recorder=recorder)
        assert EntropyCalibrator.coerce(calibrator) is calibrator
        assert EntropyCalibrator.coerce(calibrator).recorder is recorder

    @staticmethod
    def test_unsupported_type_rejected():
        with pytest.raises(CalibrationRulesError):
            EntropyCalibrator.coerce(1234)
