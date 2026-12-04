import json
from pathlib import Path

from detect_secrets import main as main_module
from detect_secrets.calibration.rules import default_rules_path
from detect_secrets.core import scan as scan_module
from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString
from detect_secrets.plugins.high_entropy_strings import HexHighEntropyString
from detect_secrets.settings import transient_settings
from testing.mocks import mock_printer


HEX_VALUE = '2b00042f7481c7b056c4b410d28f33cf'
CHECKSUMS_LINE = f'checksum = "{HEX_VALUE}"'
SECRET_LINE = f'api_key = "{HEX_VALUE}"'


class TestPluginBackwardCompatibility:
    @staticmethod
    def test_no_calibration_keeps_legacy_single_threshold():
        plugin = HexHighEntropyString()
        assert plugin.calibrator is None

        checksum_results = list(
            plugin.analyze_line(
                filename='config.tf', line=CHECKSUMS_LINE, line_number=1,
            ),
        )
        secret_results = list(
            plugin.analyze_line(
                filename='config.tf', line=SECRET_LINE, line_number=2,
            ),
        )
        # The known hex vector exceeds the legacy Hex limit of 3.0, so both
        # contexts are reported exactly as before calibration existed.
        assert len(checksum_results) == 1
        assert len(secret_results) == 1
        assert checksum_results[0].calibration is None

    @staticmethod
    def test_calibration_dict_config_is_accepted_by_subclasses():
        plugin = HexHighEntropyString(
            limit=3.0,
            calibration={'enabled': True, 'rules_file': None},
        )
        assert plugin.calibrator is not None
        assert plugin.calibrator.rules.ruleset_id == (
            'detect-secrets-context-calibration-default'
        )

    @staticmethod
    def test_calibration_disabled_dict_preserves_legacy_behavior():
        plugin = Base64HighEntropyString(calibration={'enabled': False})
        assert plugin.calibrator is None


class TestCalibratedPluginDecisions:
    @staticmethod
    def test_checksum_context_suppressed_but_credential_context_kept():
        plugin = HexHighEntropyString(calibration=True)

        checksum_results = list(
            plugin.analyze_line(
                filename='artifacts.tf', line=CHECKSUMS_LINE, line_number=1,
            ),
        )
        secret_results = list(
            plugin.analyze_line(
                filename='terraform.tfvars', line=SECRET_LINE, line_number=2,
            ),
        )

        assert checksum_results == []
        assert len(secret_results) == 1
        basis = secret_results[0].calibration
        assert basis is not None
        assert basis['group'] == 'secret-field'
        assert basis['safety_override'] is True
        assert basis['matched_rule_ids'] == ['__builtin__:secret-field-safety']
        assert basis['effective_limit'] == 3.0
        assert len(basis['rules_sha256']) == 64

    @staticmethod
    def test_reported_secret_carries_serializable_basis():
        plugin = HexHighEntropyString(calibration=True)
        results = list(
            plugin.analyze_line(
                filename='secret.yaml', line=SECRET_LINE, line_number=7,
            ),
        )
        assert len(results) == 1
        encoded = json.dumps(results[0].json())
        assert 'calibration' in encoded
        assert 'secret-field' in encoded

    @staticmethod
    def test_json_config_round_trips_through_constructor():
        plugin = HexHighEntropyString(calibration=True)
        serialized = plugin.json()
        assert serialized['name'] == 'HexHighEntropyString'
        assert serialized['limit'] == 3.0
        assert serialized['calibration']['rules_file'] is None

        rebuilt = HexHighEntropyString(
            limit=serialized['limit'],
            calibration=serialized['calibration'],
        )
        assert rebuilt.calibrator.rules.rules_sha256 == (
            plugin.calibrator.rules.rules_sha256
        )

    @staticmethod
    def test_format_scan_result_shows_calibrated_threshold():
        plugin = HexHighEntropyString(calibration=True)
        results = list(
            plugin.analyze_line(
                filename='secret.yaml', line=SECRET_LINE, line_number=1,
            ),
        )
        formatted = plugin.format_scan_result(results[0])
        assert 'secret-field' in formatted
        assert '3.0' in formatted


class TestScanPipelineIntegration:
    @staticmethod
    def _write_fixture(tmp_path: Path) -> Path:
        fixture = tmp_path / 'config.tf'
        fixture.write_text(
            'locals {\n'
            f'  checksum = "{HEX_VALUE}"\n'
            f'  api_key = "{HEX_VALUE}"\n'
            '}\n',
            encoding='utf-8',
        )
        return fixture

    def test_stock_pipeline_flags_both_lines(self, tmp_path):
        fixture = self._write_fixture(tmp_path)
        with transient_settings({
            'plugins_used': [
                {'name': 'HexHighEntropyString', 'limit': 3.0},
                {'name': 'Base64HighEntropyString', 'limit': 4.5},
            ],
        }):
            findings = list(scan_module.scan_file(str(fixture)))

        hex_findings = [f for f in findings if f.type == 'Hex High Entropy String']
        assert len(hex_findings) == 2
        assert all(f.calibration is None for f in hex_findings)

    def test_calibrated_pipeline_suppresses_checksum_keeps_api_key(self, tmp_path):
        fixture = self._write_fixture(tmp_path)
        with transient_settings({
            'plugins_used': [
                {
                    'name': 'HexHighEntropyString',
                    'limit': 3.0,
                    'calibration': {'enabled': True, 'rules_file': None},
                },
                {
                    'name': 'Base64HighEntropyString',
                    'limit': 4.5,
                    'calibration': {'enabled': True, 'rules_file': None},
                },
            ],
        }):
            findings = list(scan_module.scan_file(str(fixture)))

        hex_findings = [f for f in findings if f.type == 'Hex High Entropy String']
        assert len(hex_findings) == 1
        basis = hex_findings[0].calibration
        assert basis is not None
        assert basis['field_name'] == 'api_key'
        assert basis['group'] == 'secret-field'


class TestCliWiring:
    @staticmethod
    def test_scan_with_calibration_rules_emits_basis_and_report(tmp_path, capsys):
        fixture = tmp_path / 'config.tf'
        fixture.write_text(
            f'checksum = "{HEX_VALUE}"\n'
            f'api_key = "{HEX_VALUE}"\n',
            encoding='utf-8',
        )
        report_path = tmp_path / 'calibration-report.json'

        with mock_printer(main_module) as printer:
            return_code = main_module.main([
                '-C', str(tmp_path), 'scan', '--all-files', '--no-verify',
                '--calibration-rules', default_rules_path(),
                '--calibration-report', str(report_path),
            ])

        assert return_code == 0
        baseline = json.loads(printer.message)
        assert any(
            plugin.get('name') in ('HexHighEntropyString', 'Base64HighEntropyString')
            and 'calibration' in plugin
            for plugin in baseline['plugins_used']
        )

        all_items = [
            item
            for items in baseline['results'].values()
            for item in items
        ]
        hex_results = [
            item for item in all_items
            if item['type'] == 'Hex High Entropy String'
            and Path(item['filename']).name == 'config.tf'
        ]
        assert len(hex_results) == 1
        assert hex_results[0]['calibration']['group'] == 'secret-field'

        report = json.loads(report_path.read_text(encoding='utf-8'))
        assert report['report_type'] == 'detect-secrets-calibration-basis'
        assert report['ruleset']['rules_sha256']
        assert report['reported_findings'] >= 1

    @staticmethod
    def test_calibration_rules_without_value_uses_builtin_ruleset(tmp_path):
        fixture = tmp_path / 'c.yaml'
        fixture.write_text(f'checksum: "{HEX_VALUE}"\n', encoding='utf-8')

        with mock_printer(main_module) as printer:
            return_code = main_module.main([
                '-C', str(tmp_path), 'scan', '--all-files', '--no-verify',
                '--calibration-rules',
            ])

        assert return_code == 0
        baseline = json.loads(printer.message)
        # The checksum hex vector is suppressed by the shipped digest group.
        all_types = [
            item['type']
            for items in baseline['results'].values()
            for item in items
        ]
        assert 'Hex High Entropy String' not in all_types
