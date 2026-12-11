import os

from detect_secrets.core import scan
from detect_secrets.settings import transient_settings


SECRET = 'I6FwzQZFL9l44nviI1F04OTmorMaVQf9GS4Oe07qxL'


def test_oversized_file_is_skipped(tmp_path):
    huge = tmp_path / 'huge.env'
    huge.write_text('key = "' + 'Z' * (6 * 1024 * 1024) + '"\n')

    with transient_settings({'plugins_used': [{'name': 'Base64HighEntropyString'}]}):
        assert not list(scan.scan_file(str(huge)))


def test_line_count_is_capped(tmp_path):
    many_lines = tmp_path / 'many.env'
    many_lines.write_text(
        ''.join(f'{i} = "{SECRET}"\n' for i in range(55000)),
    )
    # Keep the file itself under the size limit so the line gate is exercised.
    assert os.path.getsize(many_lines) < 5 * 1024 * 1024

    with transient_settings({'plugins_used': [{'name': 'Base64HighEntropyString'}]}):
        results = list(scan.scan_file(str(many_lines)))

    assert len(results) == 50000
    assert max(secret.line_number for secret in results) == 50000


def test_scan_limits_are_configurable():
    with transient_settings({
        'plugins_used': [
            {
                'name': 'detect_secrets.scan_limits',
                'max_file_size_bytes': 1024,
                'max_lines_per_file': 10,
            },
        ],
    }):
        assert scan.get_scan_limits() == (1024, 10)


def test_scan_limits_survive_settings_serialization():
    with transient_settings({
        'plugins_used': [
            {'name': 'Base64HighEntropyString'},
            {
                'name': 'detect_secrets.scan_limits',
                'max_file_size_bytes': 2048,
                'max_lines_per_file': 42,
            },
        ],
    }) as settings:
        serialized = settings.json()

    entry = next(
        plugin for plugin in serialized['plugins_used']
        if plugin['name'] == 'detect_secrets.scan_limits'
    )
    assert entry == {
        'name': 'detect_secrets.scan_limits',
        'max_file_size_bytes': 2048,
        'max_lines_per_file': 42,
    }

    # A child process rebuilding settings from the serialized form gets the
    # same effective limits.
    with transient_settings(serialized):
        assert scan.get_scan_limits() == (2048, 42)


def test_long_single_line_does_not_blow_up(tmp_path):
    long_line = tmp_path / 'line.env'
    long_line.write_text('value = "' + ('A' * 200000) + '"\n')

    with transient_settings({'plugins_used': [{'name': 'Base64HighEntropyString'}]}):
        # The point is that this returns promptly rather than running an
        # unbounded regex over the whole line.
        list(scan.scan_file(str(long_line)))
