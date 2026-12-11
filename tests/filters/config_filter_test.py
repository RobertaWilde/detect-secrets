import pytest

from detect_secrets.filters.config import is_config_file
from detect_secrets.filters.config import is_non_secret_config_value
from detect_secrets.plugins.aws import AWSKeyDetector
from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString


@pytest.mark.parametrize(
    'filename, expected',
    (
        ('settings.yaml', True),
        ('app/config.yml', True),
        ('config.ini', True),
        ('.env', True),
        ('application.properties', True),
        ('app.py', False),
        ('README.md', False),
    ),
)
def test_is_config_file(filename, expected):
    assert is_config_file(filename) is expected


@pytest.mark.parametrize(
    'line',
    (
        'server_port = "8a4f2c9b1d6e"',
        'db.host: prd-db-7f3a9c2e.internal',
        'REQUEST_TIMEOUT = "3c8f1a7e5d2b"',
        'log_level = "9f8e7d6c5b4a"',
        'region: us-west-2-9k3m7x',
    ),
)
def test_filters_non_secret_config_values(line):
    secret = line.split('"')[1] if '"' in line else line.split(': ', 1)[1]
    assert is_non_secret_config_value(
        secret=secret,
        line=line,
        filename='config.yaml',
        plugin=Base64HighEntropyString(),
    )


@pytest.mark.parametrize(
    'line',
    (
        'api_key = "I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL"',
        'db_password: c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaA',
        'auth.token = "9f8e7d6c5b4a3210fedcba9876543210"',
    ),
)
def test_keeps_credential_named_values(line):
    secret = line.split('"')[1] if '"' in line else line.split(': ', 1)[1]
    assert not is_non_secret_config_value(
        secret=secret,
        line=line,
        filename='config.yaml',
        plugin=Base64HighEntropyString(),
    )


def test_only_active_inside_config_files():
    assert not is_non_secret_config_value(
        secret='8a4f2c9b1d6e',
        line='server_port = "8a4f2c9b1d6e"',
        filename='app.py',
        plugin=Base64HighEntropyString(),
    )


def test_skips_regex_based_detectors():
    assert not is_non_secret_config_value(
        secret='AKIATESTTESTTESTTEST',
        line='aws_access_key_id = "AKIATESTTESTTESTTEST"',
        filename='config.yaml',
        plugin=AWSKeyDetector(),
    )
