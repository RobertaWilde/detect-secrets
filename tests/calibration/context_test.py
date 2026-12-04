import pytest

from detect_secrets.calibration.context import build_file_context
from detect_secrets.calibration.context import classify_file_kind
from detect_secrets.calibration.context import extract_field_name
from detect_secrets.calibration.context import normalize_field_name


@pytest.mark.parametrize(
    'filename, expected_kind',
    [
        ('main.tf', 'terraform'),
        ('variables.tfvars', 'terraform'),
        ('config.yaml', 'yaml'),
        ('config.yml', 'yaml'),
        ('manifest.json', 'json'),
        ('app.toml', 'toml'),
        ('app.ini', 'ini'),
        ('app.cfg', 'ini'),
        ('app.conf', 'config'),
        ('app.properties', 'properties'),
        ('.env', 'env'),
        ('config.env', 'env'),
        ('settings.py', 'python'),
        ('build.config.js', 'javascript'),
        ('app.ts', 'typescript'),
        ('deploy.sh', 'shell'),
        ('Dockerfile', 'dockerfile'),
        ('docker/prod/Dockerfile', 'dockerfile'),
        ('Makefile', 'makefile'),
        ('README.md', 'markdown'),
        ('whatever.xyz', 'other'),
    ],
)
def test_classify_file_kind(filename, expected_kind):
    assert classify_file_kind(filename) == expected_kind


@pytest.mark.parametrize(
    'raw, expected',
    [
        ('BucketName', 'bucket_name'),
        ('imageDigest', 'image_digest'),
        ('CommitSHA', 'commit_sha'),
        ('REDIS_CLUSTER_NAME', 'redis_cluster_name'),
        ('checksum/config', 'checksum/config'),
        ('items[0]', 'items'),
        ('"ApiKey"', 'api_key'),
    ],
)
def test_normalize_field_name(raw, expected):
    assert normalize_field_name(raw) == expected


@pytest.mark.parametrize(
    'line, value, expected_field',
    [
        (
            '  bucket = "acme-assets-abc123"',
            'acme-assets-abc123',
            'bucket',
        ),
        (
            'api_key: "sk-abcdef0123456789"',
            'sk-abcdef0123456789',
            'api_key',
        ),
        (
            '  "bucket": "json-value-123"',
            'json-value-123',
            'bucket',
        ),
        (
            'BUCKET_NAME="env-value-xyz"',
            'env-value-xyz',
            'bucket_name',
        ),
        (
            '    RandomId    = "9f8e7d6c5b4a"',
            '9f8e7d6c5b4a',
            'random_id',
        ),
        (
            'checksum/config: "a1b2c3d4"',
            'a1b2c3d4',
            'checksum/config',
        ),
        (
            'std::string secret("bar-value")',
            'bar-value',
            'secret',
        ),
        (
            '"my-secret-value" == my_password',
            'my-secret-value',
            'my_password',
        ),
    ],
)
def test_extract_field_name(line, value, expected_field):
    assert extract_field_name(line, value) == expected_field


def test_extract_field_name_without_assignment_returns_none():
    assert extract_field_name('"just a quoted string"', 'just a quoted string') is None
    assert extract_field_name('no value here', 'missing') is None
    assert extract_field_name('', 'value') is None


def test_build_file_context_combines_kind_and_field():
    context = build_file_context(
        'infra/buckets.tf',
        '  bucket = "assets-abcdefghijklmnop"',
        'assets-abcdefghijklmnop',
    )
    assert context.file_kind == 'terraform'
    assert context.basename == 'buckets.tf'
    assert context.extension == '.tf'
    assert context.field_name == 'bucket'
