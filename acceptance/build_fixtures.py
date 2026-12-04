#!/usr/bin/env python3
"""Generate the three labeled acceptance repositories for entropy calibration.

Each generated repository is a self-contained, deterministic fixture with a
``ground_truth.json`` manifest that labels every high-entropy line as either:

* ``real_secrets`` -- synthetic but format-valid credentials that a calibrated
  scan MUST keep detecting (zero false negatives), or
* ``benign_high_entropy`` -- normal high-entropy configuration values (resource
  names, digests, encoded blobs) that the context calibration is expected to
  suppress (false-positive reduction).

The values are synthetic test vectors (some reuse the well-known detect-secrets
documentation examples). They are not real credentials.

Run: ``python acceptance/build_fixtures.py``
"""

import json
import random
import shutil
from pathlib import Path
from typing import Dict
from typing import List
from typing import Optional

HERE = Path(__file__).resolve().parent
REPOS_ROOT = HERE / 'repos'

MIXED_ALPHABET = (
    'ABCDEFGHJKLMNPQRSTUVWXYZ'
    'abcdefghijkmnpqrstuvwxyz'
    '23456789-_'
)
HEX_ALPHABET = '0123456789abcdef'
B64_ALPHABET = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    'abcdefghijklmnopqrstuvwxyz'
    '0123456789-_'
)
ALNUM_ALPHABET = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    'abcdefghijklmnopqrstuvwxyz'
    '0123456789'
)

PEM_MARKER = '-----BEGIN OPENSSH PRIVATE KEY-----'
PEM_BODY = 'c29tZVN5bnRoZXRpY0tleU1hdGVyaWFsRm9yQWNjZXB0YW5jZVRlc3Rpbmc='
PEM_END = '-----END OPENSSH PRIVATE KEY-----'


def mixed_token(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(MIXED_ALPHABET) for _ in range(length))


def hex_token(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(HEX_ALPHABET) for _ in range(length))


def b64_token(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(B64_ALPHABET) for _ in range(length))


def alnum_token(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(ALNUM_ALPHABET) for _ in range(length))


def make_jwt(rng: random.Random) -> str:
    import base64

    def b64raw(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')

    header = b64raw(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())
    payload = b64raw(
        json.dumps({
            'sub': 'acceptance-fixture',
            'iss': 'detect-secrets-test',
            'exp': 4102444800,
        }).encode(),
    )
    signature = b64raw(bytes(rng.getrandbits(8) for _ in range(32)))
    return f'{header}.{payload}.{signature}'


class RepoBuilder:
    def __init__(self, name: str, seed: int, description: str) -> None:
        self.name = name
        self.seed = seed
        self.description = description
        self.rng = random.Random(seed)
        self.root = REPOS_ROOT / name
        self.files: Dict[str, List[str]] = {}
        self.real_secrets: List[Dict[str, str]] = []
        self.benign: List[Dict[str, str]] = []
        self._label_seq = 0

    def add_file(self, relpath: str, lines: List[str]) -> None:
        # Full file content wins over any line entries created as a side
        # effect of labeling individual values via add_benign/add_real.
        self.files[relpath] = lines

    def _next_id(self, prefix: str) -> str:
        self._label_seq += 1
        return f'{prefix}-{self._label_seq:03d}'

    def add_real(
        self,
        file: str,
        field: str,
        value: str,
        kind: str,
        expected_plugin: str,
        line: str,
    ) -> None:
        self.files.setdefault(file, []).append(line)
        self.real_secrets.append({
            'id': self._next_id('real'),
            'file': file,
            'field': field,
            'value': value,
            'kind': kind,
            'expected_plugin': expected_plugin,
        })

    def add_benign(
        self,
        file: str,
        field: str,
        value: str,
        archetype: str,
        line: str,
        rule_hint: Optional[str] = None,
    ) -> None:
        self.files.setdefault(file, []).append(line)
        self.benign.append({
            'id': self._next_id('benign'),
            'file': file,
            'field': field,
            'value': value,
            'archetype': archetype,
            'rule_hint': rule_hint or '',
        })

    def resource_name(self, prefix: str, suffix_len: int = 32) -> str:
        return f'{prefix}-{mixed_token(self.rng, suffix_len)}'

    def digest(self, length: int = 64) -> str:
        return hex_token(self.rng, length)

    def write(self) -> Path:
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True, exist_ok=True)

        readme = [
            f'# {self.name}',
            '',
            self.description,
            '',
            'This repository is a synthetic detect-secrets entropy-calibration',
            'acceptance fixture. All credentials are fake test vectors; all',
            'high-entropy configuration values are labeled in ground_truth.json.',
            '',
        ]
        self.add_file('README.md', readme)

        for relpath, lines in self.files.items():
            target = self.root / relpath
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('\n'.join(lines).rstrip() + '\n', encoding='utf-8')

        manifest = {
            'repo': self.name,
            'description': self.description,
            'generator': 'acceptance/build_fixtures.py',
            'seed': self.seed,
            'note': 'Synthetic fixtures. Values are not real credentials.',
            'real_secrets': self.real_secrets,
            'benign_high_entropy': self.benign,
        }
        (self.root / 'ground_truth.json').write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + '\n',
            encoding='utf-8',
        )

        return self.root


def build_infra_terraform() -> RepoBuilder:
    repo = RepoBuilder(
        'repo-infra-terraform',
        seed=6675801,
        description='Terraform/JSON infrastructure repo with generated resource names and digests.',
    )

    # --- Many S3 buckets with high-entropy generated names (Base64 entropy FP).
    bucket_lines: List[str] = ['resource "aws_s3_bucket" "assets" {', '']
    for index in range(1, 25):
        name = repo.resource_name('acme-assets', suffix_len=32)
        rand_hex = repo.digest(32)
        block = [
            f'resource "aws_s3_bucket" "bucket_{index:04d}" {{',
            f'  bucket = "{name}"',
            '  tags = {',
            '    Environment = "prod"',
            '    Owner       = "platform-team"',
            f'    RandomId    = "{rand_hex}"',
            '  }',
            '}',
            '',
        ]
        bucket_lines.extend(block)
        repo.add_benign(
            file='buckets.tf', field='bucket', value=name,
            archetype='generated-resource-name',
            line=f'  bucket = "{name}"', rule_hint='terraform-resource-identifiers',
        )
        repo.add_benign(
            file='buckets.tf', field='RandomId', value=rand_hex,
            archetype='random-hex-suffix',
            line=f'    RandomId    = "{rand_hex}"',
            rule_hint='terraform-resource-identifiers',
        )
    repo.add_file('buckets.tf', bucket_lines)

    # --- EKS/cluster identifiers.
    cluster_lines = ['resource "aws_eks_cluster" "primary" {', '']
    for index, field in enumerate(
        ['cluster_name', 'cluster', 'namespace', 'topic_name', 'queue_name',
         'table_name', 'index_name', 'service_name', 'role_name'],
        start=1,
    ):
        value = repo.resource_name(field.replace('_', '-'), suffix_len=30)
        line = f'  {field} = "{value}"'
        cluster_lines.extend([f'resource "aws_thing" "thing_{index}" {{', line, '}', ''])
        repo.add_benign(
            file='clusters.tf', field=field, value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='terraform-resource-identifiers',
        )
    repo.add_file('clusters.tf', cluster_lines)

    # --- Digest / checksum locals (Hex entropy FP).
    digest_cases = [
        ('artifact_checksum', 64),
        ('artifact_sha256', 64),
        ('release_commit', 40),
        ('image_digest', 64),
        ('etag', 32),
        ('content_hash', 40),
    ]
    digest_lines = ['locals {']
    for field, length in digest_cases:
        value = repo.digest(length)
        line = f'  {field} = "{value}"'
        digest_lines.append(line)
        repo.add_benign(
            file='artifacts.tf', field=field, value=value,
            archetype='content-digest', line=line,
            rule_hint='content-digest-fields',
        )
    digest_lines.append('}')
    repo.add_file('artifacts.tf', digest_lines)

    # --- JSON deployment manifest with mixed identifiers and digests.
    json_entries: List[str] = ['{', '  "deployment": "infra-platform",']
    json_cases = [
        ('bucket', repo.resource_name('json-assets', 34), 'generated-resource-name'),
        ('cluster_name', repo.resource_name('json-eks', 30), 'generated-resource-name'),
        ('checksum', repo.digest(64), 'content-digest'),
        ('etag', repo.digest(32), 'content-digest'),
        ('commit_sha', repo.digest(40), 'content-digest'),
        ('image_digest', repo.digest(64), 'content-digest'),
        ('topic_name', repo.resource_name('json-topic', 28), 'generated-resource-name'),
        ('config_blob', b64_token(repo.rng, 56), 'encoded-config-blob'),
    ]
    for index, (field, value, archetype) in enumerate(json_cases):
        comma = ',' if index < len(json_cases) - 1 else ''
        json_entries.append(f'  "{field}": "{value}"{comma}')
        repo.add_benign(
            file='deploy-manifest.json', field=field, value=value,
            archetype=archetype, line=f'  "{field}": "{value}"',
            rule_hint='content-digest-fields' if archetype == 'content-digest'
            else ('encoded-config-blob-fields' if archetype == 'encoded-config-blob'
                  else 'yaml-json-k8s-config-identifiers'),
        )
    json_entries.append('}')
    repo.add_file('deploy-manifest.json', json_entries)

    # --- REAL SECRETS (must survive calibration).
    aws_key_id = 'AKIAFAKEACCESSKEY0'
    repo.add_real(
        'terraform.tfvars', 'aws_access_key_id', aws_key_id,
        'aws-access-key-id', 'AWSKeyDetector',
        f'aws_access_key_id = "{aws_key_id}"',
    )
    aws_secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
    repo.add_real(
        'terraform.tfvars', 'aws_secret_access_key', aws_secret,
        'aws-secret-access-key', 'AWSKeyDetector',
        f'aws_secret_access_key = "{aws_secret}"',
    )
    api_key = mixed_token(repo.rng, 40)
    repo.add_real(
        'terraform.tfvars', 'api_key', api_key,
        'generic-api-key', 'KeywordDetector',
        f'api_key = "{api_key}"',
    )
    db_password = mixed_token(repo.rng, 32)
    repo.add_real(
        'credentials.auto.tfvars', 'database_password', db_password,
        'database-password', 'KeywordDetector',
        f'database_password = "{db_password}"',
    )
    gh_token = 'ghp_' + mixed_token(repo.rng, 36).replace('-', 'a').replace('_', 'b')
    repo.add_real(
        'providers.tf', 'github_token', gh_token,
        'github-token', 'GitHubTokenDetector',
        f'provider "github" {{ token = "{gh_token}" }}',
    )
    jwt = make_jwt(repo.rng)
    repo.add_real(
        'service.jwt', 'jwt', jwt,
        'jwt', 'JwtTokenDetector', jwt,
    )
    repo.add_real(
        'certs/server.key', 'private_key', PEM_MARKER,
        'private-key-marker', 'PrivateKeyDetector',
        '\n'.join([PEM_MARKER, PEM_BODY, PEM_END]),
    )

    return repo


def build_app_config() -> RepoBuilder:
    repo = RepoBuilder(
        'repo-app-config',
        seed=6675802,
        description='Python/JS application with YAML/ENV/INI/TOML/JSON configuration.',
    )

    # --- config/config.yaml: broad set of benign high-entropy keys.
    yaml_identifier_fields = [
        'bucket', 'bucket_name', 'cluster_name', 'namespace', 'namespace_name',
        'topic_name', 'queue_name', 'table_name', 'index_name', 'service_name',
        'deployment_name', 'pod_name', 'container_name', 'workload_name',
        'random_suffix', 'unique_suffix', 'name_prefix', 'resource_prefix',
        'generated_name', 'resource_name',
    ]
    yaml_lines = ['service: order-api', 'environment: production', 'config:']
    for field in yaml_identifier_fields:
        value = repo.resource_name(field.replace('_', '-'), suffix_len=32)
        line = f'  {field}: "{value}"'
        yaml_lines.append(line)
        repo.add_benign(
            file='config/config.yaml', field=field, value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='yaml-json-k8s-config-identifiers',
        )
    yaml_digest_cases = [
        ('checksum', 64), ('digest', 64), ('etag', 32),
        ('commit_sha', 40), ('image_digest', 64), ('content_hash', 40),
    ]
    for field, length in yaml_digest_cases:
        value = repo.digest(length)
        line = f'  {field}: "{value}"'
        yaml_lines.append(line)
        repo.add_benign(
            file='config/config.yaml', field=field, value=value,
            archetype='content-digest', line=line,
            rule_hint='content-digest-fields',
        )
    blob_value = b64_token(repo.rng, 56)
    yaml_lines.append(f'  config_blob: "{blob_value}"')
    repo.add_benign(
        file='config/config.yaml', field='config_blob', value=blob_value,
        archetype='encoded-config-blob', line=f'  config_blob: "{blob_value}"',
        rule_hint='encoded-config-blob-fields',
    )
    integrity_value = 'sha256-' + b64_token(repo.rng, 44)
    yaml_lines.append(f'  integrity: "{integrity_value}"')
    repo.add_benign(
        file='config/config.yaml', field='integrity', value=integrity_value,
        archetype='encoded-integrity', line=f'  integrity: "{integrity_value}"',
        rule_hint='encoded-config-blob-fields',
    )
    repo.add_file('config/config.yaml', yaml_lines)

    # --- .env with quoted high-entropy identifiers.
    env_fields = [
        'BUCKET_NAME', 'REDIS_CLUSTER_NAME', 'KAFKA_TOPIC_NAME', 'SQS_QUEUE_NAME',
        'DYNAMO_TABLE_NAME', 'SEARCH_INDEX_NAME', 'APP_NAMESPACE', 'SERVICE_NAME',
        'RANDOM_SUFFIX', 'RESOURCE_PREFIX', 'DEPLOYMENT_NAME', 'POD_NAME',
    ]
    env_lines = ['# application environment (synthetic)']
    for field in env_fields:
        value = repo.resource_name(field.lower().replace('_', '-'), suffix_len=30)
        line = f'{field}="{value}"'
        env_lines.append(line)
        repo.add_benign(
            file='.env', field=field.lower(), value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='properties-env-ini-toml-identifiers',
        )
    env_digest = repo.digest(40)
    env_lines.append(f'COMMIT_SHA="{env_digest}"')
    repo.add_benign(
        file='.env', field='commit_sha', value=env_digest,
        archetype='content-digest', line=f'COMMIT_SHA="{env_digest}"',
        rule_hint='content-digest-fields',
    )
    repo.add_file('.env', env_lines)

    # --- INI and properties.
    ini_lines = ['[application]', '']
    ini_fields = [
        ('bucket', 32), ('cluster_name', 30), ('topic_name', 28),
        ('queue_name', 28), ('table_name', 28), ('index_name', 28),
        ('namespace', 26), ('random_suffix', 32),
    ]
    for field, suffix in ini_fields:
        value = repo.resource_name(field.replace('_', '-'), suffix)
        line = f'{field} = "{value}"'
        ini_lines.append(line)
        repo.add_benign(
            file='config/app.ini', field=field, value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='properties-env-ini-toml-identifiers',
        )
    ini_checksum = repo.digest(64)
    ini_lines.append(f'checksum = "{ini_checksum}"')
    repo.add_benign(
        file='config/app.ini', field='checksum', value=ini_checksum,
        archetype='content-digest', line=f'checksum = "{ini_checksum}"',
        rule_hint='content-digest-fields',
    )
    repo.add_file('config/app.ini', ini_lines)

    props_lines = ['# Java-ish properties']
    for field in ['bucket.name', 'cluster.name', 'topic.name', 'queue.name',
                  'table.name', 'index.name', 'namespace.name', 'service.name']:
        value = repo.resource_name(field.replace('.', '-'), 28)
        line = f'{field}={value}'
        props_lines.append(line)
        repo.add_benign(
            file='config/app.properties', field=field, value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='properties-env-ini-toml-identifiers',
        )
    props_etag = repo.digest(32)
    props_lines.append(f'app.etag={props_etag}')
    repo.add_benign(
        file='config/app.properties', field='app.etag', value=props_etag,
        archetype='content-digest', line=f'app.etag={props_etag}',
        rule_hint='content-digest-fields',
    )
    repo.add_file('config/app.properties', props_lines)

    # --- TOML.
    toml_lines = ['[app]', 'name = "order-api"', '']
    for field in ['bucket', 'cluster_name', 'topic_name', 'random_suffix',
                  'resource_prefix', 'namespace']:
        value = repo.resource_name(field.replace('_', '-'), 30)
        line = f'{field} = "{value}"'
        toml_lines.append(line)
        repo.add_benign(
            file='config/app.toml', field=field, value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='properties-env-ini-toml-identifiers',
        )
    toml_digest = repo.digest(64)
    toml_lines.append(f'image_digest = "{toml_digest}"')
    repo.add_benign(
        file='config/app.toml', field='image_digest', value=toml_digest,
        archetype='content-digest', line=f'image_digest = "{toml_digest}"',
        rule_hint='content-digest-fields',
    )
    repo.add_file('config/app.toml', toml_lines)

    # --- Python source constants.
    py_lines = [
        '"""Application configuration constants (synthetic fixture)."""',
        '',
        'BUCKET_NAME = "' + repo.resource_name('py-assets', 32) + '"',
        'CLUSTER_NAME = "' + repo.resource_name('py-eks', 30) + '"',
        'RESOURCE_NAME = "' + repo.resource_name('py-service', 30) + '"',
        'RANDOM_SUFFIX = "' + mixed_token(repo.rng, 32) + '"',
        'COMMIT_SHA = "' + repo.digest(40) + '"',
        'IMAGE_DIGEST = "' + repo.digest(64) + '"',
        'ARTIFACT_CHECKSUM = "' + repo.digest(64) + '"',
        'CONFIG_BLOB = "' + b64_token(repo.rng, 56) + '"',
        '',
    ]
    py_labels = [
        ('src/settings.py', 'BUCKET_NAME', py_lines[2].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('src/settings.py', 'CLUSTER_NAME', py_lines[3].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('src/settings.py', 'RESOURCE_NAME', py_lines[4].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('src/settings.py', 'RANDOM_SUFFIX', py_lines[5].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('src/settings.py', 'COMMIT_SHA', py_lines[6].split('"')[1],
         'content-digest', 'content-digest-fields'),
        ('src/settings.py', 'IMAGE_DIGEST', py_lines[7].split('"')[1],
         'content-digest', 'content-digest-fields'),
        ('src/settings.py', 'ARTIFACT_CHECKSUM', py_lines[8].split('"')[1],
         'content-digest', 'content-digest-fields'),
        ('src/settings.py', 'CONFIG_BLOB', py_lines[9].split('"')[1],
         'encoded-config-blob', 'encoded-config-blob-fields'),
    ]
    repo.add_file('src/settings.py', py_lines)
    for file, field, value, archetype, hint in py_labels:
        repo.benign.append({
            'id': repo._next_id('benign'), 'file': file, 'field': field.lower(),
            'value': value, 'archetype': archetype, 'rule_hint': hint,
        })

    # --- JavaScript config.
    js_lines = ['// frontend build configuration (synthetic)', 'module.exports = {']
    js_cases = [
        ('BUCKET_NAME', 32, 'generated-resource-name', 'source-code-config-constants'),
        ('CLUSTER_NAME', 30, 'generated-resource-name', 'source-code-config-constants'),
        ('COMMIT_SHA', 40, 'content-digest', 'content-digest-fields'),
        ('ETAG', 32, 'content-digest', 'content-digest-fields'),
        ('CONFIG_BLOB', 56, 'encoded-config-blob', 'encoded-config-blob-fields'),
    ]
    for index, (field, length, archetype, hint) in enumerate(js_cases):
        if archetype == 'content-digest':
            value = repo.digest(length)
        elif archetype == 'encoded-config-blob':
            value = b64_token(repo.rng, length)
        else:
            value = repo.resource_name(field.lower().replace('_', '-'), length)
        comma = ','
        line = f'  {field}: "{value}"{comma}'
        js_lines.append(line)
        repo.add_benign(
            file='config/build.config.js', field=field.lower(), value=value,
            archetype=archetype, line=line, rule_hint=hint,
        )
    js_lines.append('};')
    repo.add_file('config/build.config.js', js_lines)

    # --- REAL SECRETS.
    db_password = mixed_token(repo.rng, 36)
    repo.add_real(
        '.env.production', 'DATABASE_PASSWORD', db_password,
        'database-password', 'KeywordDetector',
        f'DATABASE_PASSWORD="{db_password}"',
    )
    # The segments immediately around the T3BlbkFJ marker must be pure alnum
    # for the OpenAI plugin's regex to match the full vector.
    openai_key = 'sk-' + alnum_token(repo.rng, 20) + 'T3BlbkFJ' + alnum_token(repo.rng, 20)
    repo.add_real(
        '.env.production', 'OPENAI_API_KEY', openai_key,
        'openai-token', 'OpenAIDetector',
        f'OPENAI_API_KEY="{openai_key}"',
    )
    gh_token = 'ghp_' + ''.join(repo.rng.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_') for _ in range(36))
    repo.add_real(
        'config/config.yaml', 'github_token', gh_token,
        'github-token', 'GitHubTokenDetector',
        f'  github_token: "{gh_token}"',
    )
    slack_webhook = (
        'https://hooks.slack.com/services/FAKE/FAKE/FAKEWEBHOOK' + mixed_token(repo.rng, 11).replace('-', 'A')
        + '/B' + mixed_token(repo.rng, 11).replace('-', 'B')
        + '/' + mixed_token(repo.rng, 24)
    )
    repo.add_real(
        'config/config.yaml', 'slack_webhook', slack_webhook,
        'slack-webhook', 'SlackDetector',
        f'  slack_webhook: "{slack_webhook}"',
    )
    stripe_key = 'sk_live_' + ''.join(repo.rng.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(24))
    repo.add_real(
        'config/app.ini', 'stripe_key', stripe_key,
        'stripe-key', 'StripeDetector',
        f'stripe_key = "{stripe_key}"',
    )
    api_key = mixed_token(repo.rng, 44)
    repo.add_real(
        'src/settings.py', 'API_KEY', api_key,
        'generic-api-key', 'KeywordDetector',
        f'API_KEY = "{api_key}"',
    )
    client_secret = mixed_token(repo.rng, 40)
    repo.add_real(
        'config/app.toml', 'client_secret', client_secret,
        'client-secret', 'KeywordDetector',
        f'client_secret = "{client_secret}"',
    )
    jwt = make_jwt(repo.rng)
    repo.add_real(
        'src/auth_token.py', 'jwt', jwt,
        'jwt', 'JwtTokenDetector',
        f'AUTH_JWT = "{jwt}"',
    )
    repo.add_real(
        'keys/signing.pem', 'private_key', PEM_MARKER,
        'private-key-marker', 'PrivateKeyDetector',
        '\n'.join([PEM_MARKER, PEM_BODY, PEM_END]),
    )

    return repo


def build_k8s_platform() -> RepoBuilder:
    repo = RepoBuilder(
        'repo-k8s-platform',
        seed=6675803,
        description='Kubernetes/Helm manifests, Dockerfile and shell deployment scripts.',
    )

    # --- ConfigMap with many benign high-entropy data keys.
    cm_fields = [
        'bucket', 'bucket_name', 'cluster_name', 'namespace', 'namespace_name',
        'topic_name', 'queue_name', 'table_name', 'index_name', 'service_name',
        'deployment_name', 'pod_name', 'container_name', 'workload_name',
        'random_suffix', 'unique_suffix', 'name_prefix', 'resource_prefix',
        'generated_name', 'resource_name', 'region_identifier', 'zone_identifier',
    ]
    cm_lines = [
        'apiVersion: v1', 'kind: ConfigMap', 'metadata:',
        '  name: platform-config', '  namespace: platform-prod', 'data:',
    ]
    for field in cm_fields:
        value = repo.resource_name(field.replace('_', '-'), suffix_len=30)
        line = f'  {field}: "{value}"'
        cm_lines.append(line)
        repo.add_benign(
            file='manifests/configmap.yaml', field=field, value=value,
            archetype='generated-resource-name', line=line,
            rule_hint='yaml-json-k8s-config-identifiers',
        )
    for field, length in [('checksum', 64), ('config_checksum', 64),
                          ('etag', 32), ('commit_sha', 40), ('image_digest', 64)]:
        value = repo.digest(length)
        line = f'  {field}: "{value}"'
        cm_lines.append(line)
        repo.add_benign(
            file='manifests/configmap.yaml', field=field, value=value,
            archetype='content-digest', line=line,
            rule_hint='content-digest-fields',
        )
    repo.add_file('manifests/configmap.yaml', cm_lines)

    # --- Helm values.
    helm_lines = [
        'replicaCount: 3',
        'image:',
        '  repository: registry.example.invalid/platform',
        '  tag: 1.4.2',
        'resources: {}',
        'config:',
    ]
    for field in ['bucket', 'clusterName', 'namespace', 'topicName',
                  'queueName', 'tableName', 'indexName', 'serviceName',
                  'randomSuffix', 'resourcePrefix', 'deploymentName',
                  'checksum', 'imageDigest', 'commitSha', 'etag',
                  'configBlob', 'integrity']:
        if field in ('checksum', 'imageDigest', 'commitSha', 'etag'):
            value = repo.digest(64 if field == 'imageDigest' else (40 if field == 'commitSha' else 32))
            archetype = 'content-digest'
            hint = 'content-digest-fields'
        elif field in ('configBlob', 'integrity'):
            value = ('sha256-' + b64_token(repo.rng, 44)) if field == 'integrity' else b64_token(repo.rng, 56)
            archetype = 'encoded-config-blob'
            hint = 'encoded-config-blob-fields'
        else:
            value = repo.resource_name(field.replace('Name', '-name').replace('Suffix', '-suffix').replace('Prefix', '-prefix').lower(), 30)
            archetype = 'generated-resource-name'
            hint = 'yaml-json-k8s-config-identifiers'
        line = f'  {field}: "{value}"'
        helm_lines.append(line)
        repo.add_benign(
            file='helm/values.yaml', field=field, value=value,
            archetype=archetype, line=line, rule_hint=hint,
        )
    repo.add_file('helm/values.yaml', helm_lines)

    # --- Annotation file including a slash-style key.
    ann_checksum = repo.digest(64)
    deployment_checksum = repo.digest(64)
    ann_lines = [
        'apiVersion: v1', 'kind: ConfigMap', 'metadata:',
        '  name: annotations',
        '  annotations:',
        f'    checksum/config: "{ann_checksum}"',
        f'    deployment-checksum: "{deployment_checksum}"',
    ]
    repo.add_benign(
        file='manifests/annotations.yaml', field='checksum/config',
        value=ann_checksum, archetype='content-digest',
        line=f'    checksum/config: "{ann_checksum}"',
        rule_hint='content-digest-fields',
    )
    repo.add_benign(
        file='manifests/annotations.yaml', field='deployment-checksum',
        value=deployment_checksum, archetype='content-digest',
        line=f'    deployment-checksum: "{deployment_checksum}"',
        rule_hint='content-digest-fields',
    )
    repo.add_file('manifests/annotations.yaml', ann_lines)

    # --- JSON platform config.
    json_lines = ['{', '  "platform": "k8s",']
    json_cases = [
        ('bucket', repo.resource_name('k8s-assets', 32), 'resource'),
        ('cluster_name', repo.resource_name('k8s-eks', 30), 'resource'),
        ('checksum', repo.digest(64), 'digest'),
        ('etag', repo.digest(32), 'digest'),
        ('commit_sha', repo.digest(40), 'digest'),
        ('random_suffix', mixed_token(repo.rng, 32), 'resource'),
        ('config_blob', b64_token(repo.rng, 56), 'blob'),
        ('topic_name', repo.resource_name('k8s-topic', 28), 'resource'),
    ]
    for index, (field, value, kind) in enumerate(json_cases):
        comma = ',' if index < len(json_cases) - 1 else ''
        json_lines.append(f'  "{field}": "{value}"{comma}')
        archetype = 'content-digest' if kind == 'digest' else (
            'encoded-config-blob' if kind == 'blob' else 'generated-resource-name')
        hint = ('content-digest-fields' if kind == 'digest'
                else 'encoded-config-blob-fields' if kind == 'blob'
                else 'yaml-json-k8s-config-identifiers')
        repo.add_benign(
            file='manifests/platform-config.json', field=field, value=value,
            archetype=archetype, line=f'  "{field}": "{value}"', rule_hint=hint,
        )
    json_lines.append('}')
    repo.add_file('manifests/platform-config.json', json_lines)

    # --- Dockerfile with quoted high-entropy labels/env.
    docker_lines = [
        'FROM registry.example.invalid/platform-base:1.4',
        'LABEL maintainer="platform-team@example.invalid"',
        f'LABEL org.opencontainers.image.revision="{repo.digest(40)}"',
        f'ENV CLUSTER_NAME="{repo.resource_name("docker-eks", 30)}"',
        f'ENV BUCKET_NAME="{repo.resource_name("docker-assets", 32)}"',
        f'ARG CHECKSUM="{repo.digest(64)}"',
        f'ENV RANDOM_SUFFIX="{mixed_token(repo.rng, 32)}"',
        'COPY . /app',
        'CMD ["python", "/app/main.py"]',
    ]
    docker_benign = [
        ('Dockerfile', 'org.opencontainers.image.revision', docker_lines[2].split('"')[1],
         'content-digest', 'content-digest-fields'),
        ('Dockerfile', 'CLUSTER_NAME', docker_lines[3].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('Dockerfile', 'BUCKET_NAME', docker_lines[4].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('Dockerfile', 'CHECKSUM', docker_lines[5].split('"')[1],
         'content-digest', 'content-digest-fields'),
        ('Dockerfile', 'RANDOM_SUFFIX', docker_lines[6].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
    ]
    repo.add_file('Dockerfile', docker_lines)
    for file, field, value, archetype, hint in docker_benign:
        repo.benign.append({
            'id': repo._next_id('benign'), 'file': file, 'field': field.lower(),
            'value': value, 'archetype': archetype, 'rule_hint': hint,
        })

    # --- Shell deployment scripts.
    deploy_sh = [
        '#!/usr/bin/env bash',
        'set -euo pipefail',
        f'export CLUSTER_NAME="{repo.resource_name("sh-eks", 30)}"',
        f'export BUCKET_NAME="{repo.resource_name("sh-assets", 32)}"',
        f'export RANDOM_SUFFIX="{mixed_token(repo.rng, 32)}"',
        f'export CHECKSUM="{repo.digest(64)}"',
        f'export COMMIT_SHA="{repo.digest(40)}"',
        'echo "deploying $CLUSTER_NAME"',
    ]
    sh_cases = [
        ('scripts/deploy.sh', 'CLUSTER_NAME', deploy_sh[2].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('scripts/deploy.sh', 'BUCKET_NAME', deploy_sh[3].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('scripts/deploy.sh', 'RANDOM_SUFFIX', deploy_sh[4].split('"')[1],
         'generated-resource-name', 'source-code-config-constants'),
        ('scripts/deploy.sh', 'CHECKSUM', deploy_sh[5].split('"')[1],
         'content-digest', 'content-digest-fields'),
        ('scripts/deploy.sh', 'COMMIT_SHA', deploy_sh[6].split('"')[1],
         'content-digest', 'content-digest-fields'),
    ]
    repo.add_file('scripts/deploy.sh', deploy_sh)
    for file, field, value, archetype, hint in sh_cases:
        repo.benign.append({
            'id': repo._next_id('benign'), 'file': file, 'field': field.lower(),
            'value': value, 'archetype': archetype, 'rule_hint': hint,
        })

    rollout_sh = [
        '#!/usr/bin/env bash',
        f'NAMESPACE="{repo.resource_name("k8s-ns", 26)}"',
        f'TOPIC_NAME="{repo.resource_name("k8s-topic", 28)}"',
        f'ETAG="{repo.digest(32)}"',
        'kubectl apply -f manifests/ -n "$NAMESPACE"',
    ]
    repo.add_file('scripts/rollout.sh', rollout_sh)
    for index, (field, value, archetype, hint) in enumerate([
        ('NAMESPACE', rollout_sh[2].split('"')[1], 'generated-resource-name',
         'source-code-config-constants'),
        ('TOPIC_NAME', rollout_sh[3].split('"')[1], 'generated-resource-name',
         'source-code-config-constants'),
        ('ETAG', rollout_sh[4].split('"')[1], 'content-digest',
         'content-digest-fields'),
    ]):
        repo.benign.append({
            'id': repo._next_id('benign'), 'file': 'scripts/rollout.sh',
            'field': field.lower(), 'value': value,
            'archetype': archetype, 'rule_hint': hint,
        })

    # --- REAL SECRETS in Kubernetes manifests / Dockerfile / scripts.
    secret_password = mixed_token(repo.rng, 32)
    secret_token = mixed_token(repo.rng, 40)
    secret_api_key = mixed_token(repo.rng, 40)
    secret_yaml = [
        'apiVersion: v1', 'kind: Secret', 'metadata:',
        '  name: app-secret', '  namespace: platform-prod',
        'type: Opaque', 'stringData:',
        f'  password: "{secret_password}"',
        f'  token: "{secret_token}"',
        f'  api_key: "{secret_api_key}"',
    ]
    repo.add_file('manifests/secret.yaml', secret_yaml)
    repo.real_secrets.extend([
        {'id': repo._next_id('real'), 'file': 'manifests/secret.yaml',
         'field': 'password', 'value': secret_password, 'kind': 'k8s-password',
         'expected_plugin': 'KeywordDetector'},
        {'id': repo._next_id('real'), 'file': 'manifests/secret.yaml',
         'field': 'token', 'value': secret_token, 'kind': 'k8s-token',
         'expected_plugin': 'Base64 High Entropy String'},
        {'id': repo._next_id('real'), 'file': 'manifests/secret.yaml',
         'field': 'api_key', 'value': secret_api_key, 'kind': 'k8s-api-key',
         'expected_plugin': 'KeywordDetector'},
    ])

    tls_b64 = __import__('base64').b64encode(
        (PEM_MARKER + '\n' + PEM_BODY + '\n' + PEM_END + '\n').encode(),
    ).decode()
    tls_yaml = [
        'apiVersion: v1', 'kind: Secret', 'metadata:',
        '  name: tls-secret', 'type: kubernetes.io/tls', 'data:',
        f'  tls.key: "{tls_b64}"',
    ]
    repo.add_file('manifests/tls-secret.yaml', tls_yaml)
    repo.real_secrets.append({
        'id': repo._next_id('real'), 'file': 'manifests/tls-secret.yaml',
        'field': 'tls.key', 'value': tls_b64, 'kind': 'base64-encoded-private-key',
        'expected_plugin': 'Base64 High Entropy String',
    })

    gh_token = 'ghp_' + ''.join(repo.rng.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_') for _ in range(36))
    docker_secret = [
        'FROM registry.example.invalid/platform-base:1.4',
        f'ENV GITHUB_TOKEN="{gh_token}"',
        'RUN echo building',
    ]
    repo.add_file('Dockerfile.secret', docker_secret)
    repo.real_secrets.append({
        'id': repo._next_id('real'), 'file': 'Dockerfile.secret',
        'field': 'GITHUB_TOKEN', 'value': gh_token, 'kind': 'github-token',
        'expected_plugin': 'GitHubTokenDetector',
    })

    slack_token = 'xoxb-FAKETOKEN-LOCALTEST' + alnum_token(repo.rng, 24)
    helm_secret = [
        'apiVersion: v2', 'name: platform', 'description: platform chart',
        'secrets:',
        f'  slack_token: "{slack_token}"',
    ]
    repo.add_file('helm/secrets.yaml', helm_secret)
    repo.real_secrets.append({
        'id': repo._next_id('real'), 'file': 'helm/secrets.yaml',
        'field': 'slack_token', 'value': slack_token, 'kind': 'slack-token',
        'expected_plugin': 'SlackDetector',
    })

    stripe_key = 'sk_live_' + ''.join(repo.rng.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(24))
    repo.add_real(
        'scripts/deploy.sh', 'STRIPE_KEY', stripe_key,
        'stripe-key', 'StripeDetector',
        f'export STRIPE_KEY="{stripe_key}"',
    )
    jwt = make_jwt(repo.rng)
    repo.add_real(
        'manifests/auth-token.yaml', 'token', jwt,
        'jwt', 'JwtTokenDetector',
        f'  token: "{jwt}"',
    )
    repo.add_real(
        'certs/ca.key', 'private_key', PEM_MARKER,
        'private-key-marker', 'PrivateKeyDetector',
        '\n'.join([PEM_MARKER, PEM_BODY, PEM_END]),
    )

    return repo


BUILDER_FUNCTIONS = [
    build_infra_terraform,
    build_app_config,
    build_k8s_platform,
]


def main() -> None:
    REPOS_ROOT.mkdir(parents=True, exist_ok=True)
    for builder in BUILDER_FUNCTIONS:
        repo = builder()
        path = repo.write()
        print(
            f'Built {repo.name}: {len(repo.real_secrets)} real-secret labels, '
            f'{len(repo.benign)} benign labels -> {path}',
        )


if __name__ == '__main__':
    main()
