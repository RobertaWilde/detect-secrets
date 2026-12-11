"""
Filters aimed at the single biggest source of high-entropy false positives:
configuration files.

A value in a config file is only as suspicious as the *key* next to it.
``api_key = "..."`` is worth a closer look, while ``server_port = "..."`` or
``log_level = "..."`` is not, no matter how random the value looks. These
filters use that surrounding context (the assignment's key name and the file
extension) rather than the entropy of the value alone.
"""
import os
import re
from functools import lru_cache
from typing import Optional

from detect_secrets.plugins.base import RegexBasedDetector


CONFIG_FILE_EXTENSIONS = {
    '.env',
    '.ini',
    '.cfg',
    '.conf',
    '.config',
    '.yaml',
    '.yml',
    '.toml',
    '.properties',
}

# Key-name fragments that identify *non-secret* configuration items. Matching
# is case-insensitive and matches on word fragments, so e.g.
# ``DATABASE_SERVER_PORT`` and ``remoteHostName`` are both recognized.
NON_SECRET_KEY_TERMS = (
    'port',
    'host',
    'hostname',
    'url',
    'uri',
    'endpoint',
    'domain',
    'timeout',
    'interval',
    'retries',
    'retry',
    'level',
    'mode',
    'region',
    'zone',
    'locale',
    'encoding',
    'version',
    'driver',
    'scheme',
    'protocol',
    'path',
    'dir',
    'folder',
    'bucket',
    'queue',
    'topic',
    'namespace',
    'cluster',
    'environment',
    'env',
    'format',
    'limit',
    'count',
    'size',
    'offset',
    'index',
    'prefix',
    'suffix',
    'separator',
    'delimiter',
)

# Key-name fragments that positively identify a credential. When one of these
# is present the value is never suppressed, protecting recall even in config
# files.
SECRET_KEY_TERMS = (
    'password',
    'passwd',
    'pwd',
    'secret',
    'token',
    'api_key',
    'apikey',
    'auth_key',
    'private_key',
    'access_key',
    'credential',
    'client_secret',
)


def is_config_file(filename: str) -> bool:
    name = os.path.basename(filename).lower()
    if name in {'config', 'config.env'} or name.endswith('.env'):
        return True
    _, ext = os.path.splitext(name)
    return ext in CONFIG_FILE_EXTENSIONS


@lru_cache(maxsize=1)
def _get_assignment_regex() -> 're.Pattern[str]':
    # Captures the key portion of an assignment, e.g. the `server.port` in
    # `server.port = "value"` or `SERVER_PORT: value`.
    return re.compile(r'([\w.\-]+)\s*[:=]\s*')


@lru_cache(maxsize=1)
def _get_non_secret_key_regex() -> 're.Pattern[str]':
    return re.compile(
        r'(?:^|[_\-.])(' + '|'.join(NON_SECRET_KEY_TERMS) + r')(?:[_\-.]|$)',
        re.IGNORECASE,
    )


@lru_cache(maxsize=1)
def _get_secret_key_regex() -> 're.Pattern[str]':
    return re.compile('|'.join(SECRET_KEY_TERMS), re.IGNORECASE)


def _find_assignment_key(line: str, secret: str) -> Optional[str]:
    try:
        secret_index = line.index(secret)
    except ValueError:
        return None

    best_key = None
    for match in _get_assignment_regex().finditer(line):
        if match.end() <= secret_index:
            best_key = match.group(1)
        else:
            break
    return best_key


def is_non_secret_config_value(
    secret: str,
    line: str,
    filename: str,
    plugin: Optional[object] = None,
) -> bool:
    """Suppress high-entropy values assigned to clearly non-secret config keys.

    Only active inside config files, and never for regex-based credential
    detectors (which match specific provider key formats rather than entropy).
    """
    if plugin is not None and isinstance(plugin, RegexBasedDetector):
        return False

    if not is_config_file(filename):
        return False

    key = _find_assignment_key(line, secret)
    if not key:
        return False

    # Credential-named keys always win: never risk dropping a real secret.
    if _get_secret_key_regex().search(key):
        return False

    return bool(_get_non_secret_key_regex().search(key))
