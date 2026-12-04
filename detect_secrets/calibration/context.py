"""Context extraction for entropy calibration.

The entropy plugins only see a quoted string value. To calibrate the threshold
we need two pieces of surrounding context:

1. the file type / path class (config-as-code, source code, ...),
2. the field name the value is assigned to (``bucket = "..."`` -> ``bucket``).

The extraction is intentionally conservative: when the field cannot be
identified it returns ``None``, and rules that raise thresholds always require
an explicit field match (see the shipped ruleset).
"""

import os
import re
from dataclasses import dataclass
from typing import Optional

from ..util.filetype import determine_file_type
from ..util.filetype import FileType


# Coarse, human-reviewable file kinds used by the calibration rules.
FILE_KIND_BY_EXTENSION = {
    '.tf': 'terraform',
    '.tfvars': 'terraform',
    '.hcl': 'terraform',
    '.yaml': 'yaml',
    '.yml': 'yaml',
    '.eyaml': 'yaml',
    '.json': 'json',
    '.toml': 'toml',
    '.ini': 'ini',
    '.cfg': 'ini',
    '.cnf': 'config',
    '.conf': 'config',
    '.config': 'config',
    '.properties': 'properties',
    '.env': 'env',
    '.py': 'python',
    '.pyi': 'python',
    '.js': 'javascript',
    '.jsx': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
    '.ts': 'typescript',
    '.tsx': 'typescript',
    '.java': 'java',
    '.go': 'go',
    '.rb': 'ruby',
    '.php': 'php',
    '.c': 'c',
    '.h': 'c',
    '.cpp': 'cpp',
    '.cc': 'cpp',
    '.cxx': 'cpp',
    '.hpp': 'cpp',
    '.cs': 'csharp',
    '.swift': 'swift',
    '.m': 'objective_c',
    '.mm': 'objective_c',
    '.cls': 'apex',
    '.xml': 'xml',
    '.sql': 'sql',
    '.sh': 'shell',
    '.bash': 'shell',
    '.zsh': 'shell',
    '.md': 'markdown',
    '.html': 'html',
    '.htm': 'html',
    '.dockerfile': 'dockerfile',
    '.example': 'example',
}

BASENAME_FILE_KIND = {
    'dockerfile': 'dockerfile',
    'makefile': 'makefile',
    'rakefile': 'makefile',
    'jenkinsfile': 'jenkinsfile',
    'containerfile': 'dockerfile',
}

# Matches an assignment key immediately before the value's opening quote.
# Covers ``key = "v"``, ``key: "v"``, ``"key": "v"`` (JSON/YAML transformed),
# ``key := "v"``, ``[0] = "v"`` and ``key("v")`` call style.
_KEY_AT_VALUE_START_RE = re.compile(
    r'''
    (?:
        (?P<quoted_key>["'])(?P<qname>[A-Za-z_][\w.\-/]*)(?P=quoted_key)
        |
        (?P<name>[A-Za-z_][\w.\-/]*(?:\[\d*\])?)
        |
        \[(?P<index>\d+)\]
    )
    \s*
    (?:
        (?P<operator>:=|=>|==|!=|===|!==|=|:)
        \s*
        (?P<opening_quote>["'`])?
        |
        \(
        \s*
        (?P<call_quote>["'`])?
    )
    \s*$
    ''',
    re.VERBOSE,
)

# Reverse comparison form: ``"value" == my_password``.
_KEY_AFTER_VALUE_RE = re.compile(
    r'''
    ^
    ["'`]?
    \s*
    (?:===|!==|==|!=)
    \s*
    (?P<name>[A-Za-z_][\w.\-/]*)
    ''',
    re.VERBOSE,
)


@dataclass(frozen=True)
class FileContext:
    """Everything the calibrator knows about the location of a candidate."""

    filename: str
    basename: str
    extension: str
    file_kind: str
    file_type_enum: FileType
    field_name: Optional[str] = None


def classify_file_kind(filename: str) -> str:
    """Return a coarse, stable file-kind label for ``filename``.

    The label is intentionally coarser than :class:`FileType` and includes
    formats (JSON, env, shell, SQL, Dockerfile) that the legacy enum maps to
    ``OTHER``.
    """
    normalized = filename.replace('\\', '/')
    basename = os.path.basename(normalized).lower()

    if basename in BASENAME_FILE_KIND:
        return BASENAME_FILE_KIND[basename]

    if basename.startswith('dockerfile'):
        return 'dockerfile'

    if basename.startswith('.env') or basename.endswith('.env'):
        return 'env'

    _, extension = os.path.splitext(basename)
    if extension in FILE_KIND_BY_EXTENSION:
        return FILE_KIND_BY_EXTENSION[extension]

    file_type = determine_file_type(filename)
    if file_type is not FileType.OTHER:
        return file_type.name.lower()

    return 'other'


def normalize_field_name(name: str) -> str:
    """Normalize a extracted key so rule patterns are case/quote insensitive."""
    name = name.strip().strip('"\'`')
    # Drop trailing index brackets, e.g. ``items[0]`` -> ``items``.
    name = re.sub(r'\[\d*\]$', '', name)
    # Split camelCase / PascalCase so ``imageDigest`` becomes ``image_digest``
    # and matches the snake_case oriented rule patterns.
    name = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', name)
    name = re.sub(r'(?<=[A-Z])(?=[A-Z][a-z])', '_', name)
    return name.lower()


def extract_field_name(line: str, value: str) -> Optional[str]:
    """Extract the field/key associated with ``value`` on ``line``.

    ``value`` is the exact string captured by the entropy plugin (the content
    inside the quotes). Returns ``None`` when no assignment/call key can be
    confidently identified.
    """
    if not value:
        return None

    position = line.find(value)
    if position == -1:
        # The value may have been transformed by a file transformer while the
        # plugin still received a slightly different line; fall back to a
        # token-based search without risking a wrong attribution.
        return None

    prefix = line[:position]
    match = None
    for candidate in _KEY_AT_VALUE_START_RE.finditer(prefix):
        # The regex is anchored at the end of the prefix; keep the last match
        # so multiple assignments on one line attribute the nearest key.
        match = candidate

    if match is not None:
        raw_name = match.group('qname') or match.group('name')
        if raw_name:
            return normalize_field_name(raw_name)
        if match.group('index') is not None:
            return None

    suffix = line[position + len(value):]
    reverse_match = _KEY_AFTER_VALUE_RE.match(suffix)
    if reverse_match:
        return normalize_field_name(reverse_match.group('name'))

    return None


def build_file_context(
    filename: str,
    line: str,
    value: str,
) -> FileContext:
    """Build the full :class:`FileContext` for a candidate secret value."""
    normalized = filename.replace('\\', '/')
    basename = os.path.basename(normalized)
    _, extension = os.path.splitext(basename)

    return FileContext(
        filename=filename,
        basename=basename,
        extension=extension.lower(),
        file_kind=classify_file_kind(filename),
        file_type_enum=determine_file_type(filename),
        field_name=extract_field_name(line, value),
    )
