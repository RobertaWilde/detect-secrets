import math
import re
import string
from abc import ABCMeta
from contextlib import contextmanager
from typing import Any
from typing import cast
from typing import Dict
from typing import Generator
from typing import Set

from ..core.evidence import add_evidence
from ..core.potential_secret import PotentialSecret
from .base import BasePlugin
from detect_secrets.util.code_snippet import CodeSnippet

# A single regex matching over an unbounded line is the main source of both
# memory blow-ups and pathological scan times. Lines longer than this are
# truncated before any regex work happens. It can be overridden via plugin
# configuration (e.g. `{"name": "Base64HighEntropyString", "max_line_length": 20000}`).
DEFAULT_MAX_LINE_LENGTH = 10000

# Random-looking strings shorter than this are overwhelmingly config tokens /
# identifiers rather than secrets. Real key material is essentially always
# longer, so this floor removes the bulk of high-entropy config noise.
DEFAULT_MIN_SECRET_LENGTH = 8

# Obvious placeholders. People *forge* keys with words like ``example``,
# ``sample``, ``dummy`` or long runs of the same character; these are not
# secrets no matter how high their computed entropy ends up being.
PLACEHOLDER_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r'dummy',
        r'placeholder',
        r'changeme',
        r'sample[_-](?:key|secret|token)',
        r'your[_-][\w-]*(?:key|secret|token|password)[\w-]*',
        r'\btest(?:ing)?[_-](?:key|secret|token|password)\w*',
        r'fake[_-]?(?:key|secret|token)?',
        r'xxxx+',
    )
)


def is_forged_secret(secret: str) -> bool:
    """True when a high-entropy-looking value is obviously a made-up value.

    Forged keys commonly embed human-readable placeholder words, or consist of
    long runs of a single repeated character. Neither can be real key material.
    """
    if not secret:
        return True

    # The word ``example`` is the canonical placeholder spelling. However,
    # AWS publishes well-known sample credentials containing uppercase
    # ``EXAMPLE`` (e.g. ``AKIAIOSFODNN7EXAMPLE``); those are intentionally
    # kept so the dedicated AWS detector and documentation-based tests work.
    if 'example' in secret.lower() and not _looks_like_aws_sample_key(secret):
        return True

    for pattern in PLACEHOLDER_PATTERNS:
        if pattern.search(secret):
            return True

    # Forged values like ``aaaaaaaaaaaaaaaa`` are dominated by one character.
    # We only flag when a single character accounts for over half the string,
    # so genuinely random key material (whose most frequent character typically
    # occupies ~10-20% of the value) is never affected.
    most_common_frequency = max(secret.count(char) for char in set(secret))
    if most_common_frequency / len(secret) > 0.5:
        return True

    return False


def _looks_like_aws_sample_key(secret: str) -> bool:
    """AWS's documented sample keys use uppercase EXAMPLE in fixed shapes."""
    if re.fullmatch(r'AKIA[0-9A-Z]{9}EXAMPLE', secret):
        return True
    return bool(re.fullmatch(r'[A-Za-z0-9/+=]{30}EXAMPLEKEY', secret))


class HighEntropyStringsPlugin(BasePlugin, metaclass=ABCMeta):
    """Base class for string pattern matching."""

    def __init__(
        self,
        charset: str,
        limit: float,
        min_length: int = DEFAULT_MIN_SECRET_LENGTH,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    ) -> None:
        if limit < 0 or limit > 8:
            raise ValueError(
                'The limit set for HighEntropyStrings must be between 0.0 and 8.0',
            )
        if min_length < 1:
            raise ValueError('min_length must be a positive integer')
        if max_line_length < min_length:
            raise ValueError('max_line_length must be at least min_length')

        self.charset = charset
        self.entropy_limit = limit
        self.min_length = min_length
        self.max_line_length = max_line_length

        # We require quoted strings to reduce noise.
        # NOTE: We need this to be a capturing group, so back-reference can work.
        self.regex = re.compile(r'([\'"])([{}]+)(\1)'.format(re.escape(charset)))

    def analyze_string(self, string: str) -> Generator[str, None, None]:
        for result in self.regex.findall(string):
            if isinstance(result, tuple):
                # This occurs on the default regex, but not on the eager regex.
                result = result[1]

            # We perform the shannon entropy check in `analyze_line` instead, so that we have
            # more control over **when** we display the results of this plugin. Specifically,
            # this allows us to show the computed entropy values during adhoc string scans.
            yield result

    def analyze_line(
        self,
        filename: str,
        line: str,
        line_number: int = 0,
        context: CodeSnippet = None,
        enable_eager_search: bool = False,
        **kwargs: Any,
    ) -> Set[PotentialSecret]:
        # Bound the memory/time spent on any single line: an attacker cannot
        # force unbounded regex buffering by feeding us a gigantic line.
        line = line[:self.max_line_length]

        output = super().analyze_line(
            filename=filename,
            line=line,
            line_number=line_number,
            context=context,
        )
        if not output and enable_eager_search:
            # This is mainly used for adhoc string scanning. As such, it's just bad UX to
            # require quotes around the expected secret. In these cases, we only try to search
            # it without requiring quotes when we can't find any results *with* quotes.
            with self.non_quoted_string_regex(is_exact_match=False):
                output = super().analyze_line(
                    filename=filename,
                    line=line,
                    line_number=line_number,
                )

        return self._filter_by_entropy(output or set())

    def _filter_by_entropy(self, candidates: Set[PotentialSecret]) -> Set[PotentialSecret]:
        results = set()
        for secret in candidates:
            value = cast(str, secret.secret_value)
            if len(value) < self.min_length:
                continue
            if is_forged_secret(value):
                continue

            entropy = self.calculate_shannon_entropy(value)
            if entropy <= self.entropy_limit:
                continue

            add_evidence(
                secret,
                'entropy',
                plugin=self.__class__.__name__,
                entropy=round(entropy, 3),
                limit=self.entropy_limit,
                length=len(value),
                charset_size=len(self.charset),
            )
            results.add(secret)

        return results

    def calculate_shannon_entropy(self, data: str) -> float:
        """Returns the entropy of a given string.

        Borrowed from: http://blog.dkbza.org/2007/05/scanning-data-for-entropy-anomalies.html.
        """
        if not data:  # pragma: no cover
            return 0

        entropy = 0.0
        for x in self.charset:
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)

        return entropy

    def format_scan_result(self, secret: PotentialSecret) -> str:
        if not secret.secret_value:
            # This is the best we can do, since we don't have the raw value to process.
            return 'True'

        entropy = round(self.calculate_shannon_entropy(secret.secret_value), 3)
        if entropy < self.entropy_limit:
            return f'False ({entropy})'

        return f'True  ({entropy})'

    def json(self) -> Dict[str, Any]:
        output = {
            **super().json(),
            'limit': self.entropy_limit,
        }
        # Only persist the extra knobs when someone actually configured them,
        # keeping the serialized format (and existing baselines) stable.
        if self.min_length != DEFAULT_MIN_SECRET_LENGTH:
            output['min_length'] = self.min_length
        if self.max_line_length != DEFAULT_MAX_LINE_LENGTH:
            output['max_line_length'] = self.max_line_length

        return output

    @contextmanager
    def non_quoted_string_regex(self, is_exact_match: bool = True) -> Generator[None, None, None]:
        """
        For certain file formats, strings need not necessarily follow the
        normal convention of being denoted by single or double quotes. In these
        cases, we modify the regex accordingly.

        :param is_exact_match: True if you need to scan the secret directly.
            However, if the secret is part of a line of text, and you want to find the
            secret within the line, use False.
        """
        old_regex = self.regex

        regex_alternative = r'([{}]+)'.format(re.escape(self.charset))
        if is_exact_match:
            regex_alternative = r'^' + regex_alternative + r'$'

        self.regex = re.compile(regex_alternative)

        try:
            yield
        finally:
            self.regex = old_regex


class Base64HighEntropyString(HighEntropyStringsPlugin):
    """Scans for random-looking base64 encoded strings."""
    secret_type = 'Base64 High Entropy String'

    def __init__(
        self,
        limit: float = 4.5,
        min_length: int = DEFAULT_MIN_SECRET_LENGTH,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    ) -> None:
        super().__init__(
            charset=(
                string.ascii_letters
                + string.digits
                + '+/'  # Regular base64
                + '\\-_'  # Url-safe base64
                + '='  # Padding
            ),
            limit=limit,
            min_length=min_length,
            max_line_length=max_line_length,
        )


class HexHighEntropyString(HighEntropyStringsPlugin):
    """Scans for random-looking hex encoded strings."""

    secret_type = 'Hex High Entropy String'

    def __init__(
        self,
        limit: float = 3.0,
        min_length: int = DEFAULT_MIN_SECRET_LENGTH,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    ) -> None:
        super().__init__(
            charset=string.hexdigits,
            limit=limit,
            min_length=min_length,
            max_line_length=max_line_length,
        )

    def calculate_shannon_entropy(self, data: str) -> float:
        """
        In our investigations, we have found that when the input is all digits,
        the number of false positives we get greatly exceeds realistic true
        positive scenarios.

        Therefore, this tries to capture this heuristic mathematically.

        We do this by noting that the maximum shannon entropy for this charset
        is ~3.32 (e.g. "0123456789", with every digit different), and we want
        to lower that below the standard limit, 3. However, at the same time,
        we also want to accommodate the fact that longer strings have a higher
        chance of being a true positive, which means "01234567890123456789"
        should be closer to the maximum entropy than the shorter version.
        """
        entropy = super().calculate_shannon_entropy(data)
        if len(data) == 1:
            return entropy

        try:
            # Check if str is that of a number
            int(data)

            # This multiplier was determined through trial and error, with the
            # intent of keeping it simple, yet achieving our goals.
            entropy -= 1.2 / math.log(len(data), 2)
        except ValueError:
            pass

        return entropy
