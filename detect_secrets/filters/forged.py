"""
Filter for forged / placeholder "keys".

High entropy alone cannot distinguish a real credential from a value a
developer typed while testing (``my-secret-token-1234``, ``xxxxxxxxx``,
``your-api-key-here`` ...). This filter catches the textual fingerprints of
such made-up values so they never make it into the alert stream.
"""
import re
from functools import lru_cache
from typing import Pattern

from ..plugins.high_entropy_strings import is_forged_secret


@lru_cache(maxsize=1)
def _get_placeholder_regex() -> Pattern[str]:
    return re.compile(
        '|'.join((
            r'dummy',
            r'placeholder',
            r'changeme',
            r'sample[_-](?:key|secret|token)',
            r'your[_-][\w-]*(?:key|secret|token|password)[\w-]*',
            r'\b(?:fake|mock|test(?:ing)?)[_-](?:key|secret|token|password)\w*',
            r'xxxx+',
        )),
        re.IGNORECASE,
    )


def is_forged_or_placeholder_secret(secret: str) -> bool:
    """Return True when the value looks fabricated rather than issued."""
    if not secret:
        return True

    if _get_placeholder_regex().search(secret):
        return True

    return is_forged_secret(secret)
