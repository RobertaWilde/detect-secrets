import pytest

from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString
from detect_secrets.plugins.high_entropy_strings import HexHighEntropyString
from detect_secrets.plugins.high_entropy_strings import HighEntropyStringsPlugin
from detect_secrets.plugins.high_entropy_strings import is_forged_secret


class TestForgedSecretDetection:
    @staticmethod
    @pytest.mark.parametrize(
        'secret',
        (
            'AKIAEXAMPLE1234567890',
            'your-api-key-here-aaaaaaaaaaaa',
            'dummy_token_abcdef123456',
            'placeholder-9f8e7d6c5b4a',
            'changeme-AbCdEf123456',
            'test-key-9f8e7d6c5b4a3210',
            'xxxxxxxxxxxxxxxxxxxx',
            'aaaaaaaaaaaaaaaaaaaa',
        ),
    )
    def test_detects_forged_values(secret):
        assert is_forged_secret(secret)

    @staticmethod
    @pytest.mark.parametrize(
        'secret',
        (
            # Real key material must never be classified as forged.
            'AKIAIOSFODNN7EXAMPLE',
            'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
            '2b00042f7481c7b056c4b410d28f33cf',
            'c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5',
            'I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL_vNkW6CRas4Lo42vqJMT0M6riJfma_f-pTAuoX2U=',
        ),
    )
    def test_keeps_real_material(secret):
        assert not is_forged_secret(secret)

    @staticmethod
    def test_empty_string_is_forged():
        assert is_forged_secret('')


class TestHighEntropyHardening:
    @staticmethod
    def test_forged_value_not_flagged():
        results = list(
            Base64HighEntropyString().analyze_line(
                filename='app.py',
                line='token = "your-api-key-here-aaaaaaaaaaaa"',
            ),
        )
        assert not results

    @staticmethod
    def test_repeated_character_value_not_flagged():
        results = list(
            Base64HighEntropyString().analyze_line(
                filename='app.py',
                line='token = "aaaaaaaaaaaaaaaaaaaaaa"',
            ),
        )
        assert not results

    @staticmethod
    def test_real_secret_carries_entropy_evidence():
        secret = (
            'I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL_vNkW6CRas4Lo42vqJMT0M6riJfma_f'
            '-pTAuoX2U='
        )
        results = list(
            Base64HighEntropyString().analyze_line(
                filename='app.py',
                line=f'api_key = "{secret}"',
            ),
        )
        assert len(results) == 1
        candidate = results.pop()
        reasons = [entry['reason'] for entry in candidate.evidence]
        assert 'plugin_match' in reasons
        entropy_evidence = next(
            entry for entry in candidate.evidence if entry['reason'] == 'entropy'
        )
        assert entropy_evidence['entropy'] > entropy_evidence['limit']
        assert entropy_evidence['length'] == len(secret)

    @staticmethod
    def test_min_length_filters_short_strings():
        plugin = Base64HighEntropyString(min_length=20)
        secret = 'Zrm-ySTAq7D2sHk='
        results = list(
            plugin.analyze_line(
                filename='app.py',
                line=f'value = "{secret}"',
            ),
        )
        assert not results

        # A longer value still gets caught with the same plugin.
        results = list(
            plugin.analyze_line(
                filename='app.py',
                line=(
                    'value = "I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL_vNkW6CRas4Lo42vqJMT0M6r'
                    'iJfma_f-pTAuoX2U="'
                ),
            ),
        )
        assert len(results) == 1

    @staticmethod
    def test_max_line_length_bounds_regex_work():
        plugin = Base64HighEntropyString(max_line_length=32)
        secret = 'I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07'
        long_line = 'api_key = "' + secret + '"' + 'Z' * 100000
        # Must return promptly instead of scanning the whole unbounded line.
        results = list(
            plugin.analyze_line(filename='app.py', line=long_line),
        )
        assert all(len(s.secret_value or '') <= 32 for s in results)

    @staticmethod
    @pytest.mark.parametrize(
        'kwargs',
        (
            {'min_length': 0},
            {'max_line_length': 1},
        ),
    )
    def test_invalid_configuration_raises(kwargs):
        with pytest.raises(ValueError):
            Base64HighEntropyString(**kwargs)

    @staticmethod
    def test_json_only_includes_customized_limits():
        default_output = Base64HighEntropyString().json()
        assert 'min_length' not in default_output
        assert 'max_line_length' not in default_output

        customized_output = Base64HighEntropyString(min_length=20).json()
        assert customized_output['min_length'] == 20


@pytest.mark.parametrize(
    'plugin, non_secret, secret',
    (
        (HexHighEntropyString, 'aaaaaa', '2b00042f7481c7b056c4b410d28f33cf'),
        (
            Base64HighEntropyString,
            'c3VwZXIgc2VjcmV0IHZhbHVl',     # too short
            'c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5',
        ),

        # url-safe
        (
            Base64HighEntropyString,
            'Zrm-ySTAq7D2sHk=',     # too short
            'I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL_vNkW6CRas4Lo42vqJMT0M6riJfma_f-pTAuoX2U=',
        ),
    ),
)
class TestHighEntropyString:
    @staticmethod
    @pytest.mark.parametrize(
        'format, should_be_caught',
        (
            ("'{non_secret}'", False),
            ('"{non_secret}"', False),
            ('"{secret}"', True),
            ("'{secret}'", True),

            # Non-quoted string
            ('{secret}', False),
        ),
    )
    def test_basic(plugin, non_secret, secret, format, should_be_caught):
        # NOTE: We need to use analyze_line (rather than analyze_string) since the entropy
        # limit check lives in this function.
        results = list(
            plugin().analyze_line(
                filename='does not matter',
                line=format.format(non_secret=non_secret, secret=secret),
                line_number=0,
            ),
        )
        assert bool(results) == should_be_caught

    @staticmethod
    @pytest.mark.parametrize(
        'format, num_results',
        (
            (
                'String #1: "{non_secret}"; String #2: "{secret}"',
                1,
            ),
            (
                # We add an 'a' to make the second secret different.
                # This currently fits both hex and base64 char set.
                'String #1: "{secret}"; String #2: "{secret}a"',
                2,
            ),
        ),
    )
    def test_multiple_strings_same_line(plugin, non_secret, secret, format, num_results):
        results = list(
            plugin().analyze_line(
                filename='does not matter',
                line=format.format(non_secret=non_secret, secret=secret),
                line_number=0,
            ),
        )
        assert len(results) == num_results

    @staticmethod
    @pytest.mark.parametrize(
        'limit',
        (-1, 15),
    )
    def test_entropy_limit(plugin, non_secret, secret, limit):
        with pytest.raises(ValueError):
            plugin(limit)


class TestHexEntropyCalculation:
    @staticmethod
    @pytest.fixture
    def original_hex_detector():
        class OriginalHexHighEntropyString(HexHighEntropyString):
            def calculate_shannon_entropy(self, data):
                return HighEntropyStringsPlugin.calculate_shannon_entropy(self, data)

        return OriginalHexHighEntropyString

    @staticmethod
    def test_basic(original_hex_detector):
        value = '0123456789'
        assert (
            HexHighEntropyString().calculate_shannon_entropy(value)
            < original_hex_detector().calculate_shannon_entropy(value)
        )

        # This is the goal.
        assert HexHighEntropyString().calculate_shannon_entropy(value) < 3

    @staticmethod
    def test_length_dependency(original_hex_detector):
        assert (
            HexHighEntropyString().calculate_shannon_entropy('0123456789')
            < HexHighEntropyString().calculate_shannon_entropy('01234567890123456789')
        )

    @staticmethod
    def test_only_with_numbers(original_hex_detector):
        value = '12345a'
        assert (
            HexHighEntropyString().calculate_shannon_entropy(value)
            == original_hex_detector().calculate_shannon_entropy(value)
        )

    @staticmethod
    def test_single_case(original_hex_detector):
        value = '0'
        assert (
            HexHighEntropyString().calculate_shannon_entropy(value)
            == original_hex_detector().calculate_shannon_entropy(value)
        )
