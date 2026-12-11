import pytest

from detect_secrets.filters.forged import is_forged_or_placeholder_secret


@pytest.mark.parametrize(
    'secret',
    (
        'your-api-key-here-aaaaaaaaaaaa',
        'dummy_token_abcdef123456',
        'placeholder-9f8e7d6c5b4a',
        'changeme-AbCdEf123456',
        'test-secret-9f8e7d6c5b4a3210',
        'fake_token_AbCdEf123456',
        'xxxxxxxxxxxxxxxxxxxx',
        'AKIAEXAMPLE1234567890',
        '',
    ),
)
def test_detects_forged_values(secret):
    assert is_forged_or_placeholder_secret(secret)


@pytest.mark.parametrize(
    'secret',
    (
        # AWS's published sample credentials must remain detectable.
        'AKIAIOSFODNN7EXAMPLE',
        'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        # Genuinely random key material.
        '2b00042f7481c7b056c4b410d28f33cf',
        'I6FwzQZFL9l-44nviI1F04OTmorMaVQf9GS4Oe07qxL_vNkW6CRas4Lo42vqJMT0M6riJfma_f-pTAuoX2U=',
    ),
)
def test_keeps_real_credentials(secret):
    assert not is_forged_or_placeholder_secret(secret)
