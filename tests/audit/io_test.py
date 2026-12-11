import pytest

from detect_secrets.audit import io
from detect_secrets.core.evidence import add_evidence
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.types import SecretContext
from detect_secrets.util.code_snippet import get_code_snippet
from testing.mocks import mock_printer
from testing.mocks import PrinterShim


@pytest.mark.parametrize(
    'config, expected',
    (
        (
            {
                'allow_labelling': True,
                'allow_backstep': True,
            },
            (
                'Should this string be committed to the repository? '
                '(y)es, (n)o, (s)kip, (b)ack, (q)uit: '
            ),
        ),
        (
            {
                'allow_labelling': False,
                'allow_backstep': True,
            },
            (
                'What would you like to do? '
                '(s)kip, (b)ack, (q)uit: '
            ),
        ),
    ),
)
def test_user_prompt(config, expected):
    prompter = io.UserPrompt(**config)
    assert str(prompter) == expected


def test_print_context_displays_evidence():
    secret = PotentialSecret(
        type='Base64 High Entropy String',
        filename='config.yaml',
        secret='c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5',
        line_number=2,
    )
    add_evidence(secret, 'entropy', entropy=4.739, limit=4.5)

    snippet = get_code_snippet(
        lines=['api_key: something', f'api_key: {secret.secret_value}'],
        line_number=2,
    )
    context = SecretContext(
        current_index=1,
        num_total_secrets=1,
        secret=secret,
        snippet=snippet,
    )

    shim = PrinterShim()
    with mock_printer(io, shim=shim):
        io.print_context(context)

    output = shim.message
    assert 'Evidence:' in output
    assert 'entropy=4.739' in output
    assert 'limit=4.5' in output
