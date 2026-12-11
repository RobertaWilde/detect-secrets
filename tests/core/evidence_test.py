import json

from detect_secrets.core.evidence import add_evidence
from detect_secrets.core.evidence import format_evidence
from detect_secrets.core.evidence import get_evidence
from detect_secrets.core.potential_secret import PotentialSecret


def test_evidence_round_trips_through_json():
    secret = PotentialSecret(
        type='Base64 High Entropy String',
        filename='app.py',
        secret='c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5',
        line_number=4,
    )
    add_evidence(secret, 'entropy', entropy=4.739, limit=4.5)

    payload = secret.json()
    assert payload['evidence'] == [{'reason': 'entropy', 'entropy': 4.739, 'limit': 4.5}]

    restored = PotentialSecret.load_secret_from_dict(payload)
    assert restored.evidence == payload['evidence']


def test_evidence_does_not_affect_identity():
    first = PotentialSecret(type='type', filename='filename', secret='secret')
    second = PotentialSecret(type='type', filename='filename', secret='secret')
    add_evidence(first, 'entropy', entropy=4.9)

    assert first == second
    assert hash(first) == hash(second)


def test_evidence_never_contains_plaintext_secret():
    raw_secret = 'c3VwZXIgbG9uZyBzdHJpbmcgc2hvdWxkIGNhdXNlIGVub3VnaCBlbnRyb3B5'
    secret = PotentialSecret(type='type', filename='filename', secret=raw_secret)
    add_evidence(secret, 'entropy', entropy=4.739)

    serialized = json.dumps(secret.json())
    assert raw_secret not in serialized


def test_format_evidence_is_human_readable():
    secret = PotentialSecret(type='type', filename='filename', secret='secret')
    add_evidence(secret, 'plugin_match', plugin='Base64HighEntropyString')
    add_evidence(secret, 'entropy', entropy=4.9, limit=4.5)

    rendered = format_evidence(secret)
    assert '- plugin_match' in rendered
    assert 'entropy=4.9' in rendered
    assert 'limit=4.5' in rendered


def test_get_evidence_handles_objects_without_evidence():
    class Bare:
        pass

    assert get_evidence(Bare()) == []
