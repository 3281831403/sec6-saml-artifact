"""Public smoke tests for SAML artifact and assertion handling."""

from __future__ import annotations

import base64

from samlartifact import accept_assertion, parse_artifact

SOURCE = bytes.fromhex("11" * 20)
HANDLE = bytes.fromhex("22" * 20)
DESTINATION = "https://sp.example.com/acs"
AUDIENCE = "https://sp.example.com"


def artifact(type_code=0x0004, source=SOURCE, handle=HANDLE, endpoint=0):
    raw = (
        type_code.to_bytes(2, "big")
        + endpoint.to_bytes(2, "big")
        + source
        + handle
    )
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def response(**overrides):
    value = {
        "status": "urn:oasis:names:tc:SAML:2.0:status:Success",
        "destination": DESTINATION,
        "in_response_to": HANDLE.hex(),
        "assertion": {
            "id": "assertion-1",
            "issuer": "urn:example:idp",
            "audience": AUDIENCE,
            "recipient": DESTINATION,
            "subject": "alice",
            "confirmation_method": "urn:oasis:names:tc:SAML:2.0:cm:bearer",
            "not_before": 900,
            "not_on_or_after": 1100,
            "signature": {"key_id": "k1", "value": "c2ln"},
        },
    }
    value.update(overrides)
    return value


def policy(**overrides):
    value = {
        "now": 1000,
        "sources": [SOURCE.hex()],
        "endpoint_index": 0,
        "destination": DESTINATION,
        "audience": AUDIENCE,
        "recipient": DESTINATION,
        "keys": ["k1"],
        "seen_ids": set(),
    }
    value.update(overrides)
    return value


def test_artifact_type_must_be_assertion():
    result = accept_assertion(artifact(type_code=0x0002), response(), policy())

    assert result["ok"] is False
    assert result["reason"] == "type"


def test_artifact_length_is_fixed():
    raw = (0x0004).to_bytes(2, "big") + (0).to_bytes(2, "big") + SOURCE + HANDLE + b"\x00\x00"
    encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    result = accept_assertion(encoded, response(), policy())

    assert result["ok"] is False
    assert result["reason"] == "malformed"


def test_in_response_to_must_match_the_artifact_handle():
    result = accept_assertion(artifact(), response(in_response_to="00" * 20), policy())

    assert result["ok"] is False
    assert result["reason"] == "in-response-to"


def test_destination_must_match_the_policy():
    result = accept_assertion(
        artifact(), response(destination="https://evil.example.com/acs"), policy()
    )

    assert result["ok"] is False
    assert result["reason"] == "destination"


def test_confirmation_method_must_be_bearer():
    body = response()
    body["assertion"]["confirmation_method"] = "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"

    result = accept_assertion(artifact(), body, policy())

    assert result["ok"] is False
    assert result["reason"] == "confirmation"