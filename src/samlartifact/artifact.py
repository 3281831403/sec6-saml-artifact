"""SAML 2.0 artifact resolution and assertion acceptance checks.

An artifact is a 44 byte value: a two byte type code, a two byte endpoint
index, a twenty byte source id and a twenty byte message handle. The service
provider resolves the artifact, matches it against the response it received,
then validates the bearer assertion carried inside that response.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping, Sequence

TYPE_CODE = 0x0004
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
CONFIRMATION_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

ARTIFACT_LENGTH = 44
# Unpadded base64url text: only URL-safe base64 characters, no "=" padding.
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _fail(reason):
    return {"ok": False, "reason": reason, "subject": None}


def parse_artifact(value):
    """Decode a SAML artifact into its type, source id and message handle."""
    if isinstance(value, str):
        text = value.strip()
        if not text or not _BASE64URL_RE.match(text):
            raise ValueError("artifact is not unpadded base64url")
        padding = "=" * (-len(text) % 4)
        try:
            raw = base64.urlsafe_b64decode(text + padding)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("artifact is not base64url") from exc
        # The decoded length must be exactly 44 bytes; a longer or shorter
        # artifact is malformed.
        if len(raw) != ARTIFACT_LENGTH:
            raise ValueError("artifact must be 44 bytes")
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != ARTIFACT_LENGTH:
            raise ValueError("artifact must be 44 bytes")
    else:
        raise ValueError("artifact must be text or bytes")
    type_code = int.from_bytes(raw[:2], "big")
    endpoint_index = int.from_bytes(raw[2:4], "big")
    return {
        "type": type_code,
        "endpoint_index": endpoint_index,
        "source_id": raw[4:24].hex(),
        "message_handle": raw[24:44].hex(),
    }


def _audiences(assertion):
    aud = assertion.get("audience")
    if isinstance(aud, str):
        return [aud] if aud else []
    if isinstance(aud, (list, tuple)) and all(
        isinstance(item, str) and item for item in aud
    ):
        return list(aud)
    return []


def verify_response(response, policy):
    """Validate the assertion carried by an already resolved response."""
    if not isinstance(response, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("response and policy must be mappings")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    destination = policy.get("destination")
    audience = policy.get("audience")
    recipient = policy.get("recipient")
    if not all(isinstance(item, str) and item for item in (destination, audience, recipient)):
        raise ValueError("policy must carry destination, audience and recipient")
    keys = policy.get("keys")
    if not isinstance(keys, Sequence) or isinstance(keys, (str, bytes)):
        raise ValueError("policy must carry a key list")
    seen = policy.get("seen_ids")
    if not isinstance(seen, set):
        raise ValueError("policy must carry a seen_ids set")

    if response.get("status") != STATUS_SUCCESS:
        return _fail("status")
    if response.get("destination") != destination:
        return _fail("destination")

    assertion = response.get("assertion")
    if not isinstance(assertion, Mapping):
        return _fail("assertion")
    assertion_id = assertion.get("id")
    if not isinstance(assertion_id, str) or not assertion_id:
        return _fail("assertion")
    if assertion_id in seen:
        return _fail("replay")

    if assertion.get("recipient") != recipient:
        return _fail("recipient")

    not_before = assertion.get("not_before")
    not_on_or_after = assertion.get("not_on_or_after")
    if (
        isinstance(not_before, bool)
        or isinstance(not_on_or_after, bool)
        or not isinstance(not_before, int)
        or not isinstance(not_on_or_after, int)
    ):
        raise ValueError("assertion must carry integer validity bounds")
    if now < not_before:
        return _fail("not-yet-valid")
    if now >= not_on_or_after:
        return _fail("expired")

    if assertion.get("confirmation_method") != CONFIRMATION_BEARER:
        return _fail("confirmation")

    subject = assertion.get("subject")
    if not isinstance(subject, str) or not subject:
        return _fail("subject")
    if audience not in _audiences(assertion):
        return _fail("audience")

    signature = assertion.get("signature")
    if not isinstance(signature, Mapping):
        return _fail("signature")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or key_id not in keys:
        return _fail("signature")
    value = signature.get("value")
    if not isinstance(value, str) or not value:
        return _fail("signature")

    # Every check passed: only now does the assertion consume its id, so a
    # rejected assertion can never occupy the replay set.
    seen.add(assertion_id)
    return {"ok": True, "reason": None, "subject": subject}


def accept_assertion(artifact, response, policy):
    """Resolve an artifact and accept the response bound to its handle."""
    if not isinstance(response, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("response and policy must be mappings")
    sources = policy.get("sources")
    if not isinstance(sources, Sequence) or isinstance(sources, (str, bytes)):
        raise ValueError("policy must carry a source list")
    try:
        parsed = parse_artifact(artifact)
    except ValueError:
        return _fail("malformed")
    if parsed["type"] != TYPE_CODE:
        return _fail("type")
    # The source id must match a registered source on its full hex string;
    # a prefix match is not enough.
    if parsed["source_id"] not in sources:
        return _fail("source")
    if response.get("in_response_to") != parsed["message_handle"]:
        return _fail("in-response-to")
    return verify_response(response, policy)
