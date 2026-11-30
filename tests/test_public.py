"""Public smoke tests for SD-JWT selective disclosure."""

from __future__ import annotations

import hashlib
import json

import pytest

from sdjwt import (
    b64url_decode,
    b64url_encode,
    compute_digest,
    parse_compact,
    present,
    resolve_claims,
    verify_presentation,
)

ISS = "https://issuer.example"
AUD = "https://verifier.example"
NOW = 1_700_000_000
SALT_A = "salt-aaaaaaaaaaaaaaaa"
SALT_B = "salt-bbbbbbbbbbbbbbbb"
POLICY = {"issuer": ISS, "aud": AUD, "nonce": "nonce-1"}


def sign_jwt(payload, header=None):
    head = header or {"alg": "ES256", "typ": "JWT"}
    first = b64url_encode(json.dumps(head, sort_keys=True, separators=(",", ":")).encode())
    second = b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    return first + "." + second + "." + b64url_encode(b"issuer-signature")


def disclosure(salt, name, value):
    return b64url_encode(json.dumps([salt, name, value], separators=(",", ":")).encode())


def digest(text, alg="sha-256"):
    func = {"sha-256": hashlib.sha256, "sha-384": hashlib.sha384}[alg]
    return b64url_encode(func(text.encode("ascii")).digest())


def claims_document(*slots, **extra):
    payload = {"iss": ISS, "exp": NOW + 600}
    if slots:
        payload["_sd"] = list(slots)
    payload.update(extra)
    return payload


def test_disclosure_digest_and_resolution_agree():
    given = disclosure(SALT_A, "given_name", "Ada")
    token = sign_jwt(claims_document(digest(given))) + "~" + given + "~"

    parsed = parse_compact(token)

    assert parsed["kb"] is None
    assert parsed["disclosures"] == [given]
    assert compute_digest(given) == digest(given)
    resolved = resolve_claims(parsed["payload"], parsed["disclosures"])
    assert resolved == {"iss": ISS, "exp": NOW + 600, "given_name": "Ada"}


def test_selected_presentation_verifies_end_to_end():
    given = disclosure(SALT_A, "given_name", "Ada")
    family = disclosure(SALT_B, "family_name", "Lovelace")
    token = sign_jwt(claims_document(digest(given), digest(family))) + "~" + given + "~" + family + "~"
    parsed = parse_compact(token)

    shown = present(parsed, ["given_name"], POLICY, now=NOW)
    result = verify_presentation(shown, POLICY, now=NOW)

    assert result["ok"] is True
    assert result["reason"] is None
    assert result["stage"] == "emit"
    assert result["claims"]["given_name"] == "Ada"
    assert "family_name" not in result["claims"]
    assert "Lovelace" not in shown


def test_padded_and_non_canonical_segments_are_refused():
    assert b64url_decode("QQ") == b"A"

    for bad in ("QR", "QQ==", "QQ+Q", "QQ Q", ""):
        with pytest.raises(ValueError):
            b64url_decode(bad)

    given = disclosure(SALT_A, "given_name", "Ada")
    token = sign_jwt(claims_document(digest(given))) + "~" + given + "=~"
    result = verify_presentation(token, {"issuer": ISS, "require_binding": False}, now=NOW)

    assert result["ok"] is False
    assert result["reason"] == "malformed"
    assert result["claims"] is None


def test_array_slots_are_substituted_in_place():
    first = disclosure(SALT_A, "element", "DE")
    second = disclosure(SALT_B, "element", "FR")
    document = claims_document(
        nationalities=[{"...": digest(first)}, {"...": digest(second)}],
        tags=["trusted"],
    )
    token = sign_jwt(document) + "~" + first + "~" + second + "~"
    parsed = parse_compact(token)

    resolved = resolve_claims(parsed["payload"], parsed["disclosures"])

    assert resolved["nationalities"] == ["DE", "FR"]
    assert resolved["tags"] == ["trusted"]


def test_weak_salt_and_repeated_digest_are_refused():
    weak = disclosure("salt-1234", "given_name", "Ada")
    with pytest.raises(ValueError) as weak_error:
        resolve_claims(claims_document(digest(weak)), [weak])
    assert getattr(weak_error.value, "reason", None) == "salt"

    given = disclosure(SALT_A, "given_name", "Ada")
    repeated = claims_document(digest(given), digest(given))
    with pytest.raises(ValueError) as duplicate_error:
        resolve_claims(repeated, [given])
    assert getattr(duplicate_error.value, "reason", None) == "duplicate"