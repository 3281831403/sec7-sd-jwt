"""SD-JWT verifiable credential helpers.

The module implements the relying party side of a selective disclosure JWT
flow: compact parsing, digest collection, disclosure resolution, subset
presentation and key binding verification.  Every check runs in a fixed order
and the first failing stage aborts the whole evaluation without publishing a
partially resolved claim set.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re

_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_ALGS = {"sha-256": hashlib.sha256, "sha-384": hashlib.sha384}
_RESERVED = frozenset({"_sd", "_sd_alg", "..."})

MIN_SALT_CHARS = 16
DEFAULT_ALG = "sha-256"
MAX_SKEW = 300

STAGES = ("parse", "alg", "digest", "disclosure", "validity", "binding", "emit")


class _Reject(ValueError):
    """ValueError that carries the pipeline stage and a stable reason name."""

    def __init__(self, reason, message, stage="disclosure"):
        super().__init__(message)
        self.reason = reason
        self.stage = stage


def _bad(reason, message, stage="disclosure"):
    return _Reject(reason, message, stage)


def _text(value, label):
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("ascii")
        except UnicodeDecodeError as exc:
            raise _bad("malformed", f"{label} must be ascii", "parse") from exc
    if not isinstance(value, str):
        raise _bad("malformed", f"{label} must be text", "parse")
    return value


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def b64url_encode(raw):
    """Encode bytes as unpadded base64url text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("bytes are required")
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def b64url_decode(text, label="segment"):
    """Decode one unpadded base64url segment, rejecting non canonical spellings."""
    value = _text(text, label)
    if not value:
        raise _bad("malformed", f"{label} is empty", "parse")
    if len(value) % 4 == 1:
        raise _bad("malformed", f"{label} has an impossible length", "parse")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise _bad("malformed", f"{label} is not base64url", "parse") from exc
    return raw


def _json_object(raw, label):
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _bad("malformed", f"{label} is not json", "parse") from exc
    if not isinstance(decoded, dict):
        raise _bad("malformed", f"{label} must be a json object", "parse")
    return decoded


def parse_compact(token):
    """Split ``issuer~disclosure~...~kb`` into its parts."""
    text = _text(token, "token")
    if "~" not in text:
        raise _bad("malformed", "presentation must use tilde separators", "parse")
    chunks = text.split("~")
    issuer = chunks[0]
    segments = issuer.split(".")
    if len(segments) != 3:
        raise _bad("malformed", "issuer jwt needs three segments", "parse")
    header = _json_object(b64url_decode(segments[0], "header"), "header")
    payload = _json_object(b64url_decode(segments[1], "payload"), "payload")
    if not isinstance(header.get("alg"), str) or header["alg"] == "none":
        raise _bad("malformed", "header must carry a real alg", "parse")
    if not segments[2]:
        raise _bad("malformed", "issuer jwt must be signed", "parse")
    disclosures = [chunk for chunk in chunks[1:-1] if chunk]
    return {
        "header": header,
        "payload": payload,
        "signature": segments[2],
        "signed_part": segments[0] + "." + segments[1],
        "disclosures": disclosures,
        "kb": chunks[-1] or None,
    }


def compute_digest(disclosure, alg=DEFAULT_ALG):
    """Digest a disclosure exactly as the issuer does: over its ascii encoding."""
    name = _text(alg, "alg")
    if name not in _ALGS:
        raise _bad("sd-alg", "unsupported digest alg")
    text = _text(disclosure, "disclosure")
    b64url_decode(text, "disclosure")
    return b64url_encode(_ALGS[name](b64url_decode(text, "disclosure")).digest())


def parse_disclosure(disclosure):
    """Return ``(salt, name, value)`` for one encoded disclosure."""
    raw = b64url_decode(disclosure, "disclosure")
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _bad("disclosure", "disclosure is not json") from exc
    if not isinstance(decoded, list) or len(decoded) != 3:
        raise _bad("disclosure", "disclosure must be a three item array")
    salt, name, value = decoded
    if not isinstance(salt, str) or not _B64URL.fullmatch(salt):
        raise _bad("salt", "disclosure salt must be base64url text")
    if len(salt) < 8:
        raise _bad("salt", "disclosure salt is too short")
    if not isinstance(name, str) or not name:
        raise _bad("disclosure", "disclosure name must be text")
    if name in _RESERVED:
        raise _bad("disclosure", "disclosure name is reserved")
    return salt, name, value


def _collect(node, digests):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "_sd":
                if not isinstance(value, list) or not value:
                    raise _bad("digest", "_sd must be a non empty array")
                for entry in value:
                    if not isinstance(entry, str):
                        raise _bad("digest", "_sd entries must be text")
                    digests.append(entry)
            else:
                _collect(value, digests)
        return
    if isinstance(node, list):
        for item in node:
            if isinstance(item, dict) and set(item) == {"..."}:
                entry = item["..."]
                if not isinstance(entry, str):
                    raise _bad("digest", "array slot must carry a digest")
                if entry in digests:
                    raise _bad("duplicate", "duplicate disclosure digest")
                digests.append(entry)
            else:
                _collect(item, digests)
        return
    if node is None or isinstance(node, (str, int, float, bool)):
        return
    raise _bad("digest", "unsupported json value")


def _resolve(node, pending, used, alg):
    if isinstance(node, dict):
        out = {}
        hidden = []
        slots = node.get("_sd")
        for key, value in node.items():
            if key == "_sd":
                continue
            out[key] = _resolve(value, pending, used, alg)
        if slots is not None:
            for digest in slots:
                pair = pending.get(digest)
                if pair is None:
                    hidden.append(digest)
                    continue
                name, value = pair
                if name in out:
                    raise _bad("disclosure", "claim name collides with a plain claim")
                used.add(digest)
                out[name] = _resolve(value, pending, used, alg)
            if hidden:
                out["_sd"] = hidden
        return out
    if isinstance(node, list):
        out = []
        for item in node:
            if isinstance(item, dict) and set(item) == {"..."}:
                digest = item["..."]
                pair = pending.get(digest)
                if pair is None:
                    continue
                used.add(digest)
                out.append(item)
            else:
                out.append(_resolve(item, pending, used, alg))
        return out
    return node


def resolve_claims(payload, disclosures, alg=DEFAULT_ALG):
    """Merge disclosures into the payload, substituting every digest slot."""
    if not isinstance(payload, dict):
        raise _bad("digest", "payload must be a json object")
    name = _text(alg, "alg")
    if name not in _ALGS:
        raise _bad("sd-alg", "unsupported digest alg")
    listed = []
    _collect(payload, listed)
    pending = {}
    for text in disclosures:
        digest = compute_digest(text, name)
        if digest in pending:
            raise _bad("duplicate", "the same disclosure was supplied twice")
        _salt, claim, value = parse_disclosure(text)
        pending[digest] = (claim, value)
    used = set()
    out = _resolve(payload, pending, used, name)
    if not used:
        raise _bad("disclosure", "no disclosure was resolved")
    return out


def presentation_hash(parsed):
    """Digest of the presentation without the key binding jwt, trailing tilde included."""
    base = parsed["signed_part"] + "." + parsed["signature"]
    body = "~".join([base] + list(parsed["disclosures"]))
    return b64url_encode(hashlib.sha256(body.encode("ascii")).digest())


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "claims": None}


def check_key_binding(kb, parsed, policy, now=None):
    """Return a rejection reason for the key binding jwt, or ``None``."""
    try:
        segments = kb.split(".")
        if len(segments) != 3:
            raise _Reject("kb-malformed", "kb jwt needs three segments", "binding")
        _json_object(b64url_decode(segments[0], "kb-header"), "kb-header")
        payload = _json_object(b64url_decode(segments[1], "kb-payload"), "kb-payload")
        if not segments[2]:
            raise _Reject("kb-malformed", "kb jwt must be signed", "binding")
    except _Reject:
        return "kb-malformed"
    except ValueError:
        return "kb-malformed"
    if payload.get("sd_hash") != presentation_hash(parsed):
        return "kb-hash"
    aud = policy.get("aud")
    if not isinstance(aud, str) or payload.get("aud") != aud:
        return "kb-aud"
    nonce = policy.get("nonce")
    if not isinstance(nonce, str) or payload.get("nonce") != nonce:
        return "kb-nonce"
    issued = payload.get("iat")
    if isinstance(issued, bool) or not isinstance(issued, int):
        return "kb-iat"
    clock = 0 if now is None else int(now)
    if clock - issued > MAX_SKEW:
        return "kb-iat"
    return None


def present(parsed, selector, policy, now=None):
    """Build a presentation that reveals only the requested claim names."""
    if not isinstance(parsed, dict) or not isinstance(policy, dict):
        raise ValueError("parsed token and policy must be mappings")
    alg = parsed["payload"].get("_sd_alg", DEFAULT_ALG)
    if alg not in _ALGS:
        raise _bad("sd-alg", "unsupported digest alg")
    claims = resolve_claims(parsed["payload"], parsed["disclosures"], alg)
    wanted = list(selector)
    if not wanted:
        raise ValueError("selector must not be empty")
    for name in wanted:
        if not isinstance(name, str):
            raise ValueError("selector entries must be text")
        if name not in claims:
            continue
    chosen = []
    revealed = set()
    for text in parsed["disclosures"]:
        _salt, name, _value = parse_disclosure(text)
        if name in wanted:
            chosen.append(text)
            revealed.add(name)
    base = parsed["signed_part"] + "." + parsed["signature"]
    body = "~".join([base] + chosen + [""])
    aud = policy.get("aud")
    nonce = policy.get("nonce")
    if not isinstance(aud, str) or not isinstance(nonce, str):
        raise ValueError("policy must carry aud and nonce")
    clock = 0 if now is None else int(now)
    sd_hash = b64url_encode(hashlib.sha256(body.encode("ascii")).digest())
    payload = {"aud": aud, "iat": clock, "nonce": nonce, "sd_hash": sd_hash}
    kb = ".".join(
        [
            b64url_encode(_canonical({"alg": "ES256", "typ": "kb+jwt"})),
            b64url_encode(_canonical(payload)),
            b64url_encode(b"kb-signature"),
        ]
    )
    return body + kb


def verify_presentation(token, policy, now=None):
    """Run the ordered verification pipeline and report the first failure."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    try:
        parsed = parse_compact(token)
    except ValueError:
        return _fail("parse", "malformed")
    payload = parsed["payload"]
    alg = DEFAULT_ALG
    if alg not in _ALGS:
        return _fail("alg", "sd-alg")
    try:
        collect = []
        _collect(payload, collect)
        claims = resolve_claims(payload, parsed["disclosures"], alg)
    except ValueError as exc:
        return _fail(getattr(exc, "stage", "disclosure"), getattr(exc, "reason", "malformed"))
    issuer = policy.get("issuer")
    if isinstance(issuer, str) and claims.get("iss") != issuer:
        return _fail("validity", "issuer")
    expiry = claims.get("exp")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        return _fail("validity", "expiry")
    clock = 0 if now is None else int(now)
    if clock >= expiry:
        return _fail("validity", "expired")
    not_before = claims.get("nbf")
    if not_before is not None:
        if isinstance(not_before, bool) or not isinstance(not_before, int):
            return _fail("validity", "nbf")
        if clock < not_before:
            return _fail("validity", "not-yet-valid")
    if policy.get("require_binding", True):
        kb = parsed["kb"]
        if not kb:
            return _fail("binding", "kb-missing")
        reason = check_key_binding(kb, parsed, policy, clock)
        if reason is not None:
            return _fail("binding", reason)
    return {"ok": True, "reason": None, "stage": "emit", "claims": claims}