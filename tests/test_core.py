import hashlib
import hmac
import json
import time
import pytest

from jwt_audit.core import (
    analyze_token,
    b64url_encode,
    crack_hmac_secret,
    decode_jwt,
    forge_none_token,
)


def make_hs256_token(header: dict, payload: dict, secret: str) -> str:
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64url_encode(sig)}"


def test_decode_jwt_and_bearer_prefix():
    tok = make_hs256_token({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "secret")
    d1 = decode_jwt(tok)
    d2 = decode_jwt(f"Bearer {tok}")
    assert d1["header"] == {"alg": "HS256", "typ": "JWT"}
    assert d2["payload"] == {"sub": "1"}


def test_decode_jwt_invalid_format():
    with pytest.raises(ValueError, match="expected 3 dot-separated parts"):
        decode_jwt("not.a.valid.jwt")


def test_analyze_detects_alg_none_and_sensitive_keys():
    tok = make_hs256_token(
        {"alg": "none", "kid": "../../etc/passwd"},
        {"sub": "1", "password": "hunter2"},
        "",
    )
    findings = analyze_token(decode_jwt(tok))
    checks = {f["check"]: f["severity"] for f in findings}
    assert checks["alg:none"] == "CRITICAL"
    assert checks["header:kid"] == "MEDIUM"
    assert checks["payload:password"] == "HIGH"
    assert checks["claim:exp"] == "MEDIUM"


def test_analyze_expired_token():
    tok = make_hs256_token(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "1", "exp": int(time.time()) - 60, "iat": int(time.time()) - 120},
        "s",
    )
    findings = analyze_token(decode_jwt(tok))
    assert any(f["check"] == "claim:exp" and f["severity"] == "LOW" for f in findings)


def test_forge_none_token():
    tok = make_hs256_token({"alg": "HS256", "typ": "JWT"}, {"role": "user"}, "secret")
    forged = forge_none_token(decode_jwt(tok))
    assert forged.endswith(".")
    decoded_forged = decode_jwt(forged)
    assert decoded_forged["header"]["alg"] == "none"
    assert decoded_forged["payload"] == {"role": "user"}


def test_crack_hmac_secret(tmp_path):
    tok = make_hs256_token({"alg": "HS256", "typ": "JWT"}, {"sub": "42"}, "qwerty123")
    wl = tmp_path / "words.txt"
    wl.write_text("password\nadmin\nqwerty123\nsecret\n", encoding="utf-8")
    assert crack_hmac_secret(decode_jwt(tok), str(wl)) == "qwerty123"


def test_format_markdown():
    from jwt_audit.cli import format_markdown

    tok = make_hs256_token({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "secret")
    decoded = decode_jwt(tok)
    findings = analyze_token(decoded)
    md = format_markdown(decoded, findings)
    assert "# JWT Audit Report" in md
    assert "| Severity | Check | Detail |" in md
    assert "`claim:exp`" in md
