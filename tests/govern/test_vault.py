"""The vault and redaction (data governance): secrets become placeholders before
anything reaches a model, and are resolved only at the point of use."""
from __future__ import annotations

from autopwn.govern import PLACEHOLDER_RE, Redactor, Vault
from autopwn.recon.browser import ingest_cookies

FAKE_GOOGLE_KEY = "AIza" + "SyA" + "1234567890" * 3 + "1Z"     # shaped like a key, not one

def test_vault_tokenize_idempotent_and_resolve():
    v = Vault.open()
    p1 = v.tokenize("supersecret", kind="cookie", hint="sess")
    p2 = v.tokenize("supersecret", kind="cookie")
    assert p1 == p2                               # same value → same placeholder
    assert PLACEHOLDER_RE.fullmatch(p1)
    assert v.resolve(p1) == "supersecret"         # local resolve returns the real value
    assert "supersecret" not in p1

def test_vault_redact_and_inject_roundtrip():
    v = Vault.open()
    ph = v.tokenize("TOPSECRET-TOKEN")
    text = "the auth token is TOPSECRET-TOKEN, use it"
    redacted = v.redact(text)
    assert "TOPSECRET-TOKEN" not in redacted
    assert ph in redacted
    # inject reverses it for LOCAL execution
    assert v.inject(redacted) == text

def test_vault_inject_args_deep():
    v = Vault.open()
    ph = v.tokenize("cookieval")
    args = {"headers": {"Cookie": f"session={ph}"}, "list": [ph, "plain"]}
    out = v.inject_args(args)
    assert out["headers"]["Cookie"] == "session=cookieval"
    assert out["list"][0] == "cookieval"

def test_vault_encrypted_at_rest():
    v = Vault.open()
    v.tokenize("secret-value-123")
    # the stored blob must not contain the plaintext
    entry = next(iter(v._entries.values()))
    assert b"secret-value-123" not in entry.blob

def test_redactor_patterns_tokenize_into_vault():
    v = Vault.open()
    r = Redactor(v)
    text = ("GET / HTTP/1.1\n"
            "Authorization: Bearer eyJhbGciOi.AAAAAAAA.BBBBBBBB\n"
            "Set-Cookie: session=abcdef123456; Path=/\n"
            "api_key=SECRETKEY123456\n")
    scrubbed = r.scrub(text)
    assert "eyJhbGciOi.AAAAAAAA.BBBBBBBB" not in scrubbed
    assert "abcdef123456" not in scrubbed
    assert "SECRETKEY123456" not in scrubbed
    assert len(v) >= 3                            # secrets captured into the vault
    # and they can be re-injected locally
    assert "SECRETKEY123456" in v.inject(scrubbed)


def test_cookie_becomes_placeholder_value_stays_local():
    v = Vault.open()
    raw_cookies = [{"name": "session", "value": "REAL-SESSION-VALUE", "domain": "app.lab"}]
    safe = ingest_cookies(raw_cookies, vault=v)
    # what the agent sees:
    assert safe[0]["value"] != "REAL-SESSION-VALUE"
    assert PLACEHOLDER_RE.fullmatch(safe[0]["value"])
    assert safe[0]["name"] == "session"
    # the real value is only recoverable locally via the vault
    assert v.resolve(safe[0]["value"]) == "REAL-SESSION-VALUE"
