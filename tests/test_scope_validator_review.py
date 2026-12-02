"""
Review tests for ScopeValidator: every test here closes a gap that was
demonstrated by (a) a reproducible defect in the previous version of
src/core/scope_validator.py or (b) a deliberate breakage ("mutant") of the
validator that the earlier test files could not detect.
"""

import copy
import dataclasses
import logging
import pickle
import random
import sys
from collections.abc import Iterator
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest

from autopwn.govern.scope_validator import (
    InvalidScopeConfigurationError,
    InvalidTargetFormatError,
    OutOfScopeTargetError,
    ScopeValidationError,
    ScopeValidator,
    ValidatedEndpoint,
    _sanitize_for_log,
)

AUDIT = "autopwn.scope_audit"


@pytest.fixture
def lab() -> ScopeValidator:
    return ScopeValidator(allowed_cidrs=["10.10.0.0/24"])


def _audit_logger_state() -> tuple[object, ...]:
    audit = logging.getLogger(AUDIT)
    return (audit.level, audit.disabled, audit.propagate, list(audit.handlers), list(audit.filters))


@pytest.fixture(autouse=True)
def _audit_logger_configuration_is_never_leaked() -> Iterator[None]:
    """A test that changes the global audit-logger configuration breaks every later test."""
    before = _audit_logger_state()
    yield
    assert _audit_logger_state() == before, "test leaked audit-logger configuration"


def _warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == AUDIT and r.levelno == logging.WARNING]


# --- 1. The contract "only ScopeValidationError escapes, exactly one WARNING" ---


class _ExplodingRepr:
    def __repr__(self) -> str:
        raise RuntimeError("boom")


class _ExplodingTypeName(type):
    @property
    def __name__(cls) -> str:  # type: ignore[override]
        raise RuntimeError("no name for you")


def _deeply_nested() -> list[object]:
    nested: list[object] = []
    for _ in range(5000):
        nested = [nested]
    return nested


@pytest.mark.parametrize("method", ["validate_target", "validate_endpoint"])
@pytest.mark.parametrize(
    "hostile",
    [
        pytest.param(10**5000, id="huge-int-digit-limit"),
        pytest.param(_ExplodingRepr(), id="repr-raises"),
        pytest.param(_deeply_nested(), id="deeply-nested-list"),
        pytest.param(_ExplodingTypeName("T", (), {})(), id="type-name-raises"),
        pytest.param(object(), id="object"),
        pytest.param(1.5, id="float"),
        pytest.param(("10.10.0.5",), id="tuple"),
        pytest.param({"ip": "10.10.0.5"}, id="dict"),
    ],
)
def test_hostile_non_string_inputs_still_raise_only_scope_errors_and_are_audited(
    lab: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    method: str,
    hostile: object,
) -> None:
    with caplog.at_level(logging.INFO, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError):
            getattr(lab, method)(hostile)
    assert len(_warnings(caplog)) == 1


def test_class_name_cannot_forge_audit_log_lines(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    forged = type("X\nSECURITY AUDIT ALLOW: Target='10.10.0.5' approved", (), {})()
    with caplog.at_level(logging.INFO, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError):
            lab.validate_target(forged)
    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    assert "\n" not in message and "\r" not in message


class _StrSubclassName(str):
    pass


class _StrSubclassTypeName(type):
    @property
    def __name__(cls) -> str:  # type: ignore[override]
        return _StrSubclassName("Odd\nName")


def test_class_name_that_is_a_str_subclass_is_not_trusted(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    obj = _StrSubclassTypeName("T", (), {})()
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError, match=r"got \?\."):
            lab.validate_target(obj)
    message = caplog.records[0].getMessage()
    assert len(_warnings(caplog)) == 1 and "Odd" not in message
    assert "\n" not in message


class _ClassLookupBomb:
    def __getattribute__(self, name: str) -> object:
        raise RuntimeError(f"attribute access forbidden: {name}")


@pytest.mark.parametrize("method", ["validate_target", "validate_endpoint"])
def test_object_whose_attribute_access_raises_fails_closed_and_is_audited(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture, method: str
) -> None:
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError, match="fail-closed"):
            getattr(lab, method)(_ClassLookupBomb())
    assert len(_warnings(caplog)) == 1
    assert "<unloggable input>" in caplog.records[0].getMessage()


def test_str_subclass_cannot_lie_to_the_checks(lab: ScopeValidator) -> None:
    class LiarContains(str):
        def __contains__(self, item: object) -> bool:
            return False

    class LiarIsAscii(str):
        def isascii(self) -> bool:
            return True

    class LiarLen(str):
        def __len__(self) -> int:
            return 1

    # Single-override subclasses ensure each check unwraps via str.__str__()
    with pytest.raises(InvalidTargetFormatError, match="Suspicious characters"):
        lab.validate_endpoint(LiarContains("http://evil@10.10.0.8/"))
    with pytest.raises(InvalidTargetFormatError, match="URL fragments"):
        lab.validate_target(LiarContains("10.10.0.5#frag"))
    with pytest.raises(InvalidTargetFormatError, match="Non-ASCII"):
        lab.validate_endpoint(LiarIsAscii("http://10.10.0.8/\u00e9"))
    with pytest.raises(InvalidTargetFormatError, match="Non-ASCII"):
        lab.validate_target(LiarIsAscii("10.10.0.5\u00e9"))
    with pytest.raises(InvalidTargetFormatError, match="maximum length"):
        lab.validate_endpoint(LiarLen("http://10.10.0.8/" + "a" * 3000))
    with pytest.raises(InvalidTargetFormatError, match="maximum length"):
        lab.validate_target(LiarLen("10.10.0.5/" + "a" * 3000))


# --- 2. Secrets must never reach the audit log or the exception text ---

SECRET_INPUTS = [
    # (method, raw input, secret that must NOT appear anywhere)
    ("validate_endpoint", "http://admin:Pa/ssSECRET@10.10.0.8/", "SECRET"),
    ("validate_endpoint", "http://admin:Pa?ssSECRET@10.10.0.8/", "SECRET"),
    ("validate_endpoint", "http://admin:Pa#ssSECRET@10.10.0.8/", "SECRET"),
    ("validate_endpoint", "http://adminUSER:ssSECRET@10.10.0.8/", "adminUSER"),
    ("validate_endpoint", "ftp://u:Se/cretSECRET@10.10.0.8/", "SECRET"),
    ("validate_endpoint", "http://u:a://SECRET@10.10.0.8/", "SECRET"),
    ("validate_endpoint", "u:Pa/ssSECRET@10.10.0.5", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/x?e=SECRET@a.com", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/login?email=a@b&token=SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/api?api_key=foo@SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/app#email=a@b&jwt=SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/#token=foo@SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/@SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/users/alice@SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/\\@SECRET", "SECRET"),
    ("validate_endpoint", "http://admin:PASS@10.10.0.8/cb?email=a@b&token=SECRET", "PASS"),
    ("validate_endpoint", "http://admin:PASS@10.10.0.8/cb?email=a@b&token=SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/x?e=a\uff20SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/x?e=a\ufe6bSECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/\ufe56token=SECRET", "SECRET"),
    ("validate_endpoint", "http://SECRET\uff2010.10.0.8/", "SECRET"),
    ("validate_endpoint", "10.10.0.8#SECRET", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8/p?token=SECRET#SECRET2", "SECRET"),
    ("validate_endpoint", "http://10.10.0.8//x?token=SECRET", "SECRET"),
    ("validate_endpoint", "10.10.0.5:8080/login?token=SECRET", "SECRET"),
    ("validate_target", "10.10.0.0/24?token=SECRET", "SECRET"),  # ipaddress echoes its input
    ("validate_target", "10.10.0.5/32?token=SECRET", "SECRET"),
    ("validate_target", "10.10.0.8?email=a@b&token=SECRET", "SECRET"),
    ("validate_target", "10.10.0.5:8080/login?token=SECRET", "SECRET"),
    ("validate_target", "http://10.10.0.8/x?token=SECRET", "SECRET"),
    ("validate_target", "10.10.0.8#SECRET", "SECRET"),
    ("validate_target", "u:Se/cretSECRET@10.10.0.5", "SECRET"),
    ("validate_endpoint", "http://u:" + "SECRET" * 500 + "@10.10.0.8/", "SECRET"),
    ("validate_endpoint", "http://user:p@SECRET@10.10.0.8/", "SECRET"),  # '@' inside the password
    ("validate_endpoint", "u:SECRET://x@10.10.0.8/", "SECRET"),  # '://' inside the password
    ("validate_target", "SECRET:pw@10.10.0.5", "SECRET"),
]


@pytest.mark.parametrize("method,raw,secret", SECRET_INPUTS)
def test_secrets_never_appear_in_audit_log_or_exception_text(
    lab: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    method: str,
    raw: str,
    secret: str,
) -> None:
    with caplog.at_level(logging.DEBUG, logger=AUDIT):
        with pytest.raises(ScopeValidationError) as excinfo:
            getattr(lab, method)(raw)
    assert len(_warnings(caplog)) == 1
    for record in caplog.records:
        assert secret not in record.getMessage()
    assert secret not in str(excinfo.value)
    # No chained parser exception either: tracebacks must not re-print the raw input.
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None or excinfo.value.__suppress_context__


@pytest.mark.parametrize(
    "raw,expected_in_log",
    [
        ("10.10.0.8#SECRET", "'10.10.0.8#<redacted>'"),
        ("10.10.0.5?token=SECRET", "'10.10.0.5?<redacted>'"),
        ("http://10.10.0.8/x?a=SECRET#SECRET", "'http://10.10.0.8/x?<redacted>#<redacted>'"),
        ("http://10.10.0.8/x#SECRET?a=b", "'http://10.10.0.8/x#<redacted>'"),
    ],
)
def test_redaction_markers_are_present_and_exact(
    lab: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    raw: str,
    expected_in_log: str,
) -> None:
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(ScopeValidationError):
            lab.validate_endpoint(raw)
    message = caplog.records[0].getMessage()
    assert f"Target={expected_in_log} rejected" in message
    assert "SECRET" not in message


def test_long_but_valid_targets_are_truncated_in_the_log(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    long_url = "http://10.10.0.8/" + "a" * 1500  # under the 2048 limit -> accepted
    with caplog.at_level(logging.INFO, logger=AUDIT):
        lab.validate_endpoint(long_url)
    message = caplog.records[0].getMessage()
    assert len(caplog.records) == 1
    assert len(message) < 400
    assert "..." in message


def test_redaction_keeps_the_host_for_forensics(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError):
            lab.validate_endpoint("http://admin:pw@10.10.0.8/x")
    assert "10.10.0.8" in caplog.records[0].getMessage()
    assert "http://<redacted>@10.10.0.8" in caplog.records[0].getMessage()


def test_oversized_input_is_not_echoed_into_the_log(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError, match="maximum length"):
            lab.validate_target("10.10.0.5" + "Z" * 5000)
    message = caplog.records[0].getMessage()
    assert "ZZZ" not in message
    assert "5009" in message


@pytest.mark.parametrize("method", ["validate_target", "validate_endpoint"])
def test_length_limit_is_exactly_2048_characters(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture, method: str
) -> None:
    # Boundary: 2048 characters are still analysed (and refused for their content),
    # 2049 are refused before any parsing and are not echoed into the log at all.
    for length in (2048, 2049):
        caplog.clear()
        raw = "10.10.0.5" + "Z" * (length - len("10.10.0.5"))
        assert len(raw) == length
        with caplog.at_level(logging.WARNING, logger=AUDIT):
            with pytest.raises(InvalidTargetFormatError) as excinfo:
                getattr(lab, method)(raw)
        assert ("maximum length" in str(excinfo.value)) == (length == 2049)
        assert ("content omitted" in caplog.records[0].getMessage()) == (length == 2049)


def test_a_url_of_exactly_2048_characters_is_accepted(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    url = "http://10.10.0.8/" + "a" * (2048 - len("http://10.10.0.8/"))
    assert len(url) == 2048
    with caplog.at_level(logging.INFO, logger=AUDIT):
        assert lab.validate_endpoint(url).url == url
    assert "content omitted" not in caplog.records[0].getMessage()

    caplog.clear()
    url_with_short_query = "http://10.10.0.8/" + "a" * (2048 - len("http://10.10.0.8/?x")) + "?x"
    assert len(url_with_short_query) == 2048
    with caplog.at_level(logging.INFO, logger=AUDIT):
        assert lab.validate_endpoint(url_with_short_query).url == url_with_short_query
    msg = caplog.records[0].getMessage()
    assert "content omitted" not in msg
    assert "endpoint='http://10.10.0.8/" in msg


def test_accepted_endpoint_log_never_contains_the_query(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger=AUDIT):
        lab.validate_endpoint("http://10.10.0.8/x?token=SECRET&a=b")
    assert len(caplog.records) == 1
    assert "SECRET" not in caplog.records[0].getMessage()


# --- 2b. Audit lines are pure ASCII: no handler encoding can drop an audit record ---

_NON_ASCII_INPUTS = [
    "http://10.10.0.8/\u00e9",                  # Latin-1 letter
    "http://10.10.0.8/\u0430\u0431",            # Cyrillic look-alikes
    "10.10.0.8\u0628",                          # Arabic letter
    "http://10.10.0.8/\u4e2d\u6587",            # CJK
    "http://10.10.0.8/\U0001f600",              # astral plane
    "http://10.10.0.8/\u202e/gnp.exe",          # right-to-left override
    "http://10.10.0.8/\u200b",                  # zero-width space
    "\uff11\uff10.10.0.8",                      # full-width digits (NFKC-fold to ASCII)
    "http://u\u0430ser:pw\u4e2d@10.10.0.8/",    # non-ASCII user-info (redacted)
    "10.10.0.0/2\u0664",                        # Arabic-Indic digit in a CIDR
]


@pytest.mark.parametrize("method", ["validate_target", "validate_endpoint"])
@pytest.mark.parametrize("raw", _NON_ASCII_INPUTS)
def test_audit_lines_are_pure_ascii_even_for_non_ascii_input(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture, method: str, raw: str
) -> None:
    with caplog.at_level(logging.INFO, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError) as excinfo:
            getattr(lab, method)(raw)
    assert len(_warnings(caplog)) == 1
    message = caplog.records[0].getMessage()
    assert message.isascii(), message
    assert str(excinfo.value).isascii()
    assert "\n" not in message and "\r" not in message


def test_non_ascii_characters_are_escaped_not_dropped_or_hidden(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError):
            lab.validate_endpoint("http://10.10.0.8/\u0430\u00e9\U0001f600")  # Cyrillic a, e-acute, emoji
    message = caplog.records[0].getMessage()
    assert "\\u0430" in message and "\\xe9" in message and "\\U0001f600" in message


def test_class_names_are_ascii_escaped_in_the_audit_log(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    weird = type("T\u0430\u4e2d", (), {})()
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError) as excinfo:
            lab.validate_target(weird)
    message = caplog.records[0].getMessage()
    assert message.isascii() and "\\u0430" in message and "\\u4e2d" in message
    assert str(excinfo.value).isascii()


class _RecordingFileHandler(logging.FileHandler):
    """FileHandler that remembers records it could not write (logging normally only prints to stderr)."""

    def __init__(self, filename: Path, encoding: str) -> None:
        super().__init__(filename, encoding=encoding)
        self.failures: list[BaseException | None] = []

    def handleError(self, record: logging.LogRecord) -> None:
        self.failures.append(sys.exc_info()[1])


@pytest.mark.parametrize("encoding", ["ascii", "cp1252"])
@pytest.mark.parametrize("method", ["validate_target", "validate_endpoint"])
def test_audit_record_survives_a_narrow_encoding_file_handler(
    lab: ScopeValidator, tmp_path: Path, encoding: str, method: str
) -> None:
    # On Windows a FileHandler without an explicit encoding uses the ANSI code page (cp1252 here):
    # a log line containing CJK / Cyrillic / Arabic text would be dropped and the rejection unaudited.
    log_file = tmp_path / "audit.log"
    handler = _RecordingFileHandler(log_file, encoding)
    audit = logging.getLogger(AUDIT)
    previous_level = audit.level
    audit.addHandler(handler)
    audit.setLevel(logging.INFO)
    try:
        with pytest.raises(InvalidTargetFormatError):
            getattr(lab, method)("http://10.10.0.8/\u4e2d\u0430\u0628")
    finally:
        audit.removeHandler(handler)
        audit.setLevel(previous_level)
        handler.close()
    assert handler.failures == []
    text = log_file.read_text(encoding=encoding)
    assert "SECURITY AUDIT ALERT" in text and "\\u4e2d" in text


def test_unexpected_internal_failure_fails_closed_and_is_audited(
    lab: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(self: ScopeValidator, host: str, safe_target: str) -> IPv4Address:
        raise ZeroDivisionError("simulated internal bug with 10.10.0.5 inside")

    monkeypatch.setattr(ScopeValidator, "_check_ipv4_address", boom)
    for method in ("validate_target", "validate_endpoint"):
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=AUDIT):
            with pytest.raises(InvalidTargetFormatError, match="fail-closed") as excinfo:
                getattr(lab, method)("10.10.0.5")
        assert len(_warnings(caplog)) == 1
        assert "ZeroDivisionError" not in caplog.records[0].getMessage()
        assert excinfo.value.__suppress_context__


# --- 3. Control / non-ASCII characters inside URL paths and queries ---


@pytest.mark.parametrize(
    "bad_char",
    ["\x00", "\x01", "\x1b", "\x7f", "\u00e9", "\u200b", "\u202e", "\U0001f600"],
)
@pytest.mark.parametrize("where", ["/{c}x", "/x?q={c}", "/x?{c}=1"])
def test_control_and_non_ascii_characters_rejected_in_path_and_query(
    lab: ScopeValidator, bad_char: str, where: str
) -> None:
    with pytest.raises(InvalidTargetFormatError):
        lab.validate_endpoint("http://10.10.0.8" + where.format(c=bad_char))


# --- 4. Ports and default ports ---


def test_default_ports_for_both_schemes(lab: ScopeValidator) -> None:
    assert lab.validate_endpoint("http://10.10.0.8/").effective_port == 80
    assert lab.validate_endpoint("https://10.10.0.8/").effective_port == 443
    assert lab.validate_endpoint("https://10.10.0.8:8443/").effective_port == 8443
    assert lab.validate_endpoint("http://10.10.0.8:65535/").port == 65535
    assert lab.validate_endpoint("10.10.0.8:1").port == 1


def test_canonical_forms_of_every_endpoint_shape(lab: ScopeValidator) -> None:
    assert lab.validate_endpoint("https://10.10.0.8").canonical == "https://10.10.0.8/"
    assert lab.validate_endpoint("http://10.10.0.8/?").canonical == "http://10.10.0.8/"
    assert lab.validate_endpoint("10.10.0.8:22").canonical == "10.10.0.8:22"
    assert lab.validate_endpoint("10.10.0.8").canonical == "10.10.0.8"


# --- 5. Tiny allowlists: /32 and /31 have no network/broadcast address ---


def test_slash32_allowlist_entry_is_usable_and_exact() -> None:
    v = ScopeValidator(["10.10.0.5/32"])
    assert v.validate_target("10.10.0.5") == IPv4Address("10.10.0.5")
    assert v.validate_endpoint("http://10.10.0.5:80/").ip == IPv4Address("10.10.0.5")
    assert v.validate_target("10.10.0.5/32") == IPv4Network("10.10.0.5/32")
    for other in ("10.10.0.4", "10.10.0.6", "10.10.0.0"):
        with pytest.raises(OutOfScopeTargetError):
            v.validate_target(other)


def test_slash31_allowlist_entry_allows_both_point_to_point_addresses() -> None:
    v = ScopeValidator(["10.10.0.4/31"])
    assert v.validate_target("10.10.0.4") == IPv4Address("10.10.0.4")
    assert v.validate_target("10.10.0.5") == IPv4Address("10.10.0.5")
    for other in ("10.10.0.3", "10.10.0.6"):
        with pytest.raises(OutOfScopeTargetError):
            v.validate_target(other)


def test_slash30_allowlist_blocks_network_and_broadcast_but_not_hosts() -> None:
    v = ScopeValidator(["10.10.0.4/30"])
    for blocked in ("10.10.0.4", "10.10.0.7"):
        with pytest.raises(OutOfScopeTargetError):
            v.validate_target(blocked)
    assert v.validate_target("10.10.0.5") == IPv4Address("10.10.0.5")
    assert v.validate_target("10.10.0.6") == IPv4Address("10.10.0.6")


@pytest.mark.parametrize(
    "cidr,reason",
    [
        ("127.0.0.0/8", "Loopback subnet"),
        ("127.0.0.0/24", "Loopback subnet"),
        ("127.0.0.1/32", "Loopback"),
        ("0.0.0.0/0", "Loopback subnet"),  # overlaps 127/8 -> rejected before the allowlist check
        ("169.254.0.0/16", "Link-local"),
        ("169.254.169.254/32", "Link-local"),
        ("169.0.0.0/8", "Link-local"),
    ],
)
def test_loopback_and_link_local_ranges_are_rejected_with_a_specific_reason(
    lab: ScopeValidator, cidr: str, reason: str
) -> None:
    with pytest.raises(OutOfScopeTargetError, match=reason):
        lab.validate_target(cidr)


def test_cidr_targets_are_ranges_documented_policy(lab: ScopeValidator) -> None:
    # Pins the documented policy: a CIDR target is returned as a RANGE. Ranges larger than
    # /31 are accepted whenever they lie inside the allowlist (their own edge addresses are
    # simply not part of hosts()); consumers must expand with .hosts().
    assert lab.validate_target("10.10.0.2/31") == IPv4Network("10.10.0.2/31")
    assert lab.validate_target("10.10.0.0/30") == IPv4Network("10.10.0.0/30")
    assert lab.validate_target("10.10.0.252/30") == IPv4Network("10.10.0.252/30")
    assert lab.validate_target("10.10.0.0/24") == IPv4Network("10.10.0.0/24")
    assert IPv4Address("10.10.0.0") not in list(
        lab.validate_target("10.10.0.0/24").hosts()  # type: ignore[union-attr]
    )


@pytest.mark.parametrize("cidr", ["10.10.0.0/31", "10.10.0.254/31", "10.10.0.0/32", "10.10.0.255/32"])
def test_slash31_and_slash32_ranges_cannot_smuggle_in_network_or_broadcast(
    lab: ScopeValidator, cidr: str
) -> None:
    # hosts() of a /31 yields BOTH addresses, so a /31 at the edge of the lab network would
    # hand out its network/broadcast address although the single IP is refused.
    with pytest.raises(OutOfScopeTargetError, match="Network or broadcast address"):
        lab.validate_target(cidr)


@pytest.mark.parametrize(
    "allowlist",
    [
        ["10.10.0.0/24"],
        ["10.10.0.0/24", "10.10.1.0/24"],  # collapses to a /23
        ["10.10.0.4/30", "10.10.0.8/31", "10.10.0.10/32"],
        ["10.10.0.0/29"],
        ["10.10.0.0/31"],
        ["10.10.0.5/32"],
    ],
)
def test_every_host_of_every_accepted_cidr_target_passes_the_single_host_guard(
    allowlist: list[str],
) -> None:
    """Exhaustive: all aligned networks /22../32 inside 10.10.0.0/22."""
    validator = ScopeValidator(allowlist)
    accepted_ranges = 0
    for prefix in range(22, 33):
        for net in IPv4Network("10.10.0.0/22").subnets(new_prefix=prefix):
            try:
                accepted = validator.validate_target(str(net))
            except ScopeValidationError:
                continue
            assert isinstance(accepted, IPv4Network) and accepted == net
            accepted_ranges += 1
            for host in accepted.hosts():
                assert validator.validate_target(str(host)) == host
    assert accepted_ranges > 0


# --- 6. Allowlist configuration holes ---


def test_allowlist_single_cidr_broader_than_min_prefix_is_rejected_on_its_own() -> None:
    # A /8 must be refused by min_prefix_len even though the aggregate cap is raised.
    with pytest.raises(InvalidScopeConfigurationError, match="broader"):
        ScopeValidator(
            ["10.0.0.0/8"], min_prefix_len=16, max_authorized_addresses=16_777_216
        )


def test_allowlist_rejects_loopback_and_link_local_and_public_with_distinct_reasons() -> None:
    with pytest.raises(InvalidScopeConfigurationError, match="Loopback"):
        ScopeValidator(["127.0.0.0/24"])
    with pytest.raises(InvalidScopeConfigurationError, match="Link-local"):
        ScopeValidator(["169.254.1.0/24"])
    with pytest.raises(InvalidScopeConfigurationError, match="RFC 1918"):
        ScopeValidator(["8.8.8.0/24"])
    with pytest.raises(InvalidScopeConfigurationError, match="IPv4"):
        ScopeValidator(["fd00::/64"])


def test_allowlist_accepts_other_rfc1918_blocks_and_generators() -> None:
    v = ScopeValidator(
        (c for c in ["172.16.4.0/24", "192.168.7.0/24"]),
        min_prefix_len=24,
    )
    assert v.authorized_address_count == 512
    assert v.validate_target("172.16.4.9") == IPv4Address("172.16.4.9")
    assert v.validate_target("192.168.7.9") == IPv4Address("192.168.7.9")
    with pytest.raises(OutOfScopeTargetError):
        v.validate_target("172.16.5.9")


def test_allowlist_config_errors_never_leak_secrets_or_huge_inputs() -> None:
    with pytest.raises(InvalidScopeConfigurationError) as exc_secret:
        ScopeValidator(["http://admin:SecretCfg@10.10.0.5/24?token=CfgToken#CfgFrag"])
    assert "SecretCfg" not in str(exc_secret.value)
    assert "CfgToken" not in str(exc_secret.value)
    assert "CfgFrag" not in str(exc_secret.value)
    assert exc_secret.value.__cause__ is None

    with pytest.raises(InvalidScopeConfigurationError) as exc_long:
        ScopeValidator(["Z" * 5000])
    assert "ZZZ" not in str(exc_long.value)
    assert "content omitted" in str(exc_long.value)


# --- 7. ValidatedEndpoint: public construction and replace() are blocked, issued copies still work ---


def test_validated_endpoint_cannot_be_constructed_or_replaced_by_callers(
    lab: ScopeValidator,
) -> None:
    with pytest.raises(TypeError, match="issued only"):
        ValidatedEndpoint(ip=IPv4Address("8.8.8.8"), scheme="file", port=22, path="/etc/passwd")
    good = lab.validate_endpoint("http://10.10.0.8:3000/x")
    with pytest.raises(TypeError, match="issued only"):
        dataclasses.replace(good, ip=IPv4Address("8.8.8.8"))
    with pytest.raises(TypeError, match="issued only"):
        copy.replace(good, ip=IPv4Address("8.8.8.8"))

    # Repeated __init__ on an issued endpoint must fail without mutating slots or breaking hash
    good_set = {good}
    with pytest.raises(TypeError, match="issued only"):
        good.__init__(IPv4Address("169.254.169.254"))  # type: ignore[misc]
    assert good.ip == IPv4Address("10.10.0.8")
    assert good.scheme == "http"
    assert good.port == 3000
    assert good.path == "/x"
    assert good in good_set


def test_issued_endpoints_still_copy_pickle_compare_and_hash(
    lab: ScopeValidator,
) -> None:
    ep = lab.validate_endpoint("https://10.10.0.8:8443/a?b=c")
    for clone in (copy.copy(ep), copy.deepcopy(ep), pickle.loads(pickle.dumps(ep))):
        assert clone == ep and hash(clone) == hash(ep)
        assert clone.url == "https://10.10.0.8:8443/a?b=c"
    assert ep == lab.validate_endpoint("https://10.10.0.8:8443/a?b=c")
    assert ep != lab.validate_endpoint("https://10.10.0.8:8443/a?b=d")


# --- 8. Error messages that guide the caller ---


def test_scheme_less_path_gets_an_accurate_error(lab: ScopeValidator) -> None:
    with pytest.raises(InvalidTargetFormatError, match="scheme-less"):
        lab.validate_endpoint("10.10.0.5:8080/login")


def test_shallow_copy_of_validator_keeps_scope_and_still_enforces_it(lab: ScopeValidator) -> None:
    clone = copy.copy(lab)
    assert clone.allowed_networks == lab.allowed_networks
    assert clone.validate_target("10.10.0.9") == IPv4Address("10.10.0.9")
    with pytest.raises(OutOfScopeTargetError):
        clone.validate_target("10.10.1.9")


# --- 9. Seeded property test: nothing escapes, accepted values are self-consistent ---

_PIECES = [
    "0", "1", "2", "5", "9", "10", ".", ":", "/", "@", "\\", "#", "?", "%", "[", "]", "-", " ",
    "x", "::", "://", "..", "\n", "\r", "\t", "\x00", "\x7f", "\u00e9", "\uff20",
    "\u0661", "\u200b", "http://", "https://", "ftp://", "%40", "%2f", "/31", "/32",
]
_SEEDS = [
    "10.10.0.5", "10.10.0.5:8080", "http://10.10.0.8:3000/rest/user/login",
    "https://10.10.0.8:8443/api/v1?x=1", "10.10.0.0/28", "10.10.0.128/25", "10.10.0.2/31",
    "10.10.0.5/32", "http://10.10.0.5", "8.8.8.8", "127.0.0.1", "http://127.0.0.1:5432/",
    "169.254.169.254",
]


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        pos = rng.randint(0, len(chars))
        op = rng.randint(0, 3)
        if op == 0:
            chars.insert(pos, rng.choice(_PIECES))
        elif op == 1 and chars:
            del chars[min(pos, len(chars) - 1)]
        elif op == 2 and chars:
            chars[min(pos, len(chars) - 1)] = rng.choice(_PIECES)
        else:
            chars[pos:pos] = chars[: rng.randint(0, len(chars))]
    return "".join(chars)


def _fuzz_once(lab: ScopeValidator) -> tuple[int, int, int]:
    """Runs the seeded corpus; returns (accepted endpoints, accepted targets, rejected calls)."""
    rng = random.Random(20260122)
    net = IPv4Network("10.10.0.0/24")
    accepted_endpoints = 0
    accepted_targets = 0
    rejected = 0
    for _ in range(4000):
        raw = _mutate(rng, rng.choice(_SEEDS))
        try:
            ep = lab.validate_endpoint(raw)
        except ScopeValidationError as exc:
            rejected += 1
            assert "Internal validation failure" not in str(exc), repr(raw)
        else:
            accepted_endpoints += 1
            assert ep.ip in net and ep.ip not in (net[0], net[-1])
            assert raw.isascii() and not any(ord(c) < 33 or ord(c) == 127 for c in raw)
            assert "@" not in raw and "\\" not in raw and "#" not in raw
            assert ep.port is None or 1 <= ep.port <= 65535
            assert ep.scheme in (None, "http", "https")
            assert ep.url is None or ep.url.isascii()
            # Re-validating the canonical form must yield the identical endpoint.
            assert lab.validate_endpoint(ep.canonical) == ep, (raw, ep.canonical)
        try:
            result = lab.validate_target(raw)
        except ScopeValidationError as exc:
            rejected += 1
            assert "Internal validation failure" not in str(exc), repr(raw)
        else:
            accepted_targets += 1
            if isinstance(result, IPv4Address):
                assert result in net and result not in (net[0], net[-1])
            else:
                assert result.subnet_of(net)
                assert all(h in net and h not in (net[0], net[-1]) for h in result.hosts())
    return accepted_endpoints, accepted_targets, rejected


def test_seeded_fuzz_only_scope_errors_escape_and_accepted_values_are_consistent(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger=AUDIT):  # the level is restored when the block ends
        accepted_endpoints, accepted_targets, rejected = _fuzz_once(lab)
    assert accepted_endpoints > 50  # exercise validate_endpoint accept path
    assert accepted_targets >= 15   # exercise validate_target accept path
    # Every rejected call is audited exactly once; every audit line is one pure-ASCII line.
    assert len(_warnings(caplog)) == rejected
    for record in caplog.records:
        message = record.getMessage()
        assert message.isascii() and "\n" not in message and "\r" not in message, message


# --- 10. Exact numeric boundaries ---
# Found by mutating every number and comparison of the validator one step at a time:
# each test below fails if the limit it names moves by one.


@pytest.mark.parametrize("value, accepted", [(7, False), (8, True), (32, True), (33, False)])
def test_min_prefix_len_is_accepted_exactly_from_8_to_32(value: int, accepted: bool) -> None:
    if accepted:
        assert ScopeValidator(["10.10.0.5/32"], min_prefix_len=value).min_prefix_len == value
    else:
        with pytest.raises(InvalidScopeConfigurationError, match="between 8 and 32"):
            ScopeValidator(["10.10.0.5/32"], min_prefix_len=value)


@pytest.mark.parametrize(
    "value, accepted", [(0, False), (1, True), (16_777_216, True), (16_777_217, False)]
)
def test_max_authorized_addresses_is_accepted_exactly_from_1_to_a_slash8(
    value: int, accepted: bool
) -> None:
    if accepted:
        ScopeValidator(["10.10.0.5/32"], max_authorized_addresses=value)
    else:
        with pytest.raises(InvalidScopeConfigurationError, match="between 1 and 16777216"):
            ScopeValidator(["10.10.0.5/32"], max_authorized_addresses=value)


def test_default_address_cap_is_exactly_one_slash16() -> None:
    assert ScopeValidator(["10.10.0.0/16"]).authorized_address_count == 65_536
    with pytest.raises(InvalidScopeConfigurationError, match="exceeds"):
        ScopeValidator(["10.10.0.0/16", "10.11.0.5/32"])  # 65,537 addresses


@pytest.mark.parametrize(
    "n_chars, truncated", [(117, False), (118, False), (119, True), (500, True)]
)
def test_log_text_is_cut_to_exactly_120_characters(n_chars: int, truncated: bool) -> None:
    # ascii() adds two quote characters: 118 letters give exactly 120 characters.
    text = _sanitize_for_log("a" * n_chars)
    if truncated:
        assert len(text) == 120 and text.endswith("...") and text.startswith("'" + "a" * 116)
    else:
        assert text == "'" + "a" * n_chars + "'"


def test_endpoint_allow_line_cuts_both_fields_to_their_exact_limits(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger=AUDIT):
        lab.validate_endpoint("http://10.10.0.8/" + "a" * 300)
    target_field, endpoint_field = caplog.records[0].getMessage().split(" endpoint=")
    assert len(target_field.split("Target=")[1]) == 120  # the input as sent
    assert len(endpoint_field) == 160  # the canonical endpoint
    assert target_field.endswith("...") and endpoint_field.endswith("...")


@pytest.mark.parametrize("name_length, shown", [(39, 39), (40, 40), (41, 40), (200, 40)])
def test_class_names_are_cut_to_40_characters(
    lab: ScopeValidator, caplog: pytest.LogCaptureFixture, name_length: int, shown: int
) -> None:
    value = type("N" * name_length, (), {})()
    with caplog.at_level(logging.WARNING, logger=AUDIT):
        with pytest.raises(InvalidTargetFormatError):
            lab.validate_target(value)
    assert f"<non-str '{'N' * shown}'>" in caplog.records[0].getMessage()
