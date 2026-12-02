"""Core unit tests covering every documented public API contract of ScopeValidator."""

from ipaddress import IPv4Address, IPv4Network
import logging
import pytest

from autopwn.govern.scope_validator import (
    InvalidScopeConfigurationError,
    InvalidTargetFormatError,
    OutOfScopeTargetError,
    ScopeValidationError,
    ScopeValidator,
    ValidatedEndpoint,
)


@pytest.fixture
def strict_lab_validator() -> ScopeValidator:
    """Lab-only validator restricted strictly to 10.10.0.0/24."""
    return ScopeValidator(allowed_cidrs=["10.10.0.0/24"])


# --- 1. Constructor, Properties & Exception Hierarchy ---


def test_requires_explicit_allowlist_argument() -> None:
    with pytest.raises(TypeError):
        ScopeValidator()  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "bad_allowlist",
    [
        [],
        "10.10.0.0/24",
        b"10.10.0.0/24",
        None,
        12345,
        [123],
        [None],
    ],
)
def test_rejects_empty_string_non_iterable_and_bad_entry_types(
    bad_allowlist: object,
) -> None:
    with pytest.raises(InvalidScopeConfigurationError):
        ScopeValidator(allowed_cidrs=bad_allowlist)  # type: ignore[arg-type]


def test_rejects_loopback_and_mixed_ipv4_ipv6_in_allowlist_config() -> None:
    with pytest.raises(InvalidScopeConfigurationError):
        ScopeValidator(allowed_cidrs=["127.0.0.0/8"])
    with pytest.raises(InvalidScopeConfigurationError):
        ScopeValidator(allowed_cidrs=["10.10.0.0/24", "fd00::/64"])


def test_exception_hierarchy_separates_config_and_runtime_errors() -> None:
    assert issubclass(InvalidScopeConfigurationError, ValueError)
    assert not issubclass(InvalidScopeConfigurationError, ScopeValidationError)
    assert issubclass(InvalidTargetFormatError, ScopeValidationError)
    assert issubclass(OutOfScopeTargetError, ScopeValidationError)


def test_public_read_only_properties(strict_lab_validator: ScopeValidator) -> None:
    assert strict_lab_validator.allowed_networks == (IPv4Network("10.10.0.0/24"),)
    assert strict_lab_validator.min_prefix_len == 16
    assert strict_lab_validator.authorized_address_count == 256


# --- 2. Network-Layer Targets (validate_target) ---


def test_allows_valid_lab_ip_and_returns_canonical_ipv4(
    strict_lab_validator: ScopeValidator,
) -> None:
    result = strict_lab_validator.validate_target("10.10.0.15")
    assert result == IPv4Address("10.10.0.15")
    assert str(result) == "10.10.0.15"


def test_allows_valid_sub_cidr_and_slash32_host(
    strict_lab_validator: ScopeValidator,
) -> None:
    assert strict_lab_validator.validate_target("10.10.0.0/28") == IPv4Network(
        "10.10.0.0/28"
    )
    assert strict_lab_validator.validate_target("10.10.0.15/32") == IPv4Network(
        "10.10.0.15/32"
    )


# --- 3. Service & Web Endpoints (validate_endpoint) & Canonical Forms ---


def test_allows_valid_web_url_with_port_path_and_query(
    strict_lab_validator: ScopeValidator,
) -> None:
    ep = strict_lab_validator.validate_endpoint(
        "http://10.10.0.8:3000/rest/user/login?next=home", require_http=True
    )
    assert isinstance(ep, ValidatedEndpoint)
    assert ep.ip == IPv4Address("10.10.0.8")
    assert ep.scheme == "http"
    assert ep.port == 3000
    assert ep.effective_port == 3000
    assert ep.path == "/rest/user/login"
    assert ep.query == "next=home"
    assert ep.url == "http://10.10.0.8:3000/rest/user/login?next=home"
    assert ep.canonical == ep.url
    assert ep.log_safe_canonical == "http://10.10.0.8:3000/rest/user/login?<redacted>"


def test_normalizes_empty_http_path_to_canonical_root_slash(
    strict_lab_validator: ScopeValidator,
) -> None:
    ep = strict_lab_validator.validate_endpoint("http://10.10.0.8", require_http=True)
    assert ep.path == "/"
    assert ep.effective_port == 80
    assert ep.url == "http://10.10.0.8/"
    assert ep.canonical == "http://10.10.0.8/"


def test_allows_valid_ip_with_port_and_bare_ip(
    strict_lab_validator: ScopeValidator,
) -> None:
    ep_port = strict_lab_validator.validate_endpoint("10.10.0.5:8080")
    assert ep_port.ip == IPv4Address("10.10.0.5")
    assert ep_port.scheme is None
    assert ep_port.port == 8080
    assert ep_port.effective_port == 8080
    assert ep_port.url is None
    assert ep_port.canonical == "10.10.0.5:8080"

    ep_bare = strict_lab_validator.validate_endpoint("10.10.0.5")
    assert ep_bare.ip == IPv4Address("10.10.0.5")
    assert ep_bare.port is None
    assert ep_bare.effective_port is None
    assert ep_bare.url is None
    assert ep_bare.canonical == "10.10.0.5"


# --- 4. Out-of-Scope & Forbidden IP/Subnet Blocking ---


@pytest.mark.parametrize(
    "blocked_target",
    [
        "8.8.8.8",          # Public DNS
        "1.1.1.1",          # Public DNS
        "192.168.1.1",      # Typical home router (outside 10.10.0.0/24)
        "192.168.1.50",     # Unapproved private subnet
        "127.0.0.1",        # Loopback
        "10.10.0.0/16",     # Broad supernet bypass
        "169.254.169.254",  # Cloud metadata service
    ],
)
def test_blocks_out_of_scope_and_forbidden_targets(
    strict_lab_validator: ScopeValidator, blocked_target: str
) -> None:
    with pytest.raises(OutOfScopeTargetError):
        strict_lab_validator.validate_target(blocked_target)


# --- 5. Scheme, Port, Domain & Character Sanitization ---


@pytest.mark.parametrize(
    "malformed_endpoint",
    [
        "",
        "   ",
        "example.com",
        "http://juice-shop.local:3000",
        "http://127.0.0.1.nip.io/",
        "http://localhost.evil.com/",
        "10.10.0.999",
        "10.10.0.5:notaport",
        "10.10.evil.com",
        "file://10.10.0.5/etc/passwd",
        "gopher://10.10.0.5:70/",
        "ftp://10.10.0.5/",
        "javascript://10.10.0.5/",
        "10.10.0.5:0",
        "10.10.0.5:65536",
        "10.10.0.5:99999",
        "http://10.10.0.5:0/test",
        "http://10.10.0.5:99999/test",
        "10.10.0.5:\u0661\u0662\u0663",         # Non-ASCII Arabic-Indic digits
        "http://evil.com\\@10.10.0.5/",           # Backslash + '@' parser differential
        "http://10.10.0.5@evil.com/",             # Userinfo '@' bypass
    ],
)
def test_rejects_malformed_schemes_ports_domains_and_chars(
    strict_lab_validator: ScopeValidator, malformed_endpoint: str
) -> None:
    with pytest.raises(InvalidTargetFormatError):
        strict_lab_validator.validate_endpoint(malformed_endpoint)


# --- 6. Security Audit Logging Contract ---


def test_emits_exactly_one_warning_on_dedicated_audit_logger(
    strict_lab_validator: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        with pytest.raises(OutOfScopeTargetError):
            strict_lab_validator.validate_target("8.8.8.8")

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.name == "autopwn.scope_audit"
    assert record.levelno == logging.WARNING
    assert "SECURITY AUDIT ALERT" in record.getMessage()