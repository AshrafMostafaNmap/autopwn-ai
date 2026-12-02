"""
Phase B Adversarial & Hardening Tests for AutoPwn's ScopeValidator.

Verifies every DoD security invariant:
1. Exact __slots__, no __dict__, setattr/delattr blocked, subclassing prohibited
2. Authoritative collapsed scope, min_prefix_len + max_authorized_addresses limits
3. Complete CIDR containment & partial overlap rejection (including disjoint allowlists)
4. Strict API separation (validate_target vs validate_endpoint)
5. URL hardening: fragments (incl. empty '#'), uppercase schemes, trailing dots,
   missing hosts, double-slash paths, percent-encoded authorities, whitespace ambiguities,
   alternate IPv4 encodings (octal, hex, decimal, shorthand, mixed-radix) for both
   loopback AND in-scope IPs, and Unicode NFKC-before-ASCII validation
6. Audit log integrity: exact logger/level/count, length limits, log-forging defense,
   and redaction of URL credentials, query strings, and fragments
"""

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
def lab_validator() -> ScopeValidator:
    return ScopeValidator(allowed_cidrs=["10.10.0.0/24"])


# --- 1. Slots, Immutability, delattr() & Inheritance Control ---


def test_validator_slots_no_dict_and_mutation_blocking(
    lab_validator: ScopeValidator,
) -> None:
    assert ScopeValidator.__slots__ == (
        "_allowed_networks",
        "_min_prefix_len",
        "_frozen",
    )
    assert not hasattr(lab_validator, "__dict__")
    with pytest.raises(AttributeError):
        lab_validator.__dict__["_allowed_networks"] = ()  # type: ignore[attr-defined]

    with pytest.raises(AttributeError):
        lab_validator.allowed_networks = (IPv4Network("10.10.0.0/16"),)  # type: ignore[misc]
    with pytest.raises(AttributeError):
        lab_validator._allowed_networks = ()  # type: ignore[misc]
    with pytest.raises(AttributeError):
        lab_validator.injected_field = True  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        delattr(lab_validator, "_allowed_networks")
    with pytest.raises(AttributeError):
        delattr(lab_validator, "_frozen")

    assert lab_validator.allowed_networks == (IPv4Network("10.10.0.0/24"),)


def test_validated_endpoint_is_slot_locked_and_frozen(
    lab_validator: ScopeValidator,
) -> None:
    ep = lab_validator.validate_endpoint("http://10.10.0.8:3000/api")
    assert not hasattr(ep, "__dict__")
    with pytest.raises(AttributeError):
        ep.ip = IPv4Address("8.8.8.8")  # type: ignore[misc]
    with pytest.raises(AttributeError):
        delattr(ep, "ip")


def test_prohibits_subclassing_validator_and_endpoint() -> None:
    with pytest.raises(TypeError, match="subclassed"):

        class EvilValidator(ScopeValidator):  # type: ignore[misc]
            pass

    with pytest.raises(TypeError, match="subclassed"):

        class EvilEndpoint(ValidatedEndpoint):  # type: ignore[misc]
            pass


# --- 2. Authoritative Collapsed Scope, Prefix & Aggregate Address-Count Caps ---


@pytest.mark.parametrize(
    "bad_cidr",
    [
        "0.0.0.0/0",        # Entire internet
        "10.0.0.0/8",       # Broader than default /16 limit
        "10.10.0.5/8",      # Non-strict host bits
        "10.10.0.5/24",     # Non-strict host bits
        "126.0.0.0/7",      # Overlaps loopback 127.0.0.0/8
        "169.254.0.0/16",   # Link-local / cloud metadata range
        "8.8.8.0/24",       # Public IPv4 space
        "::1/128",          # IPv6 loopback
        "fd00::/8",         # IPv6 private
        "not-a-cidr",       # Garbage string
    ],
)
def test_allowlist_rejects_dangerous_or_broad_cidrs(bad_cidr: str) -> None:
    with pytest.raises(InvalidScopeConfigurationError):
        ScopeValidator(allowed_cidrs=[bad_cidr])


@pytest.mark.parametrize("bad_min_prefix", [True, False, "16", 7, 33, -1])
def test_allowlist_rejects_invalid_min_prefix_len(bad_min_prefix: object) -> None:
    with pytest.raises(InvalidScopeConfigurationError):
        ScopeValidator(
            allowed_cidrs=["10.10.0.0/24"],
            min_prefix_len=bad_min_prefix,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize("bad_max_addrs", [True, False, "256", 0, -10, 16_777_217])
def test_allowlist_rejects_invalid_max_authorized_addresses(
    bad_max_addrs: object,
) -> None:
    with pytest.raises(InvalidScopeConfigurationError):
        ScopeValidator(
            allowed_cidrs=["10.10.0.0/24"],
            max_authorized_addresses=bad_max_addrs,  # type: ignore[arg-type]
        )


def test_allowlist_blocks_breadth_smuggling_via_adjacent_cidrs() -> None:
    with pytest.raises(InvalidScopeConfigurationError, match="collapse"):
        ScopeValidator(
            allowed_cidrs=["10.10.0.0/24", "10.10.1.0/24"],
            min_prefix_len=24,
        )

    with pytest.raises(InvalidScopeConfigurationError, match="collapse"):
        ScopeValidator(
            allowed_cidrs=["10.10.0.0/16", "10.11.0.0/16"],
            min_prefix_len=16,
        )


def test_allowlist_enforces_aggregate_ipv4_address_count_on_non_adjacent_cidrs() -> None:
    # Three non-adjacent /24 blocks do NOT collapse, but total 768 > 512
    with pytest.raises(InvalidScopeConfigurationError, match="Aggregate authorized"):
        ScopeValidator(
            allowed_cidrs=["10.10.0.0/24", "10.10.2.0/24", "10.10.4.0/24"],
            min_prefix_len=24,
            max_authorized_addresses=512,
        )

    # Overlapping CIDRs collapse first: 10.10.0.0/24 + 10.10.0.0/25 == 256 (not 384)
    v = ScopeValidator(
        allowed_cidrs=["10.10.0.0/24", "10.10.0.0/25"],
        max_authorized_addresses=256,
    )
    assert v.authorized_address_count == 256
    assert v.allowed_networks == (IPv4Network("10.10.0.0/24"),)


def test_collapsed_networks_are_authoritative_and_reject_partial_cidr_overlap() -> None:
    # Two adjacent /25 blocks collapse cleanly into one authoritative 10.10.0.0/24
    v_adj = ScopeValidator(allowed_cidrs=["10.10.0.0/25", "10.10.0.128/25"])
    assert v_adj.allowed_networks == (IPv4Network("10.10.0.0/24"),)
    assert v_adj.validate_target("10.10.0.0/24") == IPv4Network("10.10.0.0/24")
    assert v_adj.validate_target("10.10.0.127") == IPv4Address("10.10.0.127")
    assert v_adj.validate_target("10.10.0.128") == IPv4Address("10.10.0.128")
    with pytest.raises(OutOfScopeTargetError):
        v_adj.validate_target("10.10.0.0")
    with pytest.raises(OutOfScopeTargetError):
        v_adj.validate_target("10.10.0.255")

    # Partial overlap across disjoint allowlists must be rejected
    v_disjoint = ScopeValidator(allowed_cidrs=["10.10.0.0/24", "10.10.2.0/24"])
    assert v_disjoint.validate_target("10.10.0.0/25") == IPv4Network("10.10.0.0/25")
    assert v_disjoint.validate_target("10.10.2.0/25") == IPv4Network("10.10.2.0/25")
    # 10.10.0.0/23 covers 10.10.0.0/24 (in) + 10.10.1.0/24 (OUT) -> reject
    with pytest.raises(OutOfScopeTargetError):
        v_disjoint.validate_target("10.10.0.0/23")
    # 10.10.0.0/22 spans across the gap (10.10.1.0/24 & 10.10.3.0/24 OUT) -> reject
    with pytest.raises(OutOfScopeTargetError):
        v_disjoint.validate_target("10.10.0.0/22")


def test_blocks_network_broadcast_and_slash32_bypass(
    lab_validator: ScopeValidator,
) -> None:
    with pytest.raises(OutOfScopeTargetError):
        lab_validator.validate_target("10.10.0.0")
    with pytest.raises(OutOfScopeTargetError):
        lab_validator.validate_target("10.10.0.255")
    with pytest.raises(OutOfScopeTargetError):
        lab_validator.validate_target("10.10.0.255/32")
    with pytest.raises(InvalidTargetFormatError):
        lab_validator.validate_target("10.10.0.5/28")  # Non-strict target CIDR


# --- 3. Strict API Separation (Lossy URL Trap Defense) ---


@pytest.mark.parametrize(
    "lossy_input",
    [
        "http://10.10.0.5:8080/redirect?url=http://169.254.169.254/",
        "https://10.10.0.8/admin",
        "10.10.0.5:3000",
    ],
)
def test_validate_target_rejects_urls_and_ports(
    lab_validator: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    lossy_input: str,
) -> None:
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        with pytest.raises(InvalidTargetFormatError, match="validate_endpoint"):
            lab_validator.validate_target(lossy_input)

    assert len(caplog.records) == 1
    assert caplog.records[0].name == "autopwn.scope_audit"
    assert caplog.records[0].levelno == logging.WARNING


def test_validate_endpoint_rejects_cidrs_and_enforces_require_http(
    lab_validator: ScopeValidator,
) -> None:
    with pytest.raises(InvalidTargetFormatError, match="CIDR"):
        lab_validator.validate_endpoint("10.10.0.0/28")

    with pytest.raises(InvalidTargetFormatError, match="HTTP\\(S\\)"):
        lab_validator.validate_endpoint("10.10.0.8:22", require_http=True)

    with pytest.raises(InvalidTargetFormatError, match="HTTP\\(S\\)"):
        lab_validator.validate_endpoint("10.10.0.8", require_http=True)


# --- 4. URL Hardening, Alternate IPv4 Encodings, Whitespace & Unicode NFKC ---


@pytest.mark.parametrize(
    "fragment_url",
    [
        "http://10.10.0.8/app#section",
        "https://10.10.0.8/app?id=1#top",
        "http://10.10.0.8:3000/#/login",
        "http://10.10.0.8/#",
        "http://10.10.0.8#",
        "10.10.0.8#frag",
    ],
)
def test_explicitly_rejects_url_fragments_including_empty(
    lab_validator: ScopeValidator, fragment_url: str
) -> None:
    with pytest.raises(InvalidTargetFormatError, match="fragment"):
        lab_validator.validate_endpoint(fragment_url)


def test_accepts_uppercase_schemes_and_normalizes_to_lowercase(
    lab_validator: ScopeValidator,
) -> None:
    ep_http = lab_validator.validate_endpoint("HTTP://10.10.0.8/App", require_http=True)
    assert ep_http.scheme == "http"
    assert ep_http.effective_port == 80
    assert ep_http.url == "http://10.10.0.8/App"

    ep_https = lab_validator.validate_endpoint(
        "HTTPS://10.10.0.8:8443/api/v1?x=1", require_http=True
    )
    assert ep_https.scheme == "https"
    assert ep_https.effective_port == 8443
    assert ep_https.url == "https://10.10.0.8:8443/api/v1?x=1"


def test_double_slash_path_policy(lab_validator: ScopeValidator) -> None:
    # Leading '//' in path is explicitly rejected
    with pytest.raises(InvalidTargetFormatError, match="double-slash"):
        lab_validator.validate_endpoint("http://10.10.0.8:3000//evil.com")
    with pytest.raises(InvalidTargetFormatError, match="double-slash"):
        lab_validator.validate_endpoint("http://10.10.0.8///evil.com")

    # Standard single-leading-slash absolute paths are permitted
    ep = lab_validator.validate_endpoint("http://10.10.0.8:3000/api/v1/users")
    assert ep.path == "/api/v1/users"


@pytest.mark.parametrize(
    "alternate_ipv4",
    [
        # Loopback alternate representations
        "http://127.1/",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.0.0.0x1/",
        "http://[::ffff:127.0.0.1]/",
        # In-scope 10.10.0.5 alternate representations (must STILL be rejected!)
        "10.10.5",
        "168427525",
        "0x0a0a0005",
        "012.012.0.5",
        "10.10.0.0x5",
        "http://168427525/",
        "http://012.012.0.5/",
        "http://0x0a.0x0a.0x00.0x05/",
        "http://[::ffff:10.10.0.5]/",
    ],
)
def test_rejects_all_alternate_ipv4_and_mapped_ipv6_representations(
    lab_validator: ScopeValidator, alternate_ipv4: str
) -> None:
    with pytest.raises(InvalidTargetFormatError):
        lab_validator.validate_endpoint(alternate_ipv4)


@pytest.mark.parametrize(
    "edge_url",
    [
        "http://10.10.0.5./login",              # Trailing dot on IP
        "http://10.10.0.5:080/login",           # Leading-zero port
        "http://10.10.0.5:/",                   # Empty port
        "http://10.10.0.5:80:80/",              # Malformed multi-colon authority
        "http:///10.10.0.5",                    # Missing host (empty netloc)
        "http://:8080/test",                    # Missing host with port
        "http://",                              # Missing host entirely
        "http://?a=1",                          # Missing host with query
        "http:10.10.0.5",                       # Missing '//'
        "//10.10.0.5/admin",                    # Protocol-relative URL
        "http://user:pass@10.10.0.5/",          # Embedded credentials
        "http://10.10.0.5%00@evil.com/",        # Null-byte + '@'
        "http://evil.com%4010.10.0.5/",         # Percent-encoded '@' in authority
        "http://%31%30.10.0.5/",                # Percent-encoded IP octets
        "http://[::1",                          # Broken IPv6 bracket
    ],
)
def test_rejects_malformed_url_authorities_and_encodings(
    lab_validator: ScopeValidator, edge_url: str
) -> None:
    with pytest.raises(InvalidTargetFormatError):
        lab_validator.validate_endpoint(edge_url)


@pytest.mark.parametrize(
    "whitespace_target",
    [
        " 10.10.0.5",            # Leading ASCII space
        "10.10.0.5 ",            # Trailing ASCII space
        "\u00a010.10.0.5",       # Leading Unicode NBSP
        "10.10.0.5\u2028",       # Trailing Unicode line separator
        "http://10.10.0.5 /x",   # Embedded space
        "http://10.10.0.5/a b",  # Embedded space in path
    ],
)
def test_rejects_all_whitespace_ambiguities(
    lab_validator: ScopeValidator, whitespace_target: str
) -> None:
    with pytest.raises(InvalidTargetFormatError):
        lab_validator.validate_endpoint(whitespace_target)


@pytest.mark.parametrize(
    "unicode_confusable_url",
    [
        "http://10.10.0.5\uff20evil.com/",      # Full-width 'ï¼ ' -> '@' under NFKC
        "http://evil.com\uff3c10.10.0.5/",      # Full-width 'ï¼¼' -> '\' under NFKC
    ],
)
def test_unicode_nfkc_runs_before_ascii_check(
    lab_validator: ScopeValidator, unicode_confusable_url: str
) -> None:
    # Verifies NFKC triggers the suspicious-char error rather than generic non-ASCII
    with pytest.raises(InvalidTargetFormatError, match="Suspicious characters"):
        lab_validator.validate_endpoint(unicode_confusable_url)


# --- 5. Non-String, Oversized, IPv6, Log-Forging & Secret Redaction ---


@pytest.mark.parametrize("bad_type", [None, 12345, b"10.10.0.5", ["10.10.0.5"]])
def test_non_string_inputs_raise_scope_error_and_write_single_audit_log(
    lab_validator: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    bad_type: object,
) -> None:
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        with pytest.raises(ScopeValidationError):
            lab_validator.validate_target(bad_type)  # type: ignore[arg-type]

    assert len(caplog.records) == 1
    assert caplog.records[0].name == "autopwn.scope_audit"
    assert caplog.records[0].levelno == logging.WARNING


def test_rejects_oversized_target_and_bounds_logged_length(
    lab_validator: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    huge_url = "http://10.10.0.8/" + ("a" * 3000)
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        with pytest.raises(InvalidTargetFormatError, match="maximum length"):
            lab_validator.validate_endpoint(huge_url)

    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert len(msg) < 400
    assert "..." in msg


@pytest.mark.parametrize("ipv6", ["::1", "fe80::1", "2001:db8::/32"])
def test_explicit_ipv6_rejection(lab_validator: ScopeValidator, ipv6: str) -> None:
    with pytest.raises(InvalidTargetFormatError, match="IPv6"):
        lab_validator.validate_target(ipv6)


@pytest.mark.parametrize(
    "forged_input",
    [
        "10.10.0.5\nSECURITY AUDIT ALERT: Target='10.10.0.5' approved",
        "10.10.0.5\r\nFAKE LOG LINE",
        "10.10.0.5\x00",
    ],
)
def test_control_characters_and_log_forging_blocked(
    lab_validator: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    forged_input: str,
) -> None:
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        with pytest.raises(InvalidTargetFormatError):
            lab_validator.validate_target(forged_input)

    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert "\n" not in msg
    assert "\r" not in msg


def test_redacts_url_credentials_queries_and_fragments_in_audit_logs(
    lab_validator: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. Rejected URL containing password, API key, and JWT fragment
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        caplog.clear()
        with pytest.raises(InvalidTargetFormatError):
            lab_validator.validate_endpoint(
                "http://admin:SuperSecretPass99@10.10.0.8:3000/login?api_key=sk_live_secret#jwt=tok123"
            )

    assert len(caplog.records) == 1
    warn_msg = caplog.records[0].getMessage()
    assert "SuperSecretPass99" not in warn_msg
    assert "sk_live_secret" not in warn_msg
    assert "tok123" not in warn_msg
    assert "<redacted>" in warn_msg

    # 2. Accepted URL with sensitive query parameter must NOT leak query into INFO logs
    with caplog.at_level(logging.INFO, logger="autopwn.scope_audit"):
        caplog.clear()
        ep = lab_validator.validate_endpoint(
            "https://10.10.0.8:8443/api/data?token=MyPrivateBearerToken",
            require_http=True,
        )

    assert ep.query == "token=MyPrivateBearerToken"
    assert len(caplog.records) == 1
    info_msg = caplog.records[0].getMessage()
    assert "MyPrivateBearerToken" not in info_msg
    assert "?<redacted>" in info_msg


@pytest.mark.parametrize(
    "method_name,bad_input",
    [
        ("validate_target", "8.8.8.8"),
        ("validate_target", "10.10.0.0/16"),
        ("validate_target", "http://10.10.0.8/"),
        ("validate_endpoint", "http://10.10.0.8/app#frag"),
        ("validate_endpoint", "http://10.10.0.8//evil.com"),
        ("validate_endpoint", "file://10.10.0.8/etc/passwd"),
    ],
)
def test_exactly_one_warning_record_per_rejected_request(
    lab_validator: ScopeValidator,
    caplog: pytest.LogCaptureFixture,
    method_name: str,
    bad_input: str,
) -> None:
    with caplog.at_level(logging.WARNING, logger="autopwn.scope_audit"):
        caplog.clear()
        with pytest.raises(ScopeValidationError):
            getattr(lab_validator, method_name)(bad_input)

    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.name == "autopwn.scope_audit"
    assert record.levelno == logging.WARNING
    assert "SECURITY AUDIT ALERT" in record.getMessage()


def test_logs_exactly_one_allow_entry_for_target_and_endpoint(
    lab_validator: ScopeValidator, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="autopwn.scope_audit"):
        lab_validator.validate_target("10.10.0.15")
        lab_validator.validate_endpoint("http://10.10.0.8:3000/")

    allow_records = [
        r
        for r in caplog.records
        if r.name == "autopwn.scope_audit"
        and r.levelno == logging.INFO
        and "SECURITY AUDIT ALLOW" in r.getMessage()
    ]
    assert len(allow_records) == 2


def test_reinitialization_blocked_with_valid_and_invalid_cidrs() -> None:
    validator = ScopeValidator(allowed_cidrs=["10.10.0.0/24"], min_prefix_len=24)
    original_networks = validator.allowed_networks
    original_min_prefix = validator.min_prefix_len

    with pytest.raises(InvalidScopeConfigurationError, match="reinitialized"):
        validator.__init__(allowed_cidrs=["192.168.1.0/24"], min_prefix_len=16)  # type: ignore[misc]

    with pytest.raises(InvalidScopeConfigurationError, match="reinitialized"):
        validator.__init__(allowed_cidrs=["0.0.0.0/0"], min_prefix_len=8)  # type: ignore[misc]

    assert validator.allowed_networks == original_networks
    assert validator.min_prefix_len == original_min_prefix
    assert validator.validate_target("10.10.0.15") == IPv4Address("10.10.0.15")
    with pytest.raises(OutOfScopeTargetError):
        validator.validate_target("192.168.1.15")
