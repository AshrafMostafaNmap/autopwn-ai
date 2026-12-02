"""
Hardened CIDR Scope Allowlist Guardrail & Security Audit Logger for AutoPwn.

Enforces a strict default-deny, slot-locked, non-subclassable, lab-only
RFC 1918 IPv4 CIDR boundary before any scanner (Nmap, OpenVAS, OWASP ZAP,
Nuclei) or future MCP tool is permitted to generate network traffic.

Public Contract & Canonical Representations:
- Authoritative scope: `ScopeValidator.allowed_networks` holds the single
  collapsed, disjoint tuple produced by `ipaddress.collapse_addresses()`.
  Both startup breadth limits (`min_prefix_len`, `max_authorized_addresses`)
  and every runtime containment check evaluate against this exact tuple.
- `validate_target(raw)` accepts ONLY canonical IPv4 addresses and strict
  IPv4 CIDRs (`strict=True`). Returns `IPv4Address | IPv4Network`.
  URLs and `IP:PORT` inputs are rejected.
- `validate_endpoint(raw, *, require_http=False)` accepts ONLY single-host
  literal IPv4 addresses, `IPv4:PORT`, and HTTP(S) URLs with literal IPv4
  hosts (DNS hostnames and CIDRs are rejected). Returns a frozen, slotted,
  non-subclassable `ValidatedEndpoint` with canonical representations:
    * Bare IP   -> `endpoint.canonical == "10.10.0.5"`, `endpoint.url is None`
    * IP:PORT   -> `endpoint.canonical == "10.10.0.5:22"`, `endpoint.url is None`
    * HTTP(S)   -> lowercase scheme, empty path normalized to `"/"`,
                   `endpoint.url == endpoint.canonical`
- Double-slash path policy: URL paths starting with `"//"` (e.g.,
  `http://10.10.0.8:3000//evil.com`) are rejected to prevent host-switching
  ambiguity in downstream `urljoin()` or proxy handling. Standard single-slash
  absolute paths (e.g., `/rest/user/login`) are accepted.
- CIDR targets are RANGES: `validate_target("10.10.0.0/28")` returns the whole
  `IPv4Network`. The network/broadcast-address guard is applied to every address
  of /31 and /32 targets (`hosts()` yields all of their addresses) and to single
  IPs; a larger range is accepted whenever it lies inside the allowlist.
  Consumers MUST expand ranges with `network.hosts()` (never `iter(network)`,
  `network_address` or `broadcast_address`): for every accepted target
  `hosts()` then yields only addresses that `validate_target()` accepts one by one.
- `ValidatedEndpoint` objects are created by `validate_endpoint()` only: the public
  constructor, `dataclasses.replace()`, and `copy.replace()` raise `TypeError`,
  so an endpoint cannot be built by accident from unvalidated data. Like all
  Python-level immutability this is a programming safeguard: deliberate forgery
  by in-process code (the private `_issue()` factory, `object.__new__()` plus
  `object.__setattr__()`, or unpickling attacker-supplied data) is not prevented.
- Audit-log lines are single-line, secret-redacted, length-bounded and pure ASCII
  (everything else is escaped with `ascii()`), so a log handler with a narrow
  encoding (e.g. a Windows `FileHandler` using cp1252) cannot drop a record.
- Requires Python 3.10+ (`@dataclass(slots=True)`).
- Immutability & inheritance policy: `__slots__`, `__setattr__`, `__delattr__`,
  `__init_subclass__` (`@final`), and the `__init__` reinitialization guard
  prevent normal mutation, `__dict__` bypass, subclassing, and repeated
  `__init__()` calls on an already-frozen instance. Python-level immutability
  is a programming safeguard, NOT a security boundary against arbitrary
  in-process code calling `object.__setattr__()`.
"""

from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    collapse_addresses,
    ip_address,
    ip_network,
)
import logging
import re
import sys
from typing import Iterable, List, Optional, Union, final
import unicodedata
from urllib.parse import urlsplit

if sys.version_info < (3, 10):  # pragma: no cover
    raise RuntimeError("scope_validator requires Python 3.10 or newer (dataclass slots=True).")

# Dedicated security audit logger for Core Module 1
logger = logging.getLogger("autopwn.scope_audit")

_MAX_TARGET_LENGTH = 2048
_INTERNAL_FAILURE_MESSAGE = "Internal validation failure; target rejected (fail-closed)."
_DEFAULT_MIN_PREFIX_LEN = 16
_DEFAULT_MAX_AUTHORIZED_ADDRESSES = 65_536  # Equivalent to one /16 block
_MAX_RFC1918_BLOCK_ADDRESSES = 16_777_216   # Equivalent to 10.0.0.0/8

_LOOPBACK_NET = IPv4Network("127.0.0.0/8")
_LINK_LOCAL_NET = IPv4Network("169.254.0.0/16")
_RFC1918_NETWORKS: tuple[IPv4Network, ...] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)


class InvalidScopeConfigurationError(ValueError):
    """
    Raised for all invalid or unsafe ScopeValidator constructor configurations.

    Intentionally inherits from ValueError (NOT ScopeValidationError) so runtime
    target-validation handlers never swallow a broken startup configuration.
    """


class ScopeValidationError(Exception):
    """Base exception for all runtime target and endpoint validation failures."""


class InvalidTargetFormatError(ScopeValidationError):
    """Raised when runtime input is malformed, wrong type, uses a forbidden scheme/port, or is a domain."""


class OutOfScopeTargetError(ScopeValidationError):
    """Raised when a well-formed IPv4 address or subnet falls outside the authorized lab scope."""


@final
@dataclass(frozen=True, slots=True)
class ValidatedEndpoint:
    """
    Immutable, slotted, non-subclassable endpoint produced by `validate_endpoint()`.

    Downstream scanners and MCP tools MUST consume `.ip`, `.effective_port`,
    `.url`, or `.canonical` and NEVER re-parse raw untrusted strings.
    """

    ip: IPv4Address
    scheme: Optional[str] = None
    port: Optional[int] = None
    path: str = ""
    query: str = ""

    def __init_subclass__(cls, **kwargs: object) -> None:
        raise TypeError("ValidatedEndpoint cannot be subclassed.")

    def __init__(self, *args: object, **kwargs: object) -> None:
        # Defined explicitly so @dataclass does not generate an __init__ that
        # writes slots before failing; instances are only created via _issue().
        raise TypeError(
            "ValidatedEndpoint is issued only by ScopeValidator.validate_endpoint()."
        )

    @classmethod
    def _issue(
        cls,
        *,
        ip: IPv4Address,
        scheme: Optional[str],
        port: Optional[int],
        path: str,
        query: str,
    ) -> "ValidatedEndpoint":
        """Internal factory used by ScopeValidator after all checks have passed."""
        obj = object.__new__(cls)
        object.__setattr__(obj, "ip", ip)
        object.__setattr__(obj, "scheme", scheme)
        object.__setattr__(obj, "port", port)
        object.__setattr__(obj, "path", path)
        object.__setattr__(obj, "query", query)
        return obj

    @property
    def effective_port(self) -> Optional[int]:
        """Returns the explicit port, or HTTP(S) default (80/443) when a scheme is present."""
        if self.port is not None:
            return self.port
        if self.scheme == "http":
            return 80
        if self.scheme == "https":
            return 443
        return None

    @property
    def url(self) -> Optional[str]:
        """Returns the canonical HTTP(S) URL, or None for non-URL endpoints."""
        if self.scheme is None:
            return None
        port_part = f":{self.port}" if self.port is not None else ""
        path_part = self.path if self.path else "/"
        query_part = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.ip}{port_part}{path_part}{query_part}"

    @property
    def canonical(self) -> str:
        """Documented canonical string representation for any accepted endpoint."""
        if self.url is not None:
            return self.url
        if self.port is not None:
            return f"{self.ip}:{self.port}"
        return str(self.ip)

    @property
    def log_safe_canonical(self) -> str:
        """Canonical representation with query strings redacted for audit logs."""
        if self.scheme is None:
            return self.canonical
        port_part = f":{self.port}" if self.port is not None else ""
        path_part = self.path if self.path else "/"
        query_part = "?<redacted>" if self.query else ""
        return f"{self.scheme}://{self.ip}{port_part}{path_part}{query_part}"


@dataclass(frozen=True, slots=True)
class _ParsedTarget:
    """Internal normalized representation produced by _parse_target()."""

    host_or_cidr: str
    scheme: Optional[str] = None
    port: Optional[int] = None
    path: str = ""
    query: str = ""


_SCHEME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")


def _find_nfkc_delimiter(raw: str, target_char: str) -> int:
    """Returns earliest index in `raw` whose char (or NFKC fold) contains `target_char`, or -1."""
    idx = raw.find(target_char)
    if raw.isascii():
        return idx
    for i, ch in enumerate(raw):
        if i == idx:
            return idx
        if target_char in unicodedata.normalize("NFKC", ch):
            return i
    return idx


def _redact_sensitive_url_parts(raw: str) -> str:
    """
    Redacts sensitive URL components before writing to security audit logs.

    - If the text contains '@' (also after NFKC folding, e.g. full-width U+FF20):
      user-info may legally or illegally contain '/', '?', '#' and ':', so nothing
      before the LAST '@' is kept except a leading `scheme://`. If '/', '\\\\',
      '?', or '#' precedes the last '@' after any leading `scheme://` (whether
      inside a password or because '@' appeared in a path, query, or fragment),
      we cannot safely echo a trailing host without risking a query/fragment
      secret leak -> `scheme://<redacted>`. Only when '@' sits unambiguously in
      the authority (before any '/', '\\\\', '?', '#') is the host preserved as
      `scheme://<redacted>@host`.
    - Otherwise: query strings and fragments are replaced by `?<redacted>` /
      `#<redacted>`.
    """
    folded = unicodedata.normalize("NFKC", raw)
    if "@" in folded:
        at_pos = folded.rfind("@")
        prefix = ""
        sep_pos = folded.find("://")
        if 0 <= sep_pos < at_pos:
            candidate = folded[: sep_pos + 3]
            if _SCHEME_PREFIX_RE.fullmatch(candidate):
                prefix = candidate

        authority_tail = folded[len(prefix) :]
        at_rel = at_pos - len(prefix)
        delim_positions = [
            pos
            for pos in (
                authority_tail.find("/"),
                authority_tail.find("\\"),
                authority_tail.find("?"),
                authority_tail.find("#"),
            )
            if pos != -1
        ]
        first_delim = min(delim_positions) if delim_positions else len(authority_tail)
        if at_rel > first_delim:
            return f"{prefix}<redacted>"

        host_part = folded[at_pos + 1 :]
        for sep in ("/", "\\", "?", "#"):
            idx = host_part.find(sep)
            if idx != -1:
                host_part = host_part[:idx]
        return f"{prefix}<redacted>@{host_part}"

    q_idx = _find_nfkc_delimiter(raw, "?")
    f_idx = _find_nfkc_delimiter(raw, "#")
    if q_idx == -1 and f_idx == -1:
        return raw
    cut_points = [i for i in (q_idx, f_idx) if i != -1]
    redacted = raw[: min(cut_points)]
    if q_idx != -1 and (f_idx == -1 or q_idx < f_idx):
        redacted += "?<redacted>"
    if f_idx != -1:
        redacted += "#<redacted>"
    return redacted


def _safe_type_name(value: object) -> str:
    """Best-effort type name that can never raise and is safe to log (pure ASCII)."""
    try:
        name = type(value).__name__
        if type(name) is not str:
            return "?"
        return ascii(name[:40])
    except Exception:
        return "?"


def _sanitize_for_log(
    value: object, max_len: int = 120, *, enforce_max_len: bool = True
) -> str:
    """
    Produces a bounded, redacted, single-line representation of untrusted input
    for the audit log. NEVER raises and NEVER calls repr() on arbitrary objects:

    - non-str input is described by its (escaped) type name only
      (repr() of hostile objects can raise, recurse, allocate or forge lines);
    - str input longer than the validator's limit is not echoed at all (when
      `enforce_max_len` is True);
    - other str input is credential/query/fragment-redacted, then escaped with
      ascii() so CR/LF/control characters cannot forge log entries (CWE-117) and
      the result is pure ASCII: a handler whose stream encoding cannot represent
      the input (e.g. a Windows cp1252 FileHandler) would otherwise drop the
      whole audit record, and look-alike (homoglyph) characters stay visible.
    """
    try:
        if not isinstance(value, str):
            return f"<non-str {_safe_type_name(value)}>"
        plain = str.__str__(value)  # defeat str subclasses that lie about content
        if enforce_max_len and len(plain) > _MAX_TARGET_LENGTH:
            return f"<str of {len(plain)} chars, content omitted...>"
        escaped = ascii(_redact_sensitive_url_parts(plain))
        if len(escaped) > max_len:
            escaped = escaped[: max_len - 3] + "..."
        return escaped
    except Exception:
        return "<unloggable input>"


@final
class ScopeValidator:
    """
    Enforces an explicit, slot-locked, non-subclassable RFC 1918 IPv4 CIDR allowlist.

    Security & Architecture Policy:
    - Uses `__slots__ = ("_allowed_networks", "_min_prefix_len", "_frozen")` with
      no instance `__dict__`; blocks normal attribute assignment, deletion, and
      subclassing (`__init_subclass__`).
    - Python-level immutability is a programming safeguard, not an absolute
      boundary against arbitrary in-process code calling `object.__setattr__()`.
    - Normalizes configured CIDRs once via `collapse_addresses()` and uses that
      single authoritative tuple for all startup breadth checks (minimum prefix
      length AND maximum aggregate IPv4 address count) and all runtime checks.
    - Enforces IPv4-only behavior across configuration and runtime inputs.
    - Strictly separates `validate_target()` (IPv4 / strict CIDR only) from
      `validate_endpoint()` (IPv4 / IPv4:PORT / HTTP(S) literal-IPv4 URL).
    - Emits exactly one `WARNING` record on `autopwn.scope_audit` per rejected
      call, with length-limited, secret-redacted, log-injection-safe content.
    """

    __slots__ = (
        "_allowed_networks",
        "_min_prefix_len",
        "_frozen",
    )
    _allowed_networks: tuple[IPv4Network, ...]
    _min_prefix_len: int
    _frozen: bool

    def __init_subclass__(cls, **kwargs: object) -> None:
        raise TypeError("ScopeValidator cannot be subclassed.")

    def __init__(
        self,
        allowed_cidrs: Iterable[str],
        *,
        min_prefix_len: int = _DEFAULT_MIN_PREFIX_LEN,
        max_authorized_addresses: int = _DEFAULT_MAX_AUTHORIZED_ADDRESSES,
    ) -> None:
        if getattr(self, "_frozen", False):
            raise InvalidScopeConfigurationError(
                "ScopeValidator is already initialized and cannot be reinitialized."
            )
        if isinstance(min_prefix_len, bool) or not isinstance(min_prefix_len, int):
            raise InvalidScopeConfigurationError(
                "min_prefix_len must be an integer between 8 and 32."
            )
        if not (8 <= min_prefix_len <= 32):
            raise InvalidScopeConfigurationError(
                "min_prefix_len must be between 8 and 32."
            )

        if isinstance(max_authorized_addresses, bool) or not isinstance(
            max_authorized_addresses, int
        ):
            raise InvalidScopeConfigurationError(
                "max_authorized_addresses must be a positive integer."
            )
        if not (1 <= max_authorized_addresses <= _MAX_RFC1918_BLOCK_ADDRESSES):
            raise InvalidScopeConfigurationError(
                f"max_authorized_addresses must be between 1 and {_MAX_RFC1918_BLOCK_ADDRESSES}."
            )

        if isinstance(allowed_cidrs, (str, bytes)) or not isinstance(
            allowed_cidrs, Iterable
        ):
            raise InvalidScopeConfigurationError(
                "allowed_cidrs must be an iterable of CIDR strings (e.g., ['10.10.0.0/24']), "
                "not a single string or non-iterable."
            )

        networks: List[IPv4Network] = []
        for raw_cidr in allowed_cidrs:
            if not isinstance(raw_cidr, str):
                raise InvalidScopeConfigurationError(
                    f"Allowlist entry must be a CIDR string, got {_safe_type_name(raw_cidr)}."
                )

            plain_cidr = str.__str__(raw_cidr)
            cidr_str = plain_cidr.strip()
            safe_cidr = _sanitize_for_log(plain_cidr)
            try:
                net = ip_network(cidr_str, strict=True)
            except ValueError:
                raise InvalidScopeConfigurationError(
                    f"Invalid or non-strict CIDR in allowlist configuration: {safe_cidr}"
                ) from None

            if not isinstance(net, IPv4Network):
                raise InvalidScopeConfigurationError(
                    f"Only IPv4 CIDRs are supported in lab scope: {safe_cidr}"
                )

            if net.overlaps(_LOOPBACK_NET):
                raise InvalidScopeConfigurationError(
                    f"Loopback network overlap is forbidden in allowlist: {net}"
                )

            if net.overlaps(_LINK_LOCAL_NET):
                raise InvalidScopeConfigurationError(
                    f"Link-local / cloud metadata network is forbidden in allowlist: {net}"
                )

            if not any(net.subnet_of(priv) for priv in _RFC1918_NETWORKS):
                raise InvalidScopeConfigurationError(
                    f"Allowlist CIDR '{net}' must reside strictly inside RFC 1918 private space."
                )

            if net.prefixlen < min_prefix_len:
                raise InvalidScopeConfigurationError(
                    f"Allowlist CIDR '{net}' is broader than allowed minimum prefix /{min_prefix_len}."
                )

            networks.append(net)

        if not networks:
            raise InvalidScopeConfigurationError(
                "ScopeValidator requires at least one explicit lab CIDR (e.g., ['10.10.0.0/24'])."
            )

        # Single authoritative normalized scope used by startup checks and all runtime checks
        collapsed = tuple(collapse_addresses(networks))
        for merged in collapsed:
            if merged.prefixlen < min_prefix_len:
                raise InvalidScopeConfigurationError(
                    f"Combined allowlist CIDRs collapse to '{merged}', which is broader "
                    f"than allowed minimum prefix /{min_prefix_len}."
                )

        total_addresses = sum(net.num_addresses for net in collapsed)
        if total_addresses > max_authorized_addresses:
            raise InvalidScopeConfigurationError(
                f"Aggregate authorized IPv4 address count ({total_addresses}) exceeds "
                f"configured maximum ({max_authorized_addresses})."
            )

        object.__setattr__(self, "_allowed_networks", collapsed)
        object.__setattr__(self, "_min_prefix_len", min_prefix_len)
        object.__setattr__(self, "_frozen", True)

    @property
    def allowed_networks(self) -> tuple[IPv4Network, ...]:
        """Read-only tuple of authoritative, collapsed lab IPv4 networks."""
        return self._allowed_networks

    @property
    def min_prefix_len(self) -> int:
        """Read-only minimum allowed CIDR prefix length."""
        return self._min_prefix_len

    @property
    def authorized_address_count(self) -> int:
        """Total IPv4 address count across the authoritative collapsed allowlist."""
        return sum(net.num_addresses for net in self._allowed_networks)

    def __setattr__(self, name: str, value: object) -> None:
        if getattr(self, "_frozen", False):
            raise AttributeError("ScopeValidator is immutable after initialization.")
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise AttributeError("ScopeValidator is immutable after initialization.")

    @staticmethod
    def _validate_port_str(port_str: str, safe_target: str) -> int:
        """Verifies that a port string consists of canonical ASCII digits in 1..65535."""
        if not (port_str.isascii() and port_str.isdigit()) or port_str.startswith("0"):
            raise InvalidTargetFormatError(f"Invalid port in target: {safe_target}")
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            raise InvalidTargetFormatError(
                f"Port out of valid range (1-65535) in target: {safe_target}"
            )
        return port_num

    @classmethod
    def _parse_target(cls, raw_target: object) -> _ParsedTarget:
        """
        Bounds, sanitizes, and parses a raw target (IP, IP:PORT, CIDR, or HTTP/HTTPS URL)
        into structured components before IPv4 semantic validation.
        """
        if not isinstance(raw_target, str):
            raise InvalidTargetFormatError(
                f"Target must be a string, got {_safe_type_name(raw_target)}."
            )

        raw_target = str.__str__(raw_target)  # exact str: subclasses cannot lie to the checks below
        safe_target = _sanitize_for_log(raw_target)

        # 1. Bound input length BEFORE normalization or URL parsing
        if len(raw_target) > _MAX_TARGET_LENGTH:
            raise InvalidTargetFormatError(
                f"Target exceeds maximum length ({_MAX_TARGET_LENGTH} chars): {safe_target}"
            )

        if not raw_target:
            raise InvalidTargetFormatError("Target string cannot be empty.")

        # 2. Reject ASCII control characters (including \r, \n, \t, \x00)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_target):
            raise InvalidTargetFormatError(
                f"Control characters are forbidden in target: {safe_target}"
            )

        # 3. Reject ALL whitespace (leading, trailing, embedded, ASCII or Unicode)
        if any(ch.isspace() for ch in raw_target):
            raise InvalidTargetFormatError(
                f"Whitespace is forbidden in target: {safe_target}"
            )

        # 4. Unicode NFKC validation BEFORE strict ASCII check to flag confusable '\\' and '@'
        normalized = unicodedata.normalize("NFKC", raw_target)
        if (
            "\\" in raw_target
            or "@" in raw_target
            or "\\" in normalized
            or "@" in normalized
        ):
            raise InvalidTargetFormatError(
                f"Suspicious characters ('\\' or '@') in target: {safe_target}"
            )

        # 5. Enforce strict ASCII across the entire target
        if not raw_target.isascii():
            raise InvalidTargetFormatError(
                f"Non-ASCII characters are forbidden in target: {safe_target}"
            )

        # 6. Explicitly reject URL fragments (including empty trailing '#')
        if "#" in raw_target:
            raise InvalidTargetFormatError(
                f"URL fragments ('#') are forbidden in target: {safe_target}"
            )

        # Case A: Full URL with scheme (e.g., 'http://10.10.0.8:3000/rest/user/login')
        if "://" in raw_target:
            try:
                parsed = urlsplit(raw_target)
            except ValueError:
                # Never echo the parser's message: it can contain the raw netloc.
                raise InvalidTargetFormatError(
                    f"Malformed URL target: {safe_target}"
                ) from None

            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                raise InvalidTargetFormatError(
                    f"Only http:// and https:// URLs are allowed: {safe_target}"
                )

            if parsed.fragment:
                raise InvalidTargetFormatError(
                    f"URL fragments ('#') are forbidden in target: {safe_target}"
                )

            if not parsed.netloc:
                raise InvalidTargetFormatError(
                    f"Could not extract host from URL: {safe_target}"
                )

            if "[" in parsed.netloc or "]" in parsed.netloc:
                raise InvalidTargetFormatError(
                    f"IPv6 targets are not supported: {safe_target}"
                )

            # Reject percent-encoded host / authority tricks (e.g., %40, %00, %31%30)
            if "%" in parsed.netloc:
                raise InvalidTargetFormatError(
                    f"Percent-encoded characters are forbidden in URL authority: {safe_target}"
                )

            # Reject malformed multi-colon authorities (e.g., 10.10.0.5:80:80)
            if parsed.netloc.count(":") > 1:
                raise InvalidTargetFormatError(
                    f"Malformed URL authority in target: {safe_target}"
                )

            try:
                hostname = parsed.hostname
            except ValueError:
                raise InvalidTargetFormatError(
                    f"Malformed URL hostname in target: {safe_target}"
                ) from None

            if not hostname:
                raise InvalidTargetFormatError(
                    f"Could not extract hostname from URL: {safe_target}"
                )

            port: Optional[int] = None
            _, sep, raw_port = parsed.netloc.partition(":")
            if sep:
                port = cls._validate_port_str(raw_port, safe_target)

            raw_path = parsed.path or ""
            # Documented double-slash policy: reject paths beginning with '//'
            if raw_path.startswith("//"):
                raise InvalidTargetFormatError(
                    f"Ambiguous double-slash path ('//') is forbidden in URL target: {safe_target}"
                )

            canonical_path = raw_path if raw_path else "/"

            return _ParsedTarget(
                host_or_cidr=hostname,
                scheme=scheme,
                port=port,
                path=canonical_path,
                query=parsed.query or "",
            )

        # Case B: Raw IPv6 or 'IP:PORT' without scheme
        if ":" in raw_target and "/" not in raw_target:
            if raw_target.count(":") > 1 or "[" in raw_target or "]" in raw_target:
                raise InvalidTargetFormatError(
                    f"IPv6 targets are not supported: {safe_target}"
                )
            host_part, _, port_part = raw_target.partition(":")
            port = cls._validate_port_str(port_part, safe_target)
            return _ParsedTarget(host_or_cidr=host_part, port=port)

        return _ParsedTarget(host_or_cidr=raw_target)

    def _check_ipv4_address(self, host: str, safe_target: str) -> IPv4Address:
        """
        Validates a literal canonical dotted-quad IPv4 host against loopback,
        link-local, the authoritative collapsed allowlist, and network/broadcast rules.
        """
        try:
            target_ip = ip_address(host)
        except ValueError:
            raise InvalidTargetFormatError(
                f"Target {safe_target} is not a valid canonical IPv4 address (domains and alternate encodings are blocked)."
            ) from None

        if not isinstance(target_ip, IPv4Address):
            raise InvalidTargetFormatError(
                f"IPv6 / unsupported IP version is not allowed: {safe_target}"
            )

        if target_ip.is_loopback:
            raise OutOfScopeTargetError(
                f"BLOCKED: Loopback address {target_ip} is forbidden."
            )

        if target_ip.is_link_local:
            raise OutOfScopeTargetError(
                f"BLOCKED: Link-local / cloud metadata address {target_ip} is forbidden."
            )

        # Collapsed networks are disjoint, so at most one network contains target_ip
        matching_net = next(
            (allowed for allowed in self._allowed_networks if target_ip in allowed),
            None,
        )
        if matching_net is None:
            raise OutOfScopeTargetError(
                f"BLOCKED: Target IP {target_ip} is outside authorized lab CIDRs."
            )

        if matching_net.prefixlen <= 30 and target_ip in (
            matching_net.network_address,
            matching_net.broadcast_address,
        ):
            raise OutOfScopeTargetError(
                f"BLOCKED: Network or broadcast address {target_ip} cannot be targeted directly."
            )

        return target_ip

    def validate_target(self, raw_target: str) -> Union[IPv4Address, IPv4Network]:
        """
        Validates a network-layer target (canonical IPv4 address or strict IPv4 CIDR ONLY).

        Rejects URLs and IP:PORT inputs so scheme, port, path, and query are never
        silently dropped. Use `validate_endpoint()` for URLs and IP:PORT endpoints.
        """
        safe_target = _sanitize_for_log(raw_target)
        try:
            parsed = self._parse_target(raw_target)

            if parsed.scheme is not None or parsed.port is not None:
                raise InvalidTargetFormatError(
                    f"URLs and IP:PORT targets are not accepted by validate_target() "
                    f"(use validate_endpoint() instead): {safe_target}"
                )

            # Case 1: Strict IPv4 CIDR subnet target (e.g., '10.10.0.0/28')
            if "/" in parsed.host_or_cidr:
                try:
                    target_net = ip_network(parsed.host_or_cidr, strict=True)
                except ValueError:
                    # ipaddress echoes the raw input (incl. any '?token=...') in its message.
                    raise InvalidTargetFormatError(
                        f"Malformed or non-strict CIDR target: {safe_target}"
                    ) from None

                if not isinstance(target_net, IPv4Network):
                    raise InvalidTargetFormatError(
                        f"IPv6 / unsupported IP version is not allowed: {safe_target}"
                    )

                if target_net.overlaps(_LOOPBACK_NET):
                    raise OutOfScopeTargetError(
                        f"BLOCKED: Loopback subnet {target_net} is forbidden."
                    )

                if target_net.overlaps(_LINK_LOCAL_NET):
                    raise OutOfScopeTargetError(
                        f"BLOCKED: Link-local / cloud metadata subnet {target_net} is forbidden."
                    )

                if target_net.prefixlen >= 31:
                    # /31 and /32 have no separate network/broadcast address, so
                    # `network.hosts()` yields EVERY address of the range: each one
                    # must pass the single-host guard (which also proves containment).
                    for address in target_net:
                        self._check_ipv4_address(str(address), safe_target)
                    logger.info(
                        "SECURITY AUDIT ALLOW: Target=%s normalized=%s",
                        safe_target,
                        target_net,
                    )
                    return target_net

                # Complete containment inside the authoritative collapsed allowlist
                # (any partial overlap returns False and is rejected)
                if any(
                    target_net.subnet_of(allowed) for allowed in self._allowed_networks
                ):
                    logger.info(
                        "SECURITY AUDIT ALLOW: Target=%s normalized=%s",
                        safe_target,
                        target_net,
                    )
                    return target_net

                raise OutOfScopeTargetError(
                    f"BLOCKED: Subnet {target_net} is outside authorized lab CIDRs."
                )

            # Case 2: Single canonical IPv4 address
            target_ip = self._check_ipv4_address(parsed.host_or_cidr, safe_target)
            logger.info(
                "SECURITY AUDIT ALLOW: Target=%s normalized=%s",
                safe_target,
                target_ip,
            )
            return target_ip

        except ScopeValidationError as exc:
            logger.warning(
                "SECURITY AUDIT ALERT: Target=%s rejected (%s: %s)",
                safe_target,
                type(exc).__name__,
                exc,
            )
            raise
        except Exception:
            # Defence in depth: an unexpected internal failure must still fail
            # closed, still be audited, and never surface a raw exception.
            logger.warning(
                "SECURITY AUDIT ALERT: Target=%s rejected (%s: %s)",
                safe_target,
                InvalidTargetFormatError.__name__,
                _INTERNAL_FAILURE_MESSAGE,
            )
            raise InvalidTargetFormatError(_INTERNAL_FAILURE_MESSAGE) from None

    def validate_endpoint(
        self, raw_target: str, *, require_http: bool = False
    ) -> ValidatedEndpoint:
        """
        Validates a single-host endpoint (IPv4, IPv4:PORT, or HTTP/HTTPS literal-IPv4 URL
        without fragments) and returns an immutable, slotted `ValidatedEndpoint`.

        Rejects CIDR subnets and scheme-less paths. When `require_http=True`,
        non-URL endpoints (bare IPv4 or IPv4:PORT) are also rejected.
        """
        safe_target = _sanitize_for_log(raw_target)
        try:
            parsed = self._parse_target(raw_target)

            if "/" in parsed.host_or_cidr:
                raise InvalidTargetFormatError(
                    f"CIDR subnets and scheme-less paths are not valid endpoints "
                    f"(use validate_target for CIDRs): {safe_target}"
                )

            if require_http and parsed.scheme is None:
                raise InvalidTargetFormatError(
                    f"HTTP(S) URL scheme is required for this endpoint: {safe_target}"
                )

            target_ip = self._check_ipv4_address(parsed.host_or_cidr, safe_target)
            endpoint = ValidatedEndpoint._issue(
                ip=target_ip,
                scheme=parsed.scheme,
                port=parsed.port,
                path=parsed.path,
                query=parsed.query,
            )
            logger.info(
                "SECURITY AUDIT ALLOW: Target=%s endpoint=%s",
                safe_target,
                _sanitize_for_log(
                    endpoint.log_safe_canonical,
                    max_len=160,
                    enforce_max_len=False,
                ),
            )
            return endpoint

        except ScopeValidationError as exc:
            logger.warning(
                "SECURITY AUDIT ALERT: Target=%s rejected (%s: %s)",
                safe_target,
                type(exc).__name__,
                exc,
            )
            raise
        except Exception:
            # Defence in depth: an unexpected internal failure must still fail
            # closed, still be audited, and never surface a raw exception.
            logger.warning(
                "SECURITY AUDIT ALERT: Target=%s rejected (%s: %s)",
                safe_target,
                InvalidTargetFormatError.__name__,
                _INTERNAL_FAILURE_MESSAGE,
            )
            raise InvalidTargetFormatError(_INTERNAL_FAILURE_MESSAGE) from None
