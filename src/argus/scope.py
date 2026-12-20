"""Scope parsing and URL / host matching.

This is the heart of the safety model: every network-touching action goes
through a :class:`ScopePolicy` to decide whether the target is in scope.

Supported entry forms::

    example.com                     exact host
    *.example.com                   any subdomain of example.com (not the apex)
    example.com:8443                exact host + port
    example.com/admin               host + path prefix (/admin and below)
    example.com/admin/*             host + raw path prefix (/admin/ and below)
    https://api.example.com/v2/*    scheme + host + path prefix
    http://localhost:3000           scheme + host + port (typical local lab)
    10.0.0.0/8                      CIDR range
    192.168.1.10                    single IP
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

from .models import AuthProfile, RateLimitConfig, ScopeDecision, ScopeEntry, ScopePolicy

_HOST_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_RE = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")


class ScopeError(ValueError):
    """Raised when a scope file or scope entry is invalid."""


def _canon_host(host: str) -> str:
    """Lowercase, strip trailing dots and convert IDN hosts to punycode."""
    host = (host or "").strip().lower().rstrip(".")
    if host and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    return host


def _fully_unquote(value: str, rounds: int = 3) -> str:
    """Decode percent-encoding repeatedly so double-encoded traversal cannot hide."""
    decoded = value
    for _ in range(rounds):
        updated = unquote(decoded)
        if updated == decoded:
            break
        decoded = updated
    return decoded


def _normalize_url_path(path: str) -> str:
    """Normalize a URL path: decode, collapse slashes, resolve dot segments.

    A trailing slash is preserved (except for the root path) so that glob rules
    like ``/admin/*`` treat ``/admin/`` and ``/admin`` distinctly.
    """
    decoded = _fully_unquote(path or "/")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    decoded = re.sub(r"/+", "/", decoded)
    trailing = decoded.endswith("/") and decoded != "/"
    norm = posixpath.normpath(decoded)
    if not norm.startswith("/"):
        norm = "/" + norm
    if trailing and norm != "/" and not norm.endswith("/"):
        norm += "/"
    return norm


def _normalize_entry_path(path_raw: str) -> tuple[str, bool]:
    glob = path_raw.endswith("*")
    raw = path_raw[:-1] if glob else path_raw
    if not raw.startswith("/"):
        raw = "/" + raw
    decoded = _fully_unquote(raw)
    decoded = re.sub(r"/+", "/", decoded)
    if glob:
        trailing = decoded.endswith("/")
        norm = posixpath.normpath(decoded) if decoded != "/" else "/"
        if trailing and not norm.endswith("/"):
            norm += "/"
        return norm, True
    norm = posixpath.normpath(decoded)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm, False


def _normalize_hostname(host: str) -> tuple[str, bool]:
    wildcard = False
    if host.startswith("*."):
        wildcard = True
        host = host[2:]
    if "*" in host:
        raise ScopeError(f"wildcard is only allowed as a leading '*.' (got {host!r})")
    if not host:
        raise ScopeError("empty hostname in scope entry")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:  # pragma: no cover - defensive
            raise ScopeError(f"invalid international hostname {host!r}") from exc
    host = host.lower().rstrip(".")
    if not _HOST_RE.match(host):
        raise ScopeError(f"invalid hostname in scope entry: {host!r}")
    return host, wildcard


def parse_scope_entry(raw: str) -> ScopeEntry:
    """Parse one scope entry string into a :class:`ScopeEntry`."""
    if not isinstance(raw, str):
        raise ScopeError(f"scope entries must be strings, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        raise ScopeError("empty scope entry")
    if any(ch.isspace() for ch in text):
        raise ScopeError(f"whitespace is not allowed in scope entry {raw!r}")

    # Bare IP or CIDR (also catches things like "10.0.0.0/8").
    try:
        network = ipaddress.ip_network(text, strict=False)
        return ScopeEntry(raw=text, network=network)
    except ValueError:
        pass

    scheme: str | None = None
    port: int | None = None
    path_raw: str | None = None

    if "://" in text:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeError(f"unsupported scheme in scope entry {raw!r} (use http or https)")
        if parsed.username or parsed.password:
            raise ScopeError(f"credentials are not allowed in scope entry {raw!r}")
        if parsed.query or parsed.fragment:
            raise ScopeError(f"scope entries must not contain a query string or fragment: {raw!r}")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"invalid port in scope entry {raw!r}") from exc
        host_part = parsed.hostname or ""
        path_raw = parsed.path or None
    else:
        host_port = text
        if "/" in host_port:
            host_port, rest = host_port.split("/", 1)
            path_raw = "/" + rest
        if host_port.startswith("["):
            if "]" not in host_port:
                raise ScopeError(f"unbalanced brackets in scope entry {raw!r}")
            end = host_port.index("]")
            host_part = host_port[1:end]
            remainder = host_port[end + 1 :]
            if remainder:
                if not remainder.startswith(":") or not remainder[1:].isdigit():
                    raise ScopeError(f"invalid port in scope entry {raw!r}")
                port = int(remainder[1:])
        elif host_port.count(":") == 1:
            host_part, port_text = host_port.rsplit(":", 1)
            if not port_text.isdigit():
                raise ScopeError(f"invalid port in scope entry {raw!r}")
            port = int(port_text)
        elif host_port.count(":") > 1:
            raise ScopeError(
                f"invalid scope entry {raw!r}: bare IPv6 addresses must be CIDR (/128) or bracketed"
            )
        else:
            host_part = host_port

    host_part = host_part.strip().lower().rstrip(".")
    if not host_part:
        raise ScopeError(f"missing host in scope entry {raw!r}")

    network = None
    host: str | None = None
    wildcard = False
    try:
        addr = ipaddress.ip_address(host_part)
        network = ipaddress.ip_network(addr)
    except ValueError:
        host, wildcard = _normalize_hostname(host_part)

    if port is not None and not (1 <= port <= 65535):
        raise ScopeError(f"port out of range in scope entry {raw!r}")

    path: str | None = None
    path_glob = False
    if path_raw not in (None, "", "/"):
        path, path_glob = _normalize_entry_path(path_raw)

    if wildcard and (scheme or port is not None or path is not None):
        raise ScopeError(
            f"wildcard entry {raw!r} cannot include a scheme, port or path; use '*.host' only"
        )

    return ScopeEntry(
        raw=text,
        host=host,
        wildcard=wildcard,
        network=network,
        scheme=scheme,
        port=port,
        path=path,
        path_glob=path_glob,
    )


def _entry_matches_host(entry: ScopeEntry, host: str) -> bool:
    host = _canon_host(host)
    if not host:
        return False
    if entry.network is not None:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return addr.version == entry.network.version and addr in entry.network
    if entry.host is None:
        return False
    if entry.wildcard:
        return host.endswith("." + entry.host)
    return host == entry.host


def entry_matches_url(entry: ScopeEntry, url: str) -> bool:
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = _canon_host(parsed.hostname or "")
    except ValueError:
        return False
    if not host or not _entry_matches_host(entry, host):
        return False
    if entry.scheme is not None and scheme != entry.scheme:
        return False
    if entry.port is not None:
        try:
            effective = parsed.port
        except ValueError:
            return False
        if effective is None:
            effective = 443 if scheme == "https" else 80
        if effective != entry.port:
            return False
    if entry.path is not None:
        norm = _normalize_url_path(parsed.path or "/")
        if entry.path_glob:
            if not norm.startswith(entry.path):
                return False
        elif entry.path != "/":
            prefix = entry.path.rstrip("/")
            if not (norm == prefix or norm.startswith(prefix + "/")):
                return False
    return True


def entry_covers_host(entry: ScopeEntry, host: str) -> bool:
    """Public helper used by the guard for private-IP decisions."""
    return _entry_matches_host(entry, host)


def _policy_evaluate_url(self: ScopePolicy, url: str) -> ScopeDecision:
    for entry in self.out_of_scope:
        if entry_matches_url(entry, url):
            return ScopeDecision(
                allowed=False,
                kind="out_of_scope",
                reason=f"URL matches out_of_scope rule {entry.raw!r}",
                entry=entry,
            )
    for entry in self.in_scope:
        if entry_matches_url(entry, url):
            return ScopeDecision(
                allowed=True,
                kind="in_scope",
                reason=f"URL matches in_scope rule {entry.raw!r}",
                entry=entry,
            )
    return ScopeDecision(
        allowed=False,
        kind="not_in_scope",
        reason="URL does not match any in_scope rule",
    )


def _policy_evaluate_host(self: ScopePolicy, host: str) -> ScopeDecision:
    host = _canon_host(host)
    if not host:
        return ScopeDecision(allowed=False, kind="invalid", reason="empty host")
    for entry in self.out_of_scope:
        if _entry_matches_host(entry, host):
            return ScopeDecision(
                allowed=False,
                kind="out_of_scope",
                reason=f"host matches out_of_scope rule {entry.raw!r}",
                entry=entry,
            )
    for entry in self.in_scope:
        if entry.scheme is None and entry.port is None and entry.path is None and _entry_matches_host(entry, host):
            return ScopeDecision(
                allowed=True,
                kind="in_scope",
                reason=f"host matches in_scope rule {entry.raw!r}",
                entry=entry,
            )
    # Host-only match for rules that also carry scheme/port/path: still useful
    # for DNS/TLS style operations, but HTTP must use evaluate_url().
    for entry in self.in_scope:
        if _entry_matches_host(entry, host):
            return ScopeDecision(
                allowed=True,
                kind="in_scope",
                reason=f"host matches in_scope rule {entry.raw!r} (restrictions apply to URL checks)",
                entry=entry,
            )
    return ScopeDecision(
        allowed=False,
        kind="not_in_scope",
        reason="host does not match any in_scope rule",
    )


def _policy_is_discovery_root(self: ScopePolicy, host: str) -> bool:
    """True when ``host`` is a base name the policy enumerates under.

    ``*.example.com`` allows discovery queries rooted at ``example.com`` even
    though the apex itself is not a valid HTTP target.
    """
    host = _canon_host(host)
    if not host:
        return False
    for entry in self.out_of_scope:
        if _entry_matches_host(entry, host):
            return False
    for entry in self.in_scope:
        if entry.network is not None or entry.host is None:
            continue
        if entry.host == host:
            return True
    return False


def _url_host(entry: ScopeEntry) -> str | None:
    if entry.host:
        return entry.host
    if entry.network is not None and entry.network.num_addresses == 1:
        addr = entry.network.network_address
        return f"[{addr}]" if addr.version == 6 else str(addr)
    return None


def _policy_base_targets(self: ScopePolicy) -> list[str]:
    """Infer starting targets from in_scope entries."""
    targets: list[str] = []
    for entry in self.in_scope:
        if entry.network is not None and entry.scheme is None and entry.port is None and entry.path is None:
            continue  # bare IP/CIDR rule: nothing to enumerate or probe automatically
        if entry.wildcard:
            assert entry.host is not None
            target = entry.host
        elif entry.scheme is not None or entry.port is not None or entry.path is not None:
            host = _url_host(entry)
            if host is None:
                continue
            scheme = entry.scheme or "https"
            port = f":{entry.port}" if entry.port is not None else ""
            path = entry.path or "/"
            if entry.path_glob and not path.endswith("/"):
                # glob prefix like /api/ -> probing /api/ is the closest allowed sample
                path = path + "/"
            target = f"{scheme}://{host}{port}{path}"
        elif entry.host is not None:
            target = entry.host
        else:
            continue
        if target not in targets:
            targets.append(target)
    return targets


ScopePolicy.evaluate_url = _policy_evaluate_url  # type: ignore[attr-defined]
ScopePolicy.evaluate_host = _policy_evaluate_host  # type: ignore[attr-defined]
ScopePolicy.is_discovery_root = _policy_is_discovery_root  # type: ignore[attr-defined]
ScopePolicy.base_targets = _policy_base_targets  # type: ignore[attr-defined]


def _parse_entry_list(raw: object, field_name: str) -> list[ScopeEntry]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ScopeError(f"'{field_name}' must be a list of strings")
    entries: list[ScopeEntry] = []
    for item in raw:
        try:
            entries.append(parse_scope_entry(item))
        except ScopeError as exc:
            raise ScopeError(f"{field_name}: {exc}") from exc
    return entries


def _as_bool(value: object, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "yes", "1", "on"):
            return True
        if lowered in ("false", "no", "0", "off"):
            return False
    raise ScopeError(f"'{name}' must be true or false")


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'()*+\-.^_`|~0-9A-Za-z]+$")


def _parse_header_map(raw: object, field_name: str, *, cookie: bool = False) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ScopeError(f"{field_name} must be a mapping of names to values")
    out: dict[str, str] = {}
    name_re = _COOKIE_NAME_RE if cookie else _HEADER_NAME_RE
    for key, value in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise ScopeError(f"{field_name} names must be non-empty strings")
        name = key.strip()
        if any(ch in name for ch in "\r\n") or ":" in name or (cookie and ";" in name):
            raise ScopeError(f"invalid name {key!r} in {field_name}")
        if not name_re.match(name):
            raise ScopeError(f"invalid name {key!r} in {field_name}")
        if isinstance(value, (dict, list)):
            raise ScopeError(f"{field_name}.{name} must be a plain string value")
        if value is None:
            value = ""
        text = str(value)
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
            raise ScopeError(f"{field_name}.{name} must not contain control characters or newlines")
        if cookie and ";" in text:
            raise ScopeError(f"cookie {name!r} value must not contain ';'")
        out[name] = text
    return out


def _parse_auth_profiles(raw: object) -> dict[str, AuthProfile]:
    """Parse the optional ``auth`` scope section into named profiles.

    Both the nested canonical form and the flat shorthand are accepted::

        auth:
          profiles:
            user: {headers: {...}, cookies: {...}}
            admin: {headers: {...}}

        auth:
          user: {cookies: {session: "..."}}
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ScopeError("'auth' must be a mapping of profile names to profile definitions")
    if "profiles" in raw:
        extra = set(raw) - {"profiles"}
        if extra:
            raise ScopeError(
                "unknown key(s) in 'auth': " + ", ".join(sorted(str(k) for k in extra))
                + " (use 'auth.profiles' for named profiles)"
            )
        raw = raw.get("profiles")
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            raise ScopeError("'auth.profiles' must be a mapping of profile names to profiles")

    profiles: dict[str, AuthProfile] = {}
    for raw_name, definition in raw.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ScopeError("auth profile names must be non-empty strings")
        name = raw_name.strip()
        if name in profiles:
            raise ScopeError(f"duplicate auth profile name: {name!r}")
        if definition is None:
            definition = {}
        if not isinstance(definition, dict):
            raise ScopeError(f"auth profile {name!r} must be a mapping")
        unknown = set(definition) - {"headers", "cookies", "description"}
        if unknown:
            raise ScopeError(
                f"unknown key(s) in auth profile {name!r}: {', '.join(sorted(str(k) for k in unknown))}"
            )
        headers = _parse_header_map(definition.get("headers"), f"auth.profiles.{name}.headers")
        raw_cookies = definition.get("cookies")
        if isinstance(raw_cookies, str):
            cookie_map: dict[str, object] = {}
            for part in raw_cookies.split(";"):
                part = part.strip()
                if not part:
                    continue
                if "=" not in part:
                    raise ScopeError(
                        f"auth.profiles.{name}.cookies entries must be 'name=value' pairs"
                    )
                cname, cvalue = part.split("=", 1)
                cookie_map[cname.strip()] = cvalue.strip()
            raw_cookies = cookie_map
        cookies = _parse_header_map(
            raw_cookies, f"auth.profiles.{name}.cookies", cookie=True
        )
        raw_description = definition.get("description")
        if raw_description is not None and not isinstance(raw_description, str):
            raise ScopeError(f"auth profile {name!r} description must be a string")
        description = raw_description or ""
        profiles[name] = AuthProfile(name=name, headers=headers, cookies=cookies, description=description)
    return profiles


_KNOWN_SCOPE_KEYS = frozenset(
    {
        "program",
        "platform",
        "engagement",
        "authorized_by",
        "in_scope",
        "out_of_scope",
        "forbidden",
        "forbidden_methods",
        "rate_limit",
        "block_private_ips",
        "active_testing",
        "auth",
    }
)


def load_scope_dict(data: object, source_path: str = "") -> ScopePolicy:
    if not isinstance(data, dict):
        raise ScopeError("scope file must contain a YAML mapping")
    unknown = set(data) - _KNOWN_SCOPE_KEYS
    if unknown:
        raise ScopeError(
            f"unknown scope key(s): {', '.join(sorted(str(k) for k in unknown))}"
        )
    in_scope = _parse_entry_list(data.get("in_scope"), "in_scope")
    if not in_scope:
        raise ScopeError("scope must define a non-empty 'in_scope' list")
    out_of_scope = _parse_entry_list(data.get("out_of_scope"), "out_of_scope")

    forbidden_raw = data.get("forbidden") or []
    if not isinstance(forbidden_raw, list):
        raise ScopeError("'forbidden' must be a list of category names")
    forbidden = [str(item).strip().lower() for item in forbidden_raw if str(item).strip()]

    methods_raw = data.get("forbidden_methods")
    if methods_raw is None:
        forbidden_methods = ["DELETE", "CONNECT", "TRACE"]
    else:
        if not isinstance(methods_raw, list):
            raise ScopeError("'forbidden_methods' must be a list of HTTP methods")
        forbidden_methods = [str(m).strip().upper() for m in methods_raw if str(m).strip()]

    rl_raw = data.get("rate_limit") or {}
    if not isinstance(rl_raw, dict):
        raise ScopeError("'rate_limit' must be a mapping")
    rps = rl_raw.get("requests_per_second", rl_raw.get("max_requests_per_second", 5))
    try:
        rate = RateLimitConfig(
            requests_per_second=float(rps),
            concurrency=int(rl_raw.get("concurrency", 4)),
            max_requests=int(rl_raw.get("max_requests", 2000)),
        )
    except (TypeError, ValueError) as exc:
        raise ScopeError("rate_limit values must be numbers") from exc
    if rate.requests_per_second <= 0 or rate.concurrency < 1 or rate.max_requests < 1:
        raise ScopeError("rate_limit values must be positive")

    auth_profiles = _parse_auth_profiles(data.get("auth"))

    return ScopePolicy(
        program=str(data.get("program") or "Unnamed program"),
        in_scope=in_scope,
        out_of_scope=out_of_scope,
        forbidden=forbidden,
        forbidden_methods=forbidden_methods,
        rate_limit=rate,
        block_private_ips=_as_bool(data.get("block_private_ips", True), "block_private_ips"),
        active_testing=_as_bool(data.get("active_testing", False), "active_testing"),
        authorized_by=str(data.get("authorized_by") or ""),
        engagement=str(data.get("engagement") or ""),
        platform=str(data.get("platform") or ""),
        source_path=source_path,
        auth_profiles=auth_profiles,
    )


def load_scope(path: str | Path) -> ScopePolicy:
    scope_path = Path(path)
    if not scope_path.exists():
        raise ScopeError(f"scope file not found: {scope_path}")
    try:
        data = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScopeError(f"could not parse scope file {scope_path}: {exc}") from exc
    return load_scope_dict(data, source_path=str(scope_path))
