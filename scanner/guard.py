from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import List
from urllib.parse import urlsplit, urlunsplit


class GuardError(ValueError):
    """Raised when a target URL is invalid or resolves to a blocked address."""


@dataclass(frozen=True)
class GuardedTarget:
    original_url: str
    normalized_url: str
    host: str
    port: int
    resolved_ips: List[str] = field(default_factory=list)


_ALLOWED_SCHEMES = {"http", "https"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def validate_and_resolve_target(raw_url: str) -> GuardedTarget:
    """Validate a user-supplied URL and ensure it does not target internal resources."""
    if not isinstance(raw_url, str):
        raise GuardError("URL must be a string.")

    candidate = raw_url.strip()
    if not candidate:
        raise GuardError("URL must not be empty.")

    # Prepend https:// if no scheme is present.
    if "://" not in candidate:
        candidate = f"https://{candidate}"

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise GuardError(f"Malformed URL: {exc}") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise GuardError("Only http and https URLs are allowed.")

    if not parts.hostname:
        raise GuardError("URL must include a hostname.")

    if parts.username or parts.password:
        raise GuardError("URLs with embedded credentials are not allowed.")

    host = parts.hostname.lower()

    # Reject obviously malformed hosts.
    if any(ch.isspace() for ch in host) or host.startswith(".") or host.endswith("."):
        raise GuardError("URL hostname is malformed.")

    try:
        port = parts.port
    except ValueError as exc:
        raise GuardError("URL port is invalid.") from exc
    if port is None:
        port = _DEFAULT_PORTS[scheme]

    # Normalize path/query/fragment minimally (keep path/query, drop fragment).
    path = parts.path or "/"
    normalized = urlunsplit((scheme, f"{host}:{port}" if port not in (80, 443) else host, path, parts.query, ""))

    resolved_ips: List[str] = []
    try:
        addrinfo = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise GuardError(f"Could not resolve hostname: {host}") from exc

    if not addrinfo:
        raise GuardError(f"Could not resolve hostname: {host}")

    seen: set[str] = set()
    for family, _socktype, _proto, _canonname, sockaddr in addrinfo:
        if family == socket.AF_INET:
            ip_str = sockaddr[0]
        elif family == socket.AF_INET6:
            ip_str = sockaddr[0]
        else:
            continue

        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise GuardError(f"Resolved to an invalid IP address: {ip_str}") from exc

        # Normalize IPv4-mapped IPv6 addresses for checking and reporting.
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped

        if _is_blocked_ip(ip_obj):
            raise GuardError(
                f"Target resolves to a blocked IP address ({ip_obj})."
            )

        ip_text = str(ip_obj)
        if ip_text not in seen:
            seen.add(ip_text)
            resolved_ips.append(ip_text)

    if not resolved_ips:
        raise GuardError("No supported IP addresses were resolved for the host.")

    return GuardedTarget(
        original_url=raw_url.strip(),
        normalized_url=normalized,
        host=host,
        port=port,
        resolved_ips=resolved_ips,
    )
