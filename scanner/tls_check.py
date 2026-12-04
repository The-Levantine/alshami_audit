from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from .models import TlsSummary


def _format_name(name_obj: Any) -> str | None:
    if not name_obj:
        return None
    # name_obj is usually a tuple of RDN tuples: ((('commonName', 'example.com'),), ...)
    parts: list[str] = []
    try:
        for rdn in name_obj:
            for attr in rdn:
                if isinstance(attr, (tuple, list)) and len(attr) == 2:
                    key, value = attr
                    parts.append(f"{key}={value}")
    except Exception:
        return None
    return ", ".join(parts) if parts else None


def _extract_sans(cert: dict[str, Any]) -> list[str]:
    sans: list[str] = []
    for typ, value in cert.get("subjectAltName", []) or []:
        if isinstance(typ, str) and isinstance(value, str):
            sans.append(f"{typ}:{value}")
    return sans


def _parse_not_after(cert: dict[str, Any]) -> tuple[str | None, int | None]:
    not_after = cert.get("notAfter")
    if not isinstance(not_after, str) or not not_after.strip():
        return None, None
    try:
        # ssl cert dates are typically like 'Jun  5 12:00:00 2026 GMT'
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return not_after, None
    now = datetime.now(timezone.utc)
    days_remaining = int((expires - now).total_seconds() // 86400)
    return expires.isoformat(), days_remaining


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> TlsSummary:
    """Inspect TLS configuration/certificate for a host with strict timeouts."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                cipher_info = ssock.cipher() or ()
                protocol = ssock.version()
                cipher_name = cipher_info[0] if len(cipher_info) > 0 else None
                expires_at, days_remaining = _parse_not_after(cert)
                sans = _extract_sans(cert)
                subject = _format_name(cert.get("subject"))
                issuer = _format_name(cert.get("issuer"))
                if sans:
                    # Include SANs in subject summary for visibility (compact).
                    san_preview = ", ".join(sans[:5])
                    if len(sans) > 5:
                        san_preview += f", ... (+{len(sans) - 5} more)"
                    subject = f"{subject} | SANs: {san_preview}" if subject else f"SANs: {san_preview}"

                return TlsSummary(
                    ok=True,
                    protocol=protocol,
                    cipher=cipher_name,
                    certificate_subject=subject,
                    certificate_issuer=issuer,
                    certificate_expires_at=expires_at,
                    days_until_expiry=days_remaining,
                    hostname_matches=True,
                    error=None,
                )
    except ssl.SSLCertVerificationError as exc:
        # We may still report partial info is unavailable because handshake failed verification.
        return TlsSummary(
            ok=False,
            hostname_matches=False if "hostname" in str(exc).lower() else None,
            error=f"TLS certificate verification failed: {exc}",
        )
    except (socket.timeout, TimeoutError) as exc:
        return TlsSummary(ok=False, error=f"TLS connection timed out: {exc}")
    except (ssl.SSLError, OSError, ValueError) as exc:
        return TlsSummary(ok=False, error=f"TLS inspection failed: {exc}")


def check_tls(host: str, port: int = 443, timeout: float = 5.0) -> TlsSummary:
    """Backward-compatible alias for inspect_tls."""
    return inspect_tls(host, port=port, timeout=timeout)
