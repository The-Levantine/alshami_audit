from __future__ import annotations

from typing import Any, Iterable, Mapping

from .models import CookieFinding


def _split_set_cookie_header(value: str) -> list[str]:
    """Split a combined Set-Cookie header value into individual cookies.

    This avoids splitting on commas that appear in Expires attributes.
    """
    cookies: list[str] = []
    start = 0
    i = 0
    length = len(value)
    while i < length:
        if value[i] == ",":
            segment = value[start:i]
            remainder = value[i + 1 :]
            segment_l = segment.lower()
            remainder_l = remainder.lstrip()

            # Case 1: comma inside Expires=Wed, 21 Oct ... (weekday before comma)
            if "expires=" in segment_l and "gmt" not in segment_l.split("expires=")[-1]:
                # The Expires attribute value is still in progress; don't split.
                i += 1
                continue

            # Case 2: defensive - remainder begins with a weekday token that continues an Expires date
            # (handles unusual formatting).
            if "expires=" in segment_l and remainder_l.startswith(
                ("Mon,", "Tue,", "Wed,", "Thu,", "Fri,", "Sat,", "Sun,")
            ):
                i += 1
                continue

            cookie = segment.strip()
            if cookie:
                cookies.append(cookie)
            start = i + 1
        i += 1
    tail = value[start:].strip()
    if tail:
        cookies.append(tail)
    return cookies


def _collect_set_cookie_values(
    set_cookie_headers: list[str] | str | Mapping[str, Any] | None,
) -> list[str]:
    if set_cookie_headers is None:
        return []

    values: list[str] = []

    # Mapping-like (e.g., dict of headers or a response-like object with .get)
    if isinstance(set_cookie_headers, Mapping):
        # Try common case-insensitive lookups.
        raw: Any = None
        for key in ("set-cookie", "Set-Cookie", "SET-COOKIE"):
            if key in set_cookie_headers:
                raw = set_cookie_headers[key]
                break
        if raw is None:
            # Fallback: case-insensitive scan
            for k, v in set_cookie_headers.items():
                if str(k).lower() == "set-cookie":
                    raw = v
                    break
        if raw is None:
            return []
        if isinstance(raw, (list, tuple)):
            for item in raw:
                if item is None:
                    continue
                if isinstance(item, str):
                    # Some frameworks may hand a list containing combined strings.
                    values.extend(_split_set_cookie_header(item))
                else:
                    values.append(str(item))
            return [v for v in values if v.strip()]
        if isinstance(raw, str):
            return _split_set_cookie_header(raw)
        return [str(raw)]

    # Single string
    if isinstance(set_cookie_headers, str):
        return _split_set_cookie_header(set_cookie_headers)

    # Iterable of strings/values
    if isinstance(set_cookie_headers, Iterable):
        for item in set_cookie_headers:
            if item is None:
                continue
            if isinstance(item, str):
                # A single header value may contain multiple cookies in some adapters.
                split = _split_set_cookie_header(item)
                # Heuristic: if it looks like multiple cookies, use split; otherwise keep as-is.
                if len(split) > 1:
                    values.extend(split)
                else:
                    values.append(item.strip())
            else:
                values.append(str(item))
        return [v for v in values if v.strip()]

    return [str(set_cookie_headers)]


def _parse_cookie(cookie_str: str) -> CookieFinding:
    parts = [p for p in (segment.strip() for segment in cookie_str.split(";")) if p]
    if not parts:
        return CookieFinding(name="<unknown>", issues=["Cookie header is empty or malformed."])

    name_value = parts[0]
    if "=" in name_value:
        name, _value = name_value.split("=", 1)
        name = name.strip() or "<unnamed>"
    else:
        # Malformed, but keep best-effort name.
        name = name_value.strip() or "<unnamed>"

    secure = False
    httponly = False
    samesite: str | None = None
    issues: list[str] = []

    for attr in parts[1:]:
        if "=" in attr:
            attr_name, attr_value = attr.split("=", 1)
            attr_name_l = attr_name.strip().lower()
            attr_value_s = attr_value.strip()
        else:
            attr_name_l = attr.strip().lower()
            attr_value_s = ""

        if attr_name_l == "secure":
            secure = True
        elif attr_name_l == "httponly":
            httponly = True
        elif attr_name_l == "samesite":
            samesite = attr_value_s or "True"

    if not secure:
        issues.append("Missing Secure attribute; cookie may be sent over HTTP.")
    if not httponly:
        issues.append("Missing HttpOnly attribute; cookie may be accessible to JavaScript.")
    if samesite is None:
        issues.append("Missing SameSite attribute; cookie may be sent in cross-site contexts.")
    else:
        samesite_norm = samesite.strip().lower()
        if samesite_norm not in {"lax", "strict", "none"}:
            issues.append(f"SameSite has an unrecognized value ('{samesite}').")
        if samesite_norm == "none" and not secure:
            issues.append("SameSite=None requires the Secure attribute.")

    return CookieFinding(
        name=name,
        secure=secure,
        httponly=httponly,
        samesite=samesite,
        issues=issues,
    )


def analyze_cookies(
    set_cookie_headers: list[str] | str | Mapping[str, Any] | None,
) -> list[CookieFinding]:
    """Analyze Set-Cookie headers for common security flag issues."""
    findings: list[CookieFinding] = []
    for cookie_str in _collect_set_cookie_values(set_cookie_headers):
        findings.append(_parse_cookie(cookie_str))
    return findings


def evaluate_cookies(set_cookie_headers: list[str] | str | Mapping[str, Any] | None) -> list[CookieFinding]:
    """Backward-compatible alias for analyze_cookies."""
    return analyze_cookies(set_cookie_headers)

