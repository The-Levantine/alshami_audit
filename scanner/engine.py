from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

import httpx

from .cookies import analyze_cookies
from .guard import GuardedTarget, validate_and_resolve_target
from .headers import analyze_security_headers
from .models import CheckFinding, CookieFinding, ScanReport, TlsSummary
from .tls_check import inspect_tls


class SupportsResponse(Protocol):
    headers: Mapping[str, Any]
    text: str
    url: Any


@dataclass(frozen=True)
class FetchResult:
    headers: dict[str, str]
    set_cookies: list[str]
    body_text: str
    final_url: str


FetchFn = Callable[[str, float, int], FetchResult]
TlsFn = Callable[[str, int, float], TlsSummary]


DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_RESPONSE_BYTES = 64 * 1024


def _header_values(headers: Mapping[str, Any], name: str) -> list[str]:
    # httpx.Headers supports get_list; plain mappings may store a string or list.
    get_list = getattr(headers, "get_list", None)
    if callable(get_list):
        try:
            values = get_list(name)
            return [str(v) for v in values if v is not None]
        except Exception:
            pass

    # Case-insensitive scan for mappings.
    found: list[str] = []
    for k, v in headers.items():
        if str(k).lower() == name.lower():
            if isinstance(v, (list, tuple)):
                found.extend(str(item) for item in v if item is not None)
            elif v is not None:
                found.append(str(v))
    return found


def _flatten_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    flat: dict[str, str] = {}
    for k, v in headers.items():
        key = str(k)
        if isinstance(v, (list, tuple)):
            flat[key] = ", ".join(str(item) for item in v)
        else:
            flat[key] = str(v)
    return flat


def _default_fetch(url: str, timeout: float, max_bytes: int) -> FetchResult:
    # follow_redirects=False avoids silently drifting to a different host; caller sees final URL.
    with httpx.Client(follow_redirects=False, timeout=timeout) as client:
        response = client.get(url, headers={"User-Agent": "security-header-tls-auditor/0.1"})
        # Read a bounded amount of text for completeness; headers/cookies are the main signal.
        content = response.content[:max_bytes]
        try:
            body_text = content.decode(response.encoding or "utf-8", errors="replace")
        except LookupError:
            body_text = content.decode("utf-8", errors="replace")
        headers = _flatten_headers(response.headers)
        set_cookies = _header_values(response.headers, "set-cookie")
        final_url = str(response.url)
        # If server indicates more content, record via warning at engine level using length check.
        if len(response.content) > max_bytes:
            body_text += "\n[truncated]"
        return FetchResult(
            headers=headers,
            set_cookies=set_cookies,
            body_text=body_text,
            final_url=final_url,
        )


def _score_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _compute_score(
    header_findings: list[CheckFinding],
    cookie_findings: list[CookieFinding],
    tls: TlsSummary | None,
    scheme: str,
) -> int:
    # Deterministic weighted score.
    # Headers: 70 points total distributed by check weight.
    weights = {
        "Content-Security-Policy": 18,
        "Strict-Transport-Security": 14,
        "X-Content-Type-Options": 8,
        "X-Frame-Options": 8,
        "Referrer-Policy": 8,
        "Permissions-Policy": 7,
        "X-XSS-Protection": 7,
    }
    score = 0
    for finding in header_findings:
        weight = weights.get(finding.name, 0)
        if weight == 0:
            continue
        if finding.passed:
            score += weight
        elif finding.severity.lower() == "medium":
            score += weight // 2
        elif finding.severity.lower() == "low":
            score += weight // 3
        # high severity or missing -> 0 for that check

    # Cookies: 15 points. Deduct per issue, floor at 0.
    cookie_score = 15
    for cookie in cookie_findings:
        # Deduct 3 per issue, cap per cookie to avoid runaway.
        cookie_score -= min(len(cookie.issues) * 3, 9)
    if cookie_findings:
        score += max(0, cookie_score)
    else:
        # No cookies observed is neutral-good.
        score += 15

    # TLS: 15 points for HTTPS targets.
    if scheme == "https":
        if tls is None:
            tls_score = 0
        elif tls.ok:
            tls_score = 15
            if tls.days_until_expiry is not None and tls.days_until_expiry < 0:
                tls_score = 0
            elif tls.days_until_expiry is not None and tls.days_until_expiry < 14:
                tls_score = 7
        else:
            tls_score = 0
        score += tls_score
    else:
        # HTTP target: TLS not applicable; allocate points to headers/cookies proportionally by capping at 85.
        # Keep deterministic by leaving as-is (max 85) and caller adds warning.
        pass

    return max(0, min(100, score))


def scan_target(
    raw_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    fetch_fn: FetchFn | None = None,
    tls_fn: TlsFn | None = None,
) -> ScanReport:
    """Scan a target URL for header/cookie/TLS posture.

    `fetch_fn` and `tls_fn` are injection seams for deterministic tests.
    """
    target: GuardedTarget = validate_and_resolve_target(raw_url)
    warnings: list[str] = []
    fetch = fetch_fn or _default_fetch
    tls_checker = tls_fn or inspect_tls

    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    try:
        result = fetch(target.normalized_url, timeout, max_response_bytes)
        headers = dict(result.headers)
        set_cookies = list(result.set_cookies)
        if result.final_url and result.final_url != target.normalized_url:
            warnings.append(f"Request returned a different final URL ({result.final_url}); redirects were not followed.")
        if "[truncated]" in result.body_text:
            warnings.append(f"Response body exceeded {max_response_bytes} bytes and was truncated for analysis.")
    except Exception as exc:
        warnings.append(f"HTTP fetch failed: {exc}")

    header_findings = analyze_security_headers(headers) if headers else analyze_security_headers({})
    cookie_findings = analyze_cookies(set_cookies)

    tls_summary: TlsSummary | None = None
    scheme = target.normalized_url.split(":", 1)[0].lower()
    if scheme == "https":
        try:
            tls_summary = tls_checker(target.host, target.port, timeout)
            if not tls_summary.ok and tls_summary.error:
                warnings.append(f"TLS inspection issue: {tls_summary.error}")
        except Exception as exc:  # defensive: tls_checker should not raise
            tls_summary = TlsSummary(ok=False, error=f"TLS inspection failed: {exc}")
            warnings.append(f"TLS inspection issue: {tls_summary.error}")
    else:
        warnings.append("Target uses HTTP (not HTTPS); TLS inspection was skipped.")

    score = _compute_score(header_findings, cookie_findings, tls_summary, scheme)
    grade = _score_grade(score)

    return ScanReport(
        target_url=target.original_url,
        normalized_url=target.normalized_url,
        grade=grade,
        score=score,
        headers=header_findings,
        cookies=cookie_findings,
        tls=tls_summary,
        warnings=warnings,
    )
