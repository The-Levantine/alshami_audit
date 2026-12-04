from __future__ import annotations

from typing import Mapping

from .models import CheckFinding


def _normalize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for key, value in headers.items():
        if key is None:
            continue
        normalized[str(key).lower()] = str(value)
    return normalized


def _get(headers: Mapping[str, str], name: str) -> str | None:
    return headers.get(name.lower())


def _hsts_max_age(value: str) -> int | None:
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().lower() == "max-age":
                try:
                    return int(v.strip())
                except ValueError:
                    return None
    return None


def analyze_security_headers(headers: Mapping[str, str]) -> list[CheckFinding]:
    """Analyze HTTP response headers for common security posture issues."""
    normalized = _normalize_headers(headers)
    findings: list[CheckFinding] = []

    # 1. Content-Security-Policy
    csp = _get(normalized, "Content-Security-Policy")
    if csp is None or not csp.strip():
        findings.append(
            CheckFinding(
                name="Content-Security-Policy",
                passed=False,
                severity="high",
                summary="Content-Security-Policy header is missing.",
                remediation_snippet=(
                    "Nginx: add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\" always;\n"
                    "FastAPI/Starlette: response.headers['Content-Security-Policy'] = \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\""
                ),
            )
        )
    else:
        csp_l = csp.lower()
        issues: list[str] = []
        if "'unsafe-inline'" in csp_l or "'unsafe-eval'" in csp_l:
            issues.append("contains unsafe-inline/unsafe-eval directives")
        if "*" in csp_l:
            issues.append("contains wildcard (*) sources which may be overly broad")
        if issues:
            findings.append(
                CheckFinding(
                    name="Content-Security-Policy",
                    passed=False,
                    severity="medium",
                    summary="Content-Security-Policy is present but weak: " + "; ".join(issues) + ".",
                    remediation_snippet=(
                        "Nginx: tighten policy, e.g. add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\" always;\n"
                        "FastAPI/Starlette: response.headers['Content-Security-Policy'] = \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\""
                    ),
                )
            )
        else:
            findings.append(
                CheckFinding(
                    name="Content-Security-Policy",
                    passed=True,
                    severity="info",
                    summary="Content-Security-Policy header is present.",
                    remediation_snippet=None,
                )
            )

    # 2. Strict-Transport-Security
    hsts = _get(normalized, "Strict-Transport-Security")
    if hsts is None or not hsts.strip():
        findings.append(
            CheckFinding(
                name="Strict-Transport-Security",
                passed=False,
                severity="high",
                summary="Strict-Transport-Security header is missing.",
                remediation_snippet=(
                    "Nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
                    "FastAPI/Starlette: response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains' (serve over HTTPS only)."
                ),
            )
        )
    else:
        hsts_l = hsts.lower()
        max_age = _hsts_max_age(hsts)
        issues = []
        if max_age is None:
            issues.append("max-age is missing or invalid")
        elif max_age < 15552000:  # 180 days
            issues.append(f"max-age is short ({max_age})")
        if "includesubdomains" not in hsts_l:
            issues.append("includeSubDomains is missing")
        preload_note = ""
        if "preload" in hsts_l:
            preload_note = " Preload is present; only use preload if all subdomains are HTTPS-ready and you understand the long-term commitment."
        if issues:
            findings.append(
                CheckFinding(
                    name="Strict-Transport-Security",
                    passed=False,
                    severity="medium",
                    summary="Strict-Transport-Security is present but weak: " + "; ".join(issues) + "." + preload_note,
                    remediation_snippet=(
                        "Nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
                        "FastAPI/Starlette: response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'. "
                        "Add 'preload' only when you intentionally meet preload requirements."
                    ),
                )
            )
        else:
            summary = "Strict-Transport-Security header is present with a strong max-age and includeSubDomains."
            if preload_note:
                summary += preload_note
            findings.append(
                CheckFinding(
                    name="Strict-Transport-Security",
                    passed=True,
                    severity="info",
                    summary=summary,
                    remediation_snippet=None,
                )
            )

    # 3. X-Content-Type-Options
    xcto = _get(normalized, "X-Content-Type-Options")
    if xcto is None or xcto.strip().lower() != "nosniff":
        findings.append(
            CheckFinding(
                name="X-Content-Type-Options",
                passed=False,
                severity="medium",
                summary="X-Content-Type-Options is missing or not set to 'nosniff'.",
                remediation_snippet=(
                    "Nginx: add_header X-Content-Type-Options \"nosniff\" always;\n"
                    "FastAPI/Starlette: response.headers['X-Content-Type-Options'] = 'nosniff'"
                ),
            )
        )
    else:
        findings.append(
            CheckFinding(
                name="X-Content-Type-Options",
                passed=True,
                severity="info",
                summary="X-Content-Type-Options is correctly set to 'nosniff'.",
                remediation_snippet=None,
            )
        )

    # 4. X-Frame-Options
    xfo = _get(normalized, "X-Frame-Options")
    csp_has_frame_ancestors = "frame-ancestors" in (csp.lower() if csp else "")
    frame_note = " Also use CSP frame-ancestors for modern browser enforcement."
    if xfo is None or not xfo.strip():
        findings.append(
            CheckFinding(
                name="X-Frame-Options",
                passed=False,
                severity="medium",
                summary="X-Frame-Options header is missing." + frame_note,
                remediation_snippet=(
                    "Nginx: add_header X-Frame-Options \"DENY\" always;\n"
                    "FastAPI/Starlette: response.headers['X-Frame-Options'] = 'DENY'. "
                    "Prefer/also set CSP: frame-ancestors 'none'."
                ),
            )
        )
    else:
        val = xfo.strip().upper()
        allowed = {"DENY", "SAMEORIGIN"}
        # ALLOW-FROM is obsolete but may appear; treat as weak/legacy.
        if val in allowed:
            summary = f"X-Frame-Options is set to '{val}'."
            if not csp_has_frame_ancestors:
                summary += frame_note
            else:
                summary += " CSP frame-ancestors is also present."
            findings.append(
                CheckFinding(
                    name="X-Frame-Options",
                    passed=True,
                    severity="info",
                    summary=summary,
                    remediation_snippet=None,
                )
            )
        else:
            findings.append(
                CheckFinding(
                    name="X-Frame-Options",
                    passed=False,
                    severity="medium",
                    summary=f"X-Frame-Options has a weak or legacy value ('{xfo.strip()}')." + frame_note,
                    remediation_snippet=(
                        "Nginx: add_header X-Frame-Options \"DENY\" always;\n"
                        "FastAPI/Starlette: response.headers['X-Frame-Options'] = 'DENY'. "
                        "Use CSP frame-ancestors for modern control."
                    ),
                )
            )

    # 5. Referrer-Policy
    rp = _get(normalized, "Referrer-Policy")
    unsafe_rp = {
        "unsafe-url",
        "no-referrer-when-downgrade",
        "",
    }
    if rp is None or not rp.strip():
        findings.append(
            CheckFinding(
                name="Referrer-Policy",
                passed=False,
                severity="medium",
                summary="Referrer-Policy header is missing.",
                remediation_snippet=(
                    "Nginx: add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
                    "FastAPI/Starlette: response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'"
                ),
            )
        )
    else:
        # Referrer-Policy can be a comma-separated list; browsers use last recognized.
        tokens = [t.strip().lower() for t in rp.split(",") if t.strip()]
        effective = tokens[-1] if tokens else ""
        if effective in unsafe_rp:
            findings.append(
                CheckFinding(
                    name="Referrer-Policy",
                    passed=False,
                    severity="medium",
                    summary=f"Referrer-Policy is overly permissive ('{rp.strip()}').",
                    remediation_snippet=(
                        "Nginx: add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
                        "FastAPI/Starlette: response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'"
                    ),
                )
            )
        else:
            findings.append(
                CheckFinding(
                    name="Referrer-Policy",
                    passed=True,
                    severity="info",
                    summary=f"Referrer-Policy is set to '{rp.strip()}'.",
                    remediation_snippet=None,
                )
            )

    # 6. Permissions-Policy
    pp = _get(normalized, "Permissions-Policy")
    if pp is None or not pp.strip():
        findings.append(
            CheckFinding(
                name="Permissions-Policy",
                passed=False,
                severity="low",
                summary="Permissions-Policy header is missing.",
                remediation_snippet=(
                    "Nginx: add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;\n"
                    "FastAPI/Starlette: response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()' (tailor to app needs)."
                ),
            )
        )
    else:
        findings.append(
            CheckFinding(
                name="Permissions-Policy",
                passed=True,
                severity="info",
                summary="Permissions-Policy header is present.",
                remediation_snippet=None,
            )
        )

    # 7. X-XSS-Protection
    xxp = _get(normalized, "X-XSS-Protection")
    if xxp is not None and xxp.strip():
        findings.append(
            CheckFinding(
                name="X-XSS-Protection",
                passed=False,
                severity="low",
                summary=(
                    f"X-XSS-Protection is present ('{xxp.strip()}'). This legacy header is ignored by modern browsers "
                    "and can introduce quirks in older ones; rely on a strong Content-Security-Policy instead."
                ),
                remediation_snippet=(
                    "Nginx: add_header X-XSS-Protection \"0\" always; (or remove it) and enforce a strong Content-Security-Policy;\n"
                    "FastAPI/Starlette: response.headers['X-XSS-Protection'] = '0' and rely on CSP."
                ),
            )
        )
    else:
        findings.append(
            CheckFinding(
                name="X-XSS-Protection",
                passed=True,
                severity="info",
                summary="Legacy X-XSS-Protection header is not present; CSP is the modern control.",
                remediation_snippet=None,
            )
        )

    return findings


def evaluate_headers(headers: Mapping[str, str]) -> list[CheckFinding]:
    """Backward-compatible alias for analyze_security_headers."""
    return analyze_security_headers(headers)

