from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from scanner.engine import scan_target
from scanner.guard import GuardError
from scanner.models import ScanReport

GRADE_ORDER = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-auditor",
        description="Security Header & TLS Posture Auditor",
    )
    parser.add_argument("url", help="Target URL to scan (https:// added if scheme is omitted)")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Output the full report as JSON")
    parser.add_argument(
        "--min-grade",
        choices=sorted(GRADE_ORDER.keys(), key=lambda g: -GRADE_ORDER[g]),
        help="Exit with code 2 if the resulting grade is lower than this threshold",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP/TLS timeout in seconds (default: 5.0)")
    return parser


def _grade_passed(grade: str, min_grade: str) -> bool:
    return GRADE_ORDER.get(grade.upper(), 0) >= GRADE_ORDER[min_grade.upper()]


def _print_human(report: ScanReport) -> None:
    print(f"Target:     {report.target_url}")
    print(f"Normalized: {report.normalized_url}")
    print(f"Grade:      {report.grade} ({report.score}/100)")

    if report.warnings:
        print("\nWarnings:")
        for warning in report.warnings:
            print(f"- {warning}")

    print("\nHeader checks:")
    for finding in report.headers:
        status = "PASS" if finding.passed else "FAIL"
        print(f"- [{status}] {finding.name} ({finding.severity}): {finding.summary}")
        if not finding.passed and finding.remediation_snippet:
            print("  Fix:")
            for line in finding.remediation_snippet.splitlines():
                print(f"    {line}")

    print("\nCookies:")
    if not report.cookies:
        print("- No cookies observed.")
    for cookie in report.cookies:
        status = "OK" if not cookie.issues else "ISSUES"
        flags = f"Secure={cookie.secure} HttpOnly={cookie.httponly} SameSite={cookie.samesite or 'missing'}"
        print(f"- [{status}] {cookie.name}: {flags}")
        for issue in cookie.issues:
            print(f"  - {issue}")

    print("\nTLS:")
    if report.tls is None:
        print("- No TLS summary (target may be HTTP or scan did not run TLS).")
    else:
        tls = report.tls
        status = "OK" if tls.ok else "FAIL"
        print(f"- Status: {status}")
        if tls.protocol:
            print(f"- Protocol: {tls.protocol}")
        if tls.cipher:
            print(f"- Cipher: {tls.cipher}")
        if tls.certificate_subject:
            print(f"- Subject: {tls.certificate_subject}")
        if tls.certificate_issuer:
            print(f"- Issuer: {tls.certificate_issuer}")
        if tls.certificate_expires_at:
            print(f"- Expires: {tls.certificate_expires_at}")
        if tls.days_until_expiry is not None:
            print(f"- Days until expiry: {tls.days_until_expiry}")
        if tls.hostname_matches is not None:
            print(f"- Hostname matches: {tls.hostname_matches}")
        if tls.error:
            print(f"- Error: {tls.error}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = scan_target(args.url, timeout=args.timeout)
    except GuardError as exc:
        message = f"Invalid target: {exc}"
        if args.json_output:
            print(json.dumps({"error": message}, indent=2))
        else:
            print(message, file=sys.stderr)
        return 2
    except Exception as exc:
        message = f"Scan failed: {exc}"
        if args.json_output:
            print(json.dumps({"error": message}, indent=2))
        else:
            print(message, file=sys.stderr)
        return 2

    if args.json_output:
        print(json.dumps(report.model_dump(), indent=2))
    else:
        _print_human(report)

    if args.min_grade and not _grade_passed(report.grade, args.min_grade):
        if not args.json_output:
            print(
                f"\nResult: FAIL (grade {report.grade} is below required minimum {args.min_grade})",
                file=sys.stderr,
            )
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
