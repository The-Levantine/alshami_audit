# Security Header & TLS Posture Auditor

A small, self-hostable Python tool that audits a public web target for common security posture issues. It checks HTTP security headers, cookie flags, and basic TLS certificate/protocol details, then produces a deterministic score and grade with remediation snippets.

The same scanner core is shared by:
- a CLI (`python -m cli.main`)
- a FastAPI API (`/api/scan`, `/health`)
- a minimal web UI served by the API (`/`)

## What It Checks

### HTTP security headers
The scanner evaluates:
- `Content-Security-Policy` (missing/weak patterns like `unsafe-inline` or broad wildcards)
- `Strict-Transport-Security` (missing, short `max-age`, missing `includeSubDomains`; notes preload caution)
- `X-Content-Type-Options` (`nosniff`)
- `X-Frame-Options` (presence/value, with note to also use CSP `frame-ancestors`)
- `Referrer-Policy` (missing/overly permissive values)
- `Permissions-Policy` (missing)
- `X-XSS-Protection` (legacy header warning; modern browsers rely on CSP)

Each finding includes pass/fail status, severity, a summary, and an actionable remediation snippet (Nginx and FastAPI/Starlette examples).

### Cookie flags
For `Set-Cookie` headers, the scanner reports:
- `Secure` missing
- `HttpOnly` missing
- `SameSite` missing or unrecognized
- `SameSite=None` without `Secure`

Parsing handles multiple `Set-Cookie` headers and avoids breaking commas inside `Expires` dates.

### TLS posture (HTTPS targets)
For HTTPS targets, the scanner inspects:
- negotiated TLS protocol version
- negotiated cipher suite
- certificate subject/issuer summary (including SANs when available)
- certificate expiration timestamp
- days until expiry

TLS inspection uses strict timeouts and returns clean error summaries on failure. For plain HTTP targets, TLS is skipped with an explicit warning.

### Scoring
The engine computes a deterministic numeric score (`0-100`) and letter grade (`A-F`) from header/cookie/TLS results and collects non-fatal warnings (for example fetch/TLS issues).

## SSRF Protections and Safety Limits

This tool is intended for authorized testing only. Do not scan systems you do not own or have explicit permission to test.

Built-in request guardrails (`scanner/guard.py`):
- Trims input and prepends `https://` when a scheme is missing
- Allows only `http` and `https` schemes
- Rejects empty/malformed URLs and embedded credentials (`user:pass@host`)
- Resolves hostnames with `socket.getaddrinfo`
- Blocks targets that resolve to loopback, private (RFC1918), link-local (including `169.254.169.254`), reserved, multicast, or unspecified IP addresses (IPv4/IPv6)

Runtime safety limits:
- HTTP fetch uses a timeout (default 5 seconds)
- Response body is read with a bounded size (64 KB) for analysis
- Redirects are not followed automatically (final URL differences are reported as warnings)
- TLS inspection uses a socket timeout and clean error handling

These controls reduce SSRF risk, but they are not a substitute for network-level egress controls and proper deployment isolation.

## Project Layout

```text
scanner/    # Core scanner package (models, guard, header/cookie/tls checks, engine)
api/        # FastAPI app
cli/        # CLI entry point
web/        # Minimal static UI served by the API
tests/      # Unit tests
```

## Local Setup

### Prerequisites
- Python 3.10+ (3.11+ recommended)
- `pip`

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run Tests

```bash
python -m pytest -v
```

(On Windows PowerShell, the same command works after activating the venv.)

## Run the CLI

Human-readable output:

```bash
python -m cli.main https://example.com
```

JSON output:

```bash
python -m cli.main https://example.com --json
```

Fail CI/script when grade is below a threshold (exits with code `2` on failure/invalid target):

```bash
python -m cli.main https://example.com --min-grade B
```

Optional timeout (seconds):

```bash
python -m cli.main https://example.com --timeout 5
```

## Run the API + Web UI

Start the FastAPI server:

```bash
uvicorn api.main:app --reload
```

Then open:
- Web UI: `http://127.0.0.1:8000/`
- Health check: `http://127.0.0.1:8000/health`

API scan endpoint:

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

Example error behavior:
- Invalid/blocked targets return HTTP `400` with a clear `detail` message.

## Free / Student Hosting Options (No Secrets Required)

This project does not require API keys or secrets. If you deploy it, configure settings via environment/platform configuration and never commit credentials.

Possible free/student-friendly options:
- **GitHub Pages**: host only the static `web/` UI (you would need a separately hosted API endpoint; update the UI fetch URL accordingly).
- **Azure Static Web Apps (Student)**: host static frontend; pair with an API backend (Azure Functions or another API host) if needed.
- **Azure App Service (Student)**: host the FastAPI app + UI together (simple single deployment for this repo).
- **Azure Functions (Student)**: host the scan API as a function (requires an HTTP trigger wrapper/deployment config).

General deployment notes:
- Use HTTPS for the deployed app.
- Keep outbound network access restricted where possible (the scanner makes outbound requests to user-supplied targets).
- Set reasonable platform timeouts and logging; do not log sensitive data.
- Add authentication/rate limiting before exposing a public instance.

## Development Notes

- Scanner modules are typed and designed for small, testable units.
- `scan_target(...)` supports injected `fetch_fn` and `tls_fn` for deterministic tests without live network calls.
- No secrets are hardcoded in this repository. Keep `.venv/` and caches untracked (see `.gitignore`).
