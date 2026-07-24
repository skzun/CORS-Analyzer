# CORS Analyzer

Automated CORS (Cross-Origin Resource Sharing) vulnerability scanner for Windows and Linux.
Detects misconfigurations using 186 test variants (38 origins x 5 HTTP methods), framework-specific bypass techniques,
real browser validation (Chromium, Firefox, WebKit), and three-tier exploitability classification.

## Architecture

```
app/
  core/
    analyzer.py          - Core CORS detection engine
    parser.py            - CORS header parsing utilities
    origin_generator.py  - Generates 38 test origins from target URL
    framework_detector.py - Server framework detection + bypass techniques
    api_discovery.py     - Automatic API endpoint discovery
    policy_grouper.py    - Endpoint grouping by CORS policy hash
    poc_generator.py     - Proof-of-concept HTML/JS generation
    classification.py    - Three-tier exploitability classification
  domain/
    entities/
      finding.py         - Finding, FindingType, Severity, ConfidenceLevel
      scan.py            - Scan and ScanConfig entities
    value_objects/
      origin.py          - Origin domain value object
      cors_header.py     - CORS header parsing
  adapters/
    http/
      httpx_client.py    - HTTP client (httpx-based)
    browser/
      playwright_client.py - Playwright multi-browser CORS validator
  services/
    scan_service.py      - Scan orchestration (API discovery, framework detection,
                           CORS testing, browser validation, policy grouping, PoC)
  gui/
    app.py               - Windows GUI (tkinter, filters, detail tabs)
  cli/
    main.py              - CLI interface (typer-based)
  config/
    settings.py          - Configuration management
```

## Features

### Multi-Method Testing

Each origin is tested across 5 HTTP methods (GET, POST, PUT, DELETE, PATCH) because servers
often apply different CORS policies per method. A server may reflect origins for GET but
enforce strict policies for PUT/DELETE, or vice-versa. OPTIONS preflight is tested separately.

### Detection Techniques (38 test origins per URL)

- **Origin Reflection** - Server echoes back any Origin header value
- **Prefix Match** - Domain accepted as subdomain prefix (domain.evil.com)
- **Suffix Match** - Domain accepted as suffix (evildomain.com)
- **Substring Match** - Partial domain match (omain.com)
- **Unescaped Dot** - Dot character not properly escaped in regex
- **Null Origin** - Server accepts "null" as valid origin (sandboxed iframe exploit)
- **Special Character Bypass** - 21 special characters (_ - " { } + ^ ` ! ~ ; | & ' ( ) * , $ = %0b) injected before .evil.com
- **Third-Party Trust** - Known third-party origins (github.io, codepen.io, etc.)
- **HTTP Trust HTTPS** - HTTPS endpoint trusts HTTP origin
- **Any Subdomain Trust** - Any subdomain of the target is accepted

### Framework-Specific Bypass

Detects 12 server frameworks from HTTP response headers:

| Framework | Bypass Techniques |
|-----------|------------------|
| Express/Node.js | Null byte injection (%00), prefix regex bypass, underscore bypass |
| Spring Boot | Semicolon parameter pollution, URL-encoded path separator (%2f), fragment (%23) |
| ASP.NET | Parenthesis encoding quirks, colon-inside-parenthesis |
| Django | Trailing dot bypass, case sensitivity bypass |
| Gin (Go) | Trailing dot, colon hostname bypass |
| Ruby on Rails | Null byte in origin |
| Nginx | Null byte via reverse proxy |
| Generic | Prefix/suffix match, subdomain, CRLF/LF injection |

### API Discovery

Automatically discovers API endpoints before CORS testing:

- Common API paths (/api, /api/v1, /rest, /swagger.json, /openapi.json, /graphql, /health, /metrics)
- Extracts endpoints from Swagger/OpenAPI JSON specs
- Scrapes JavaScript files for API endpoint patterns

### Three-Tier Classification

Each finding receives an exploitability classification:

| Level | Meaning | Examples |
|-------|---------|----------|
| insecure_config | Policy is inherently dangerous; exploitable without user interaction | Wildcard + credentials, null origin accepted, CRLF injection, TLD wildcard |
| potentially_exploitable | Policy reflects attacker origins but requires additional conditions | Origin reflection, prefix/suffix/substring match, missing Vary header |
| confirmed_exploitable | Verified exploitable via real browser test OR presence of session/auth cookies | Any finding confirmed by Chromium/Firefox/WebKit OR with Set-Cookie/Authorization header |

### Multi-Browser Validation

Uses Playwright to validate CORS misconfigurations in real browser engines:

- Starts a local HTTP server as the page origin
- Loads a test page in Chromium, Firefox, and WebKit
- Each page makes a CORS fetch() to the target URL
- If the browser allows the cross-origin request, the vulnerability is confirmed_exploitable
- Reports which browsers confirmed the bypass

### Policy Grouping

- Hashes the CORS policy (ACAO, credentials, methods, headers, max-age, Vary)
- Groups multiple endpoints sharing the same policy into one representative finding
- Prevents repetitive results across a multi-endpoint scan

### Proof-of-Concept Generation

- Generates HTML files with embedded JavaScript for confirmed vulnerabilities
- One-click "Execute PoC" button per finding
- Displays ACAO header, credentials status, and response preview

## Installation

### Prerequisites

- Python 3.11 or later
- pip

### Dependencies

```bash
pip install -e .
```

This installs: httpx, pydantic, typer, rich, pyyaml, tenacity, playwright.

### Playwright Browser Engines

Browser validation requires Chromium, Firefox, and WebKit binaries:

```bash
python -m playwright install chromium firefox webkit
```

Or use the setup script:

```batch
scripts\setup_browsers.bat
```

## Usage

### CLI

```bash
# Basic scan
python -m app scan https://example.com

# Scan with output file
python -m app scan https://example.com -o report.json

# Disable API discovery and browser validation for faster scans
python -m app scan https://example.com --no-discover --no-browser

# Verbose mode (shows each origin tested)
python -m app scan https://example.com -v

# Generate PoC files for confirmed findings
python -m app scan https://example.com --poc

# Group findings by CORS policy (deduplicate)
python -m app scan https://example.com --group

# List recent scans
python -m app list

# Show version
python -m app version

# Launch GUI
python -m app gui
```

### GUI (Windows)

```batch
python -m app gui
```

Or double-click the built `CorsAnalyzer.exe`.

GUI includes:
- Target URL input with scan button
- Severity bar (Critical, High, Medium, Low, Info counts)
- Filter bar with dropdowns for Severity, Confidence, Framework
- Text search for Finding Type and URL
- Results table with sortable columns
- Detail dialog with tabs (General, Description, Evidence, Remediation, Headers, CORS Response)
- JSON export of filtered results
- Auto-dedup of findings by CORS policy

## Scanning Pipeline

The scan executes in 4 phases:

1. **API Discovery** - Discovers API endpoints from common paths, Swagger specs, and JS files
2. **Framework Detection** - Identifies server framework from response headers
3. **CORS Testing** - Sends 186+ test variants (38 origins x 5 HTTP methods, plus OPTIONS preflight) to each endpoint
4. **Browser Validation** - Confirms findings in Chromium, Firefox, and WebKit via Playwright

## Finding Classification Details

### Insecure Config (always exploitable regardless of authentication)

| Type | CVSS | Description |
|------|------|-------------|
| WILDCARD_WITH_CREDENTIALS | 9.8 | ACAO: * with Access-Control-Allow-Credentials: true. Any website can make authenticated requests. |
| WILDCARD_ORIGIN | 5.3 | ACAO: * without credentials. Any website can read public data. |
| NULL_ORIGIN_ACCEPTED | 7.5 | Server accepts "null" as origin. Exploitable via sandboxed iframe. |
| NULL_ORIGIN_CREDENTIALS | 9.8 | Null origin accepted with credentials. Full account takeover via iframe. |
| HEADER_INJECTION_CRLF | 9.1 | CRLF injection in Origin header. May lead to HTTP response splitting. |
| TLD_WILDCARD | 9.8 | Wildcard matches beyond intended subdomain (e.g., *.evil.com instead of *.example.com). |
| PREFLIGHT_DANGEROUS_METHODS | 8.1 | Preflight allows dangerous methods (PUT, DELETE, PATCH) that modify server state. |

### Potentially Exploitable (requires authentication or user interaction)

| Type | CVSS | Description |
|------|------|-------------|
| ORIGIN_REFLECTION | 7.5 | Server reflects any Origin header value in ACAO. |
| PREFIX_MATCH | 7.5 | Server trusts origins matching a prefix pattern (domain.evil.com). |
| SUFFIX_MATCH | 7.5 | Server trusts origins ending with the target domain (evildomain.com). |
| SUBSTRING_MATCH | 6.1 | Server trusts origins containing the domain as substring. |
| NOT_ESCAPE_DOT | 7.5 | First dot in domain is not properly escaped in CORS regex. |
| SPECIAL_CHAR_BYPASS | 7.5 | Special characters bypass origin validation. |
| THIRD_PARTY_TRUST | 5.3 | Server trusts a third-party origin that could be hijacked. |
| HTTP_TRUST_HTTPS | 7.5 | HTTPS endpoint trusts HTTP origin (downgrade attack). |
| MISSING_VARY_ORIGIN | 5.3 | Vary: Origin header is missing, leading to cache poisoning. |

Each potentially_exploitable type has a `_CREDENTIALS` variant (e.g., PREFIX_MATCH_CREDENTIALS) with higher CVSS (9.8) when `Access-Control-Allow-Credentials: true` is present.

Credentials variants are upgraded to `confirmed_exploitable` if a session cookie or Authorization header is detected in the response.

### Confirmed Exploitable

All findings confirmed by Playwright browser validation or by the presence of authentication cookies/headers receive this classification, regardless of their base type.

## CORS Response Interpretation

The tool analyzes these headers from server responses:

| Header | Role |
|--------|------|
| Access-Control-Allow-Origin | Which origins are permitted to read the response |
| Access-Control-Allow-Credentials | Whether credentials (cookies, auth) can be included in cross-origin requests |
| Access-Control-Allow-Methods | Which HTTP methods are allowed (preflight response) |
| Access-Control-Allow-Headers | Which custom headers can be sent (preflight response) |
| Access-Control-Expose-Headers | Which response headers JavaScript can access |
| Access-Control-Max-Age | How long the preflight response can be cached |
| Vary | Cache key variation; should include Origin |

## Windows Build

### Single-file Executable

```batch
scripts\build_exe.bat
```

This builds `dist\CorsAnalyzer.exe` (GUI only) and installs Playwright browser engines.

CLI is not bundled as .exe. Run directly:

```batch
python -m app scan https://example.com
```

## Tests

```bash
pip install -e .[test]
pytest tests/
```

96+ unit tests covering analyzer, parser, origin generator, framework detector, and value objects.

## License

MIT
