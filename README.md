# CORS Analyzer

**Automated CORS vulnerability scanner** — scans web endpoints for misconfigured Cross-Origin Resource Sharing policies across 30+ attack techniques with multi-HTTP-method testing, parallel execution, and browser validation.

---

## Features

- **30 CORS attack techniques** — origin reflection, wildcard, null origin, prefix/suffix/substring match, encoded chars, double encoding, unicode/punycode, IP/IPv6 loopback, query string, fragment, case sensitivity, proxy headers, redirect CORS, cache poisoning, JSONP, CSP analysis, SameSite=None
- **5 HTTP methods** — GET, POST, PUT, DELETE, PATCH + OPTIONS preflight per origin
- **321 test variants per URL** — 60+ origin types × 5 methods + OPTIONS
- **Parallel execution** — `asyncio.Semaphore(50)` → ~27× speedup (275s → 10s per URL)
- **Browser validation** — Chromium, Firefox, WebKit confirmation of exploitability
- **Framework bypasses** — Express, ASP.NET, Spring, Django, Nginx, GIN, Rails
- **False-positive reduction** — universal reflector collapse (85% threshold) + server-level deduplication
- **CLI + GUI** — headless CLI with JSON output, Tkinter GUI with filters and export
- **PoC generation** — HTML proof-of-concept for confirmed exploits

---

## Installation

```bash
# Requirements
Python 3.11+
```

```bash
# Clone and install
git clone https://github.com/<your-username>/cors-analyzer.git
cd cors-analyzer
pip install -e .

# For GUI (Windows)
pip install -e .[gui]

# For browser validation
pip install playwright && playwright install
```

---

## Quick Start

### CLI — Single URL Scan

```bash
cors-analyzer scan https://api.example.com
```

### CLI — Full Options

```bash
cors-analyzer scan https://api.example.com \
  --output results.json \
  --timeout 30 \
  --no-discover \
  --no-group \
  --poc \
  --no-fw-bypass \
  --no-browser \
  --verbose
```

### CLI — List Previous Scans

```bash
cors-analyzer list --limit 20
```

### CLI — Generate PoC for Finding

```bash
cors-analyzer poc <FINDING_ID> --output poc.html
```

### CLI — Version

```bash
cors-analyzer version
```

### CLI — Launch GUI (Windows)

```bash
cors-analyzer gui
```

---

## Options Reference

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--output` | `-o` | None | Save findings to JSON file |
| `--timeout` | `-t` | 30 | Request timeout (seconds) |
| `--discover/--no-discover` | | True | Auto-discover API endpoints (Swagger/OpenAPI) |
| `--group/--no-group` | | True | Group findings by CORS policy hash |
| `--poc` | | False | Generate PoC HTML for confirmed exploits |
| `--fw-bypass/--no-fw-bypass` | | True | Test framework-specific bypasses |
| `--browser/--no-browser` | | True | Validate with real browsers (Playwright) |
| `--verbose` | `-v` | False | Verbose output per origin test |
| `--limit` | `-l` | 50 | Max scans to list |

---

## Output Format (JSON)

```json
[
  {
    "type": "ORIGIN_REFLECTION_CREDENTIALS",
    "severity": "critical",
    "confidence": "confirmed_exploitable",
    "url": "https://api.example.com/data",
    "method": "GET",
    "framework": "Express",
    "has_auth": true,
    "auth_type": "session",
    "cvss_score": 9.8,
    "cwe_id": "CWE-346",
    "evidence": "origin:https://evil.com",
    "remediation": "Implement strict origin whitelist..."
  }
]
```

---

## Finding Types & Severities

### Critical (CVSS 9.8)
- `WILDCARD_WITH_CREDENTIALS` — `Access-Control-Allow-Origin: *` with `Allow-Credentials: true`
- `ORIGIN_REFLECTION_CREDENTIALS` — Server echoes arbitrary origin with credentials
- `NULL_ORIGIN_CREDENTIALS` — Server accepts `Origin: null` with credentials
- `TLD_WILDCARD` — Wildcard matches entire TLD (e.g., `*.com`)
- `HEADER_INJECTION_CRLF` / `LF_INJECTION` — CRLF/LF injection in Origin header
- Framework bypasses with credentials: `EXPRESS_NULL_BYTE`, `SPRING_SEMICOLON`, etc.

### High (CVSS 7.5–8.1)
- `ORIGIN_REFLECTION` — Server echoes arbitrary origin (no credentials)
- `PREFIX_MATCH` / `SUFFIX_MATCH` / `SUBSTRING_MATCH` — Whitelist bypass via prefix/suffix/substring
- `NOT_ESCAPE_DOT` — Unescaped dot in regex whitelist
- `NULL_ORIGIN_ACCEPTED` — Server accepts `Origin: null` (no credentials)
- `MULTIPLE_ORIGIN_FIRST_WINS` — Server uses first Origin header
- Framework bypasses without credentials

### Medium (CVSS 5.3–6.1)
- `WILDCARD_ORIGIN` — `Access-Control-Allow-Origin: *` without credentials
- `PREFLIGHT_DANGEROUS_METHODS` — Preflight allows PUT/DELETE/PATCH
- `MISSING_VARY_ORIGIN` — Dynamic ACAO without `Vary: Origin`
- `CACHE_POISONING_RISK` — Cacheable dynamic CORS response
- `HTTP_TRUST_HTTPS` — HTTP origin trusted on HTTPS endpoint

### Low (CVSS 3.7)
- `CSP_WEAK` — Missing or permissive Content-Security-Policy
- `SAMESITE_NONE` — Cookie with `SameSite=None` without `Secure`

---

## False Positive Reduction

### Universal Reflector Collapse
If a server reflects **>85% of tested origins** (e.g., httpbin.org), all origin-specific findings collapse into a single `ORIGIN_REFLECTION` (or `ORIGIN_REFLECTION_CREDENTIALS`) finding instead of 200+ false bypass types.

### Server-Level Deduplication
These findings are properties of the **server/endpoint**, not per-origin — deduplicated to one per scan:
- `MISSING_VARY_ORIGIN`, `CSP_WEAK`, `SAMESITE_NONE`, `CACHE_POISONING_RISK`
- `WILDCARD_WITH_CREDENTIALS`, `WILDCARD_ORIGIN`, `TLD_WILDCARD`
- `PREFLIGHT_DANGEROUS_METHODS`, `PREFLIGHT_MAX_AGE_EXCESSIVE`
- `REDIRECT_CORS_BYPASS`, `PROXY_HEADER_BYPASS`, `JSONP_ENDPOINT`

---

## GUI Usage

Launch:
```bash
cors-analyzer gui
```

Features:
- **Target input** — enter URL, press F5 or "Start Scan"
- **Severity bar** — real-time counts per severity level
- **Filters** — severity, confidence, framework, type substring, URL substring
- **Results table** — sortable columns, double-click for detail dialog
- **Export JSON** — filtered findings to file
- **Clear** — reset results

---

## Architecture

```
cors-analyzer/
├── app/
│   ├── cli/main.py          # Typer CLI (scan, list, poc, gui, version)
│   ├── gui/app.py           # Tkinter GUI
│   ├── core/
│   │   ├── analyzer.py      # CorsAnalyzer — CORS logic, finding generation
│   │   ├── origin_generator.py # 60+ origin types, 321 variants
│   │   ├── classification.py # Finding classification, exploitability
│   │   ├── framework_detector.py # Express, Spring, Django, etc.
│   │   ├── parser.py        # CORS header parsing
│   │   ├── policy_grouper.py # Policy hash grouping
│   │   ├── poc_generator.py # HTML PoC generation
│   │   ├── api_discovery.py # Swagger/OpenAPI endpoint discovery
│   │   └── ...
│   ├── adapters/
│   │   ├── http/httpx_client.py # Async HTTP client (httpx)
│   │   └── browser/playwright_client.py # Playwright validation
│   ├── services/
│   │   ├── scan_service.py  # Orchestration, parallel execution, dedup
│   │   ├── storage_service.py # SQLite/JSON persistence
│   │   └── report_service.py # JSON/HTML reporting
│   └── domain/
│       ├── entities/        # Finding, Scan, ScanConfig
│       ├── value_objects/   # Origin, CorsHeaders
│       └── ports/           # Repository interfaces
└── tests/
    └── unit/                # 376 tests (core, CLI, GUI)
```

---

## Development

### Run Tests
```bash
# All tests
python -m pytest tests/ -v

# Fast
python -m pytest tests/ -x -q

# Specific module
python -m pytest tests/unit/test_analyzer.py -v
```

### Code Quality
```bash
# Type checking (if configured)
# python -m mypy app/

# Linting (if configured)
# python -m ruff app/
```

---

## Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing`)
3. Add tests for new functionality
4. Ensure all 376+ tests pass
5. Submit PR with clear description

---

## License

MIT License — see LICENSE file for details.

---

## Security

**This tool is for authorized testing only.** 

- Only scan endpoints you own or have explicit permission to test
- Unauthorized CORS testing may violate laws and terms of service
- The authors assume no liability for misuse

Report vulnerabilities: [GitHub Issues](https://github.com/<your-username>/cors-analyzer/issues)