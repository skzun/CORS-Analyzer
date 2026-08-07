# Technical Architecture

## Layered Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        PRESENTATION                          │
│  ┌─────────────────┐  ┌─────────────────┐                   │
│  │     CLI         │  │     GUI         │                   │
│  │  (Typer)        │  │  (Tkinter)      │                   │
│  └────────┬────────┘  └────────┬────────┘                   │
└───────────┼────────────────────┼─────────────────────────────┘
            │                    │
            ▼                    ▼
┌─────────────────────────────────────────────────────────────┐
│                      ORCHESTRATION                           │
│  ┌─────────────────────────────────────────────────────┐    │
│  │              ScanService                            │    │
│  │  - Parallel origin testing (Semaphore 50)           │    │
│  │  - Universal reflection detection (85% threshold)   │    │
│  │  - Server-level deduplication                       │    │
│  │  - Browser validation coordination                  │    │
│  │  - API discovery (Swagger/OpenAPI)                  │    │
│  │  - PoC generation                                   │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────────────┐
│                        CORE (Use Cases)                      │
│  ┌──────────────┐ ┌──────────────┐ ┌────────────────────┐  │
│  │ CorsAnalyzer │ │OriginGenerator│ │Classification     │  │
│  │              │ │              │ │                    │  │
│  │ - FINDING_   │ │ - 60+ origin │ │ - CREDENTIAL_      │  │
│  │   DEFINITIONS│ │   types      │ │   DEPENDENT_TYPES  │  │
│  │ - TYPE_MAP   │ │ - 5 methods  │ │ - INSECURE_CONFIG  │  │
│  │ - Framework  │ │ - 321 variants│ │ - exploitability  │  │
│  │   detection  │ │              │ │   calculation     │  │
│  └──────────────┘ └──────────────┘ └────────────────────┘  │
│  ┌──────────────┐ ┌──────────────┐ ┌────────────────────┐  │
│  │  Parser      │ │FrameworkDet. │ │PolicyGrouper       │  │
│  │              │ │              │ │                    │  │
│  │ - CORS hdr   │ │ - Express    │ │ - Hash CORS policy │  │
│  │   parsing    │ │   Spring     │ │ - Group findings  │  │
│  │ - Origin     │ │   Django     │ │                    │  │
│  │   reflection │ │   Nginx etc. │ │                    │  │
│  └──────────────┘ └──────────────┘ └────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────────────┐
│                        DOMAIN                                │
│  ┌──────────────┐ ┌──────────────┐ ┌────────────────────┐  │
│  │ Entities     │ │ Value Objects│ │ Ports (Interfaces) │  │
│  │              │ │              │ │                    │  │
│  │ - Finding    │ │ - Origin     │ │ - FindingReposit.  │  │
│  │ - Scan       │ │ - CorsHeaders│ │ - ScanRepository  │  │
│  │ - ScanConfig │ │              │ │                    │  │
│  └──────────────┘ └──────────────┘ └────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────────────┐
│                      ADAPTERS                                │
│  ┌──────────────────────┐  ┌──────────────────────────────┐ │
│  │ HTTP Adapter         │  │ Browser Adapter              │ │
│  │ (httpx_client.py)    │  │ (playwright_client.py)       │ │
│  │                      │  │                              │ │
│  │ - Async HTTP client  │  │ - Chromium/Firefox/WebKit    │ │
│  │ - Redirect handling  │  │ - Real browser validation    │ │
│  │ - Timeout/retries    │  │ - Confidence upgrade         │ │
│  └──────────────────────┘  └──────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────────────┐
│                    INFRASTRUCTURE                            │
│  ┌──────────────────┐  ┌──────────────────┐                │
│  │ Storage          │  │ Config           │                │
│  │ (JsonStorage)    │  │ (settings.py)    │                │
│  │                  │  │                  │                │
│  │ - SQLite/JSON    │  │ - YAML config    │                │
│  │ - Scan/Findings  │  │ - Environment    │                │
│  │   persistence    │  │   overrides      │                │
│  └──────────────────┘  └──────────────────┘                │
└─────────────────────────────────────────────────────────────┘
```

## Dependency Direction

```
Presentation → Orchestration → Core → Domain ← Adapters
                              ↑          ↑
                        Infrastructure  Config
```

- **Domain** has zero external dependencies (pure Python)
- **Core** depends only on Domain
- **Orchestration** depends on Core + Adapters
- **Presentation** depends on Orchestration
- **Adapters** implement Domain ports
- **Infrastructure** implements Domain ports

---

## Core Components

### CorsAnalyzer (`app/core/analyzer.py`)

Central CORS analysis engine. Single method `analyze()` processes one HTTP response and returns findings.

**Key Data Structures:**

```python
FINDING_DEFINITIONS: dict[str, dict]  # 70+ finding types → {severity, cvss, cwe}
TYPE_MAP: dict[str, str]              # origin_type → finding base type
```

**Finding Generation Flow:**

```
Request (Origin) → Response (CORS headers)
       │
       ▼
parse_cors_headers() → CorsHeaders object
       │
       ├─► _check_wildcard_issues()  → WILDCARD_* findings
       ├─► Origin reflection check   → ORIGIN_REFLECTION / bypass types
       ├─► Null origin check         → NULL_ORIGIN_* findings
       ├─► Preflight checks          → PREFLIGHT_* findings
       ├─► CRLF injection check      → HEADER_INJECTION_CRLF
       ├─► TLD wildcard check        → TLD_WILDCARD
       ├─► Missing Vary header       → MISSING_VARY_ORIGIN
       ├─► Cache poisoning risk      → CACHE_POISONING_RISK
       ├─► CSP analysis              → CSP_WEAK
       └─► SameSite analysis         → SAMESITE_NONE
```

**Confidence Calculation:**

```python
detection_to_exploitability(finding_type, allow_credentials, has_auth)
  → INSECURE_CONFIG_TYPES     → ConfidenceLevel.INSECURE_CONFIG
  → CREDENTIAL_DEPENDENT_TYPES+creds → ConfidenceLevel.CONFIRMED_EXPLOITABLE
  → CREDENTIAL_DEPENDENT_TYPES     → ConfidenceLevel.POTENTIALLY_EXPLOITABLE
  → default                        → ConfidenceLevel.POTENTIALLY_EXPLOITABLE
```

---

### OriginGenerator (`app/core/origin_generator.py`)

Generates 60+ origin test cases per URL, each with a `type` label for finding classification.

**Origin Categories (60+):**

| Category | Count | Types |
|----------|-------|-------|
| Basic reflection | 2 | `REFLECT_ORIGIN`, `REFLECT_ANY_ORIGIN` |
| Prefix/Suffix/Substring | 5 | `PREFIX_MATCH`, `SUFFIX_MATCH`, `SUBSTRING_MATCH` |
| Dot escaping | 2 | `NOT_ESCAPE_DOT` |
| Null origin | 1 | `TRUST_NULL` |
| Special chars | 18 | `SPECIAL_CHAR_BYPASS` × chars |
| Third-party | 5 | `THIRD_PARTY_TRUST` |
| HTTP→HTTPS | 1 | `HTTP_TRUST_HTTPS` |
| Subdomain trust | 1 | `TRUST_ANY_SUBDOMAIN` |
| Port variants | 6 | `PORT_TRUST_BYPASS` |
| Userinfo | 2 | `USERINFO_BYPASS` |
| URL encoding | 3 | `ENCODED_CHAR_BYPASS` |
| Double encoding | 2 | `DOUBLE_ENCODED_BYPASS` |
| Unicode/punycode | 2 | `UNICODE_BYPASS` |
| IP loopback | 4 | `IP_LOOPBACK_BYPASS` |
| IPv6 loopback | 2 | `IPV6_LOOPBACK_BYPASS` |
| Query string | 2 | `QUERY_STRING_BYPASS` |
| Fragment | 2 | `FRAGMENT_BYPASS` |
| Case sensitivity | 3 | `CASE_BYPASS` |
| Preflight | 1 | `PREFLIGHT` (OPTIONS) |

**Multi-Method Expansion:**

```python
generate_for_scan() → 321 variants
  base_origins: 60+ unique (origin, type, method=GET)
  + POST, PUT, DELETE, PATCH for each (if not OPTIONS)
  = 60 × 5 + 1 OPTIONS = 301 → deduped to 321
```

---

### Classification (`app/core/classification.py`)

Central taxonomy for finding behavior. Used by analyzer, scan service, GUI.

**Type Sets:**

```python
CREDENTIAL_DEPENDENT_TYPES      # 56 types → need credentials for exploit
INSECURE_CONFIG_TYPES           # 15 types → server misconfiguration
POTENTIALLY_EXPLOITABLE_TYPES   # 4 types → might be exploitable
```

**Key Functions:**

```python
is_credential_type(finding_type) → bool
detection_to_exploitability(finding_type, allow_creds, has_auth) → ConfidenceLevel
classify_finding(finding) → str  # category label
```

---

### ScanService (`app/services/scan_service.py`)

Orchestrates full scan pipeline with parallel execution.

**Pipeline:**

```
create_scan() → execute_scan()
    │
    ├─► Phase 1: API Discovery (Swagger/OpenAPI)
    ├─► Phase 2: Per-URL Scan (_scan_url)
    │     ├─► Framework detection (1st request)
    │     ├─► Parallel origin loop (Semaphore 50)
    │     ├─► Universal reflection detection
    │     ├─► Redirect CORS test
    │     ├─► Proxy header test
    │     └─► JSONP test
    ├─► Phase 3: Browser validation (Playwright)
    ├─► Phase 4: Policy grouping (dedup)
    └─► Phase 5: PoC generation
```

**Parallel Origin Loop:**

```python
sem = asyncio.Semaphore(50)
tasks = [_test_one(item) for item in test_origins]
for coro in asyncio.as_completed(tasks):
    findings.extend(await coro)
```

**Universal Reflection Detection:**

```python
if len(accepted) / total_tested > 0.85:
    # Collapse all origin-specific findings
    # → single ORIGIN_REFLECTION[_CREDENTIALS]
```

**Server-Level Deduplication:**

```python
SERVER_LEVEL_TYPES = {
    "MISSING_VARY_ORIGIN", "CSP_WEAK", "SAMESITE_NONE",
    "CACHE_POISONING_RISK", "WILDCARD_WITH_CREDENTIALS",
    "WILDCARD_ORIGIN", "TLD_WILDCARD", ...
}
# Dedup by type alone, not (policy_hash, type)
```

---

### Playwright Browser Validation (`app/adapters/browser/playwright_client.py`)

Validates findings in real browsers (Chromium, Firefox, WebKit).

**Strategy:**
- One representative origin per URL (prefers `evil.com` or `null`)
- Tests if browser can actually exploit the CORS config
- Upgrades confidence to `CONFIRMED_EXPLOITABLE` on success

**Optimization:**
- Local server started once, cached `_page_origin`
- Reused across validations (no repeated `start()` calls)

---

## Data Models

### Finding (`app/domain/entities/finding.py`)

```python
@dataclass
class Finding:
    id: str                          # UUID
    scan_id: str
    type: FindingType                # 71 enum values
    severity: Severity               # CRITICAL/HIGH/MEDIUM/LOW/INFO
    confidence: ConfidenceLevel      # INSECURE_CONFIG/POTENTIALLY_EXPLOITABLE/CONFIRMED_EXPLOITABLE
    title: str
    description: str
    evidence: str                    # "origin:https://evil.com"
    cvss_score: float
    cwe_id: str
    url: str
    method: str
    request_headers: dict
    response_headers: dict
    framework: str
    has_auth: bool
    auth_type: str
    policy_hash: str                 # For grouping
    remediation: str
    references: list[str]
    created_at: str
```

### Scan (`app/domain/entities/scan.py`)

```python
@dataclass
class Scan:
    id: str
    target_url: str
    config: ScanConfig
    status: ScanStatus               # PENDING/RUNNING/COMPLETED/FAILED/CANCELLED
    created_at: str
    started_at: str
    completed_at: str
    progress: int                    # 0-100
    total_urls: int
    scanned_urls: int
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    error_message: str
```

---

## Test Coverage

```
tests/unit/
├── test_analyzer.py              # CorsAnalyzer finding generation
├── test_analyzer_extended.py     # Extended analyzer scenarios
├── test_origin_generator.py      # OriginGenerator variants
├── test_origin_generator_extended.py
├── test_classification.py        # Classification taxonomy
├── test_parser.py                # CORS header parsing
├── test_policy_grouper.py        # Policy grouping
├── test_api_discovery.py         # Swagger discovery
├── test_scan_service.py          # ScanService orchestration
├── test_report_service.py        # JSON/HTML reporting
├── test_value_objects.py         # Origin, CorsHeaders
├── test_cli_main.py              # CLI commands (17 tests)
└── test_gui_app.py               # GUI widgets (skipped if no display)
```

**Total: 376 tests passing**

---

## Configuration

### Settings (`app/config/settings.py`)

```python
class Settings:
    version: str = "0.1.0"
    platform_name: str
    is_windows: bool
    data_dir: Path
    scan_timeout: int = 30
    max_redirects: int = 10
    max_concurrent: int = 50
    browser_timeout: int = 20000
    # ... loaded from YAML + env overrides
```

---

## Extension Points

### Adding New Finding Type

1. Add to `FindingType` enum (`app/domain/entities/finding.py`)
2. Add to `FINDING_DEFINITIONS` in `CorsAnalyzer` (`app/core/analyzer.py`)
3. Add to appropriate classification set in `app/core/classification.py`
4. Add origin type to `OriginGenerator` if new attack vector
5. Add to `TYPE_MAP` in analyzer if origin-specific
6. Add tests in `test_analyzer.py`

### Adding New Origin Type

1. Add to `OriginGenerator.generate_all()` with unique `type` string
2. Ensure `type` exists in `TYPE_MAP` or add mapping
3. Add classification in `classification.py`
4. Add test in `test_origin_generator.py`

### Adding New Adapter

1. Implement port interface from `app/domain/ports/`
2. Add to `ScanService` or create new orchestrator
3. Wire in CLI/GUI