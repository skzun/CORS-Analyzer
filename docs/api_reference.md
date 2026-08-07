# API Reference

## Core Classes

### CorsAnalyzer

```python
from app.core.analyzer import CorsAnalyzer

analyzer = CorsAnalyzer()
```

#### `analyze(url, request_headers, response_headers, method="GET", scan_id="", origin_type="")`
Analyzes a single HTTP response for CORS vulnerabilities.

**Parameters:**
- `url` (str): Target URL
- `request_headers` (dict): Request headers sent (must include Origin)
- `response_headers` (dict): Response headers received
- `method` (str): HTTP method (GET, POST, PUT, DELETE, PATCH, OPTIONS)
- `scan_id` (str): Scan identifier for tracking
- `origin_type` (str): Origin test type (e.g., "PREFIX_MATCH", "REFLECT_ORIGIN")

**Returns:** `list[Finding]`

**Example:**
```python
findings = analyzer.analyze(
    url="https://api.example.com/data",
    request_headers={"Origin": "https://evil.com"},
    response_headers={
        "access-control-allow-origin": "https://evil.com",
        "access-control-allow-credentials": "true"
    },
    method="GET",
    scan_id="scan-123",
    origin_type="REFLECT_ORIGIN"
)
```

#### `detect_framework(response_headers)`
Detects backend framework from response headers.

**Returns:** `str` (framework name) or `""`

---

### OriginGenerator

```python
from app.core.origin_generator import OriginGenerator, generate_test_origins
```

#### `generate_all()`
Generates all 60+ base origin test cases.

**Returns:** `list[dict]` — each with `origin`, `type`, optional `method`

#### `generate_for_scan()`
Generates 321 test variants (base origins × 5 methods + OPTIONS).

**Returns:** `list[dict]` — each with `origin`, `type`, `method`

#### `generate_test_origins(url)`
Convenience function.

```python
origins = generate_test_origins("https://api.example.com")
# Returns 321 variants
```

---

### ScanService

```python
from app.services.scan_service import ScanService

service = ScanService()
```

#### `create_scan(target_url, config=None)`
Creates a new scan record.

**Returns:** `Scan`

#### `execute_scan(scan_id, options=None)`
Executes full scan pipeline.

**Options:**
```python
{
    "discover_apis": True,
    "detect_framework": True,
    "test_framework_bypasses": True,
    "group_by_policy": True,
    "generate_poc": False,
    "browser_validate": True,
    "auth_detection": True,
}
```

**Returns:** `list[Finding]`

#### `get_scan(scan_id)`
Retrieves scan by ID.

**Returns:** `Scan`

#### `list_scans(limit=50, offset=0)`
Lists recent scans.

**Returns:** `list[Scan]`

#### `get_findings(scan_id)`
Retrieves findings for a scan.

**Returns:** `list[Finding]`

---

### CorsHeaders

```python
from app.domain.value_objects.cors_header import CorsHeaders

cors = CorsHeaders(response_headers_dict)
```

**Properties:**
- `allow_origin` (str) — Access-Control-Allow-Origin value
- `allow_credentials` (bool) — Access-Control-Allow-Credentials
- `allow_methods` (list) — Access-Control-Allow-Methods
- `allow_headers` (list) — Access-Control-Allow-Headers
- `expose_headers` (list) — Access-Control-Expose-Headers
- `max_age` (int) — Access-Control-Max-Age
- `vary` (str) — Vary header
- `has_cors_headers()` → bool
- `has_vary_origin` → bool

---

### Origin

```python
from app.domain.value_objects.origin import Origin

origin = Origin("https://example.com:8080/path?query#fragment")
```

**Properties:**
- `value` (str) — Full origin string
- `scheme` (str) — http/https
- `hostname` (str) — Host without port
- `port` (int or None)
- `is_null` (bool) — True if "null"
- `has_crlf()` → bool — Checks for CRLF injection

---

### Finding

```python
from app.domain.entities.finding import Finding, FindingType, Severity, ConfidenceLevel

finding = Finding(
    type=FindingType.ORIGIN_REFLECTION,
    severity=Severity.HIGH,
    confidence=ConfidenceLevel.POTENTIALLY_EXPLOITABLE,
    url="https://api.example.com/data",
    method="GET",
    scan_id="scan-123",
    evidence="origin:https://evil.com",
    request_headers={"Origin": "https://evil.com"},
    response_headers={"access-control-allow-origin": "https://evil.com"},
    framework="Express",
    has_auth=True,
    auth_type="session",
    policy_hash="abc123",
    cvss_score=7.5,
    cwe_id="CWE-346"
)
```

**Fields:** (see Data Models in architecture.md)

---

### FindingType Enum

```python
from app.domain.entities.finding import FindingType

# 71 values including:
FindingType.ORIGIN_REFLECTION
FindingType.ORIGIN_REFLECTION_CREDENTIALS
FindingType.NULL_ORIGIN_ACCEPTED
FindingType.NULL_ORIGIN_CREDENTIALS
FindingType.WILDCARD_WITH_CREDENTIALS
FindingType.WILDCARD_ORIGIN
FindingType.PREFIX_MATCH
FindingType.PREFIX_MATCH_CREDENTIALS
FindingType.SUFFIX_MATCH
FindingType.SUFFIX_MATCH_CREDENTIALS
FindingType.SUBSTRING_MATCH
FindingType.NOT_ESCAPE_DOT
FindingType.SPECIAL_CHAR_BYPASS
FindingType.THIRD_PARTY_TRUST
FindingType.HTTP_TRUST_HTTPS
FindingType.TRUST_ANY_SUBDOMAIN
FindingType.USERINFO_BYPASS
FindingType.PORT_TRUST_BYPASS
FindingType.ENCODED_CHAR_BYPASS
FindingType.DOUBLE_ENCODED_BYPASS
FindingType.UNICODE_BYPASS
FindingType.IP_LOOPBACK_BYPASS
FindingType.IPV6_LOOPBACK_BYPASS
FindingType.QUERY_STRING_BYPASS
FindingType.FRAGMENT_BYPASS
FindingType.CASE_BYPASS
# ... plus framework-specific, injection, config types
```

---

### Severity Enum

```python
from app.domain.entities.finding import Severity

Severity.CRITICAL   # CVSS 9.0-10.0
Severity.HIGH       # CVSS 7.0-8.9
Severity.MEDIUM     # CVSS 4.0-6.9
Severity.LOW        # CVSS 0.1-3.9
Severity.INFO       # CVSS 0.0
```

---

### ConfidenceLevel Enum

```python
from app.domain.entities.finding import ConfidenceLevel
# or from app.core.classification import ConfidenceLevel

ConfidenceLevel.INSECURE_CONFIG           # Server misconfiguration
ConfidenceLevel.POTENTIALLY_EXPLOITABLE   # Might be exploitable
ConfidenceLevel.CONFIRMED_EXPLOITABLE     # Browser validated
```

---

## Classification Functions

```python
from app.core.classification import (
    is_credential_type,
    detection_to_exploitability,
    classify_finding,
    CREDENTIAL_DEPENDENT_TYPES,
    INSECURE_CONFIG_TYPES,
    POTENTIALLY_EXPLOITABLE_TYPES
)
```

#### `is_credential_type(finding_type: str) → bool`
True if finding requires credentials for exploitation.

#### `detection_to_exploitability(finding_type: str, allow_credentials: bool, has_auth: bool) → ConfidenceLevel`
Calculates exploitability confidence.

#### `classify_finding(finding: Finding) → str`
Returns category label for reporting.

---

## PolicyGrouper

```python
from app.core.policy_grouper import PolicyGrouper, hash_cors_policy

grouper = PolicyGrouper()
```

#### `hash_cors_policy(headers: dict) → str`
Generates SHA256 hash of CORS-relevant headers.

#### `add_result(url, headers, findings, framework)`
Adds scan result for grouping.

#### `get_groups() → list[PolicyGroup]`
Returns grouped findings by policy hash.

---

## PoC Generator

```python
from app.core.poc_generator import PocGenerator

gen = PocGenerator()
gen.save_poc(finding, "poc.html")
```

Generates standalone HTML proof-of-concept that demonstrates the CORS exploit in a browser.

---

## HttpxClient

```python
from app.adapters.http.httpx_client import HttpxClient

client = HttpxClient(timeout=30, max_redirects=10)

resp = await client.request("GET", url, headers=headers)
resp = await client.options(url, headers=headers)
await client.close()
```

**Response Object:**
- `status_code` (int)
- `headers` (dict)
- `text` (str)
- `content` (bytes)

---

## PlaywrightCorsValidator

```python
from app.adapters.browser.playwright_client import PlaywrightCorsValidator

validator = PlaywrightCorsValidator(headless=True, timeout=20000)
await validator.start()

result = await validator.validate(url, origin="https://evil.com")

await validator.stop()
```

**CrossBrowserResult:**
- `is_confirmed` (bool)
- `confirmed_by` (list[str]) — browsers that confirmed
- `details` (dict)

---

## Storage Service

```python
from app.services.storage_service import JsonStorage

storage = JsonStorage()
```

#### `create_scan(scan) → Scan`
#### `get_scan(scan_id) → Scan`
#### `update_scan(scan) → Scan`
#### `list_scans(limit, offset) → list[Scan]`
#### `save_findings(scan_id, findings) → None`
#### `get_findings(scan_id) → list[Finding]`