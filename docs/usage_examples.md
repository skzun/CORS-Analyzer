# Usage Examples

## Basic Scanning

### Single Target
```bash
cors-analyzer scan https://api.example.com
```

### With JSON Output
```bash
cors-analyzer scan https://api.example.com -o results.json
```

### Verbose Mode (see each origin tested)
```bash
cors-analyzer scan https://api.example.com -v
```

### Disable Features for Speed
```bash
# Fast scan - no API discovery, no browser validation, no grouping
cors-analyzer scan https://api.example.com \
  --no-discover \
  --no-browser \
  --no-group
```

### Generate PoCs for Confirmed Exploits
```bash
cors-analyzer scan https://api.example.com --poc
# Creates pocs/poc_<finding_id>.html files
```

---

## Advanced Scanning

### Framework-Specific Bypass Testing
```bash
# Enabled by default - tests Express, Spring, Django, etc.
cors-analyzer scan https://api.example.com

# Disable if causing false positives
cors-analyzer scan https://api.example.com --no-fw-bypass
```

### Custom Timeout
```bash
# Slow endpoints
cors-analyzer scan https://slow-api.example.com --timeout 60
```

### Multiple Targets (via file)
```bash
# Scan multiple URLs from file
cat targets.txt | while read url; do
  cors-analyzer scan "$url" -o "results_$(echo $url | md5sum | cut -d' ' -f1).json"
done
```

---

## Scan Management

### List Recent Scans
```bash
cors-analyzer list
cors-analyzer list -l 100
```

### Generate PoC for Specific Finding
```bash
# From a previous scan
cors-analyzer poc finding-a1b2c3d4e5f6 -o poc.html
```

### Version Info
```bash
cors-analyzer version
```

---

## GUI Usage

### Launch GUI (Windows)
```bash
cors-analyzer gui
```

### GUI Workflow
1. Enter target URL (e.g., `https://api.example.com`)
2. Press **F5** or click **Start Scan**
3. Watch real-time severity bar update
4. Use filters:
   - **Severity**: Critical/High/Medium/Low/Info
   - **Confidence**: Confirmed/Potentially/Insecure Config
   - **Framework**: Auto-populated from findings
   - **Type**: Substring match (e.g., "REFLECTION")
   - **URL**: Substring match
5. Double-click finding → detail dialog with tabs:
   - General (URL, method, framework, auth, policy hash)
   - Description
   - Evidence
   - Request/Response Headers (CORS only)
   - References
6. **Export JSON** → saves filtered findings
7. **Clear** → reset for new scan

---

## Output Analysis

### Understanding Findings

```json
{
  "type": "ORIGIN_REFLECTION_CREDENTIALS",
  "severity": "critical",
  "confidence": "confirmed_exploitable",
  "url": "https://api.example.com/user/profile",
  "method": "GET",
  "framework": "Express",
  "has_auth": true,
  "auth_type": "session",
  "cvss_score": 9.8,
  "cwe_id": "CWE-346",
  "evidence": "origin:https://evil.com",
  "remediation": "Implement strict origin whitelist. Never reflect arbitrary origins. Validate Origin against allowed list before setting Access-Control-Allow-Origin."
}
```

| Field | Meaning |
|-------|---------|
| `type` | Vulnerability classification (71 types) |
| `severity` | CRITICAL/HIGH/MEDIUM/LOW/INFO |
| `confidence` | CONFIRMED_EXPLOITABLE / POTENTIALLY_EXPLOITABLE / INSECURE_CONFIG |
| `framework` | Detected backend framework (if any) |
| `has_auth` | Response contained auth indicators (cookies, tokens) |
| `auth_type` | session/jwt/basic_auth/token/digest_auth |
| `evidence` | Origin that triggered the finding |
| `policy_hash` | SHA256 of CORS headers for grouping |

### Confidence Levels

| Level | Meaning | When Assigned |
|-------|---------|---------------|
| `confirmed_exploitable` | Browser validated exploit works | Playwright confirmed in Chromium+Firefox+WebKit |
| `potentially_exploitable` | Credential-dependent bypass | Finding requires credentials, auth detected |
| `insecure_config` | Server misconfiguration | Wildcard, missing Vary, CSP issues |

---

## CI/CD Integration

### GitHub Actions
```yaml
# .github/workflows/cors-scan.yml
name: CORS Scan
on:
  schedule:
    - cron: '0 2 * * 0'  # Weekly
  workflow_dispatch:
    inputs:
      target:
        description: 'Target URL'
        required: true

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install -e .
      - run: pip install playwright && playwright install
      - name: Run CORS Scan
        run: |
          cors-analyzer scan "${{ github.event.inputs.target }}" \
            --output results.json \
            --no-browser
      - name: Upload Results
        uses: actions/upload-artifact@v4
        with:
          name: cors-results
          path: results.json
      - name: Comment PR
        if: github.event_name == 'pull_request'
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const results = JSON.parse(fs.readFileSync('results.json'));
            const critical = results.filter(f => f.severity === 'critical').length;
            const high = results.filter(f => f.severity === 'high').length;
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: `CORS Scan: ${critical} Critical, ${high} High findings`
            });
```

### GitLab CI
```yaml
# .gitlab-ci.yml
cors_scan:
  stage: security
  image: python:3.11
  before_script:
    - pip install -e .
    - pip install playwright && playwright install
  script:
    - cors-analyzer scan "$TARGET_URL" --output results.json --no-browser
  artifacts:
    reports:
      sast: results.json
    when: always
```

---

## Interpreting Results

### False Positive Handling

The tool includes two automatic false-positive reductions:

1. **Universal Reflector Collapse** — If server reflects >85% of origins (e.g., httpbin.org), reports single `ORIGIN_REFLECTION` instead of 200+ bypass types.

2. **Server-Level Deduplication** — These findings reported once per endpoint:
   - `MISSING_VARY_ORIGIN`, `CSP_WEAK`, `SAMESITE_NONE`
   - `WILDCARD_WITH_CREDENTIALS`, `WILDCARD_ORIGIN`
   - `PREFLIGHT_DANGEROUS_METHODS`, etc.

### Common Patterns

| Finding | Typical Cause | Action |
|---------|---------------|--------|
| `ORIGIN_REFLECTION` | `ACAO: <requested-origin>` | Implement strict whitelist |
| `WILDCARD_WITH_CREDENTIALS` | `ACAO: *` + `ACAC: true` | Remove credentials or restrict origin |
| `NULL_ORIGIN_CREDENTIALS` | Accepts `Origin: null` | Block null origin |
| `MISSING_VARY_ORIGIN` | Dynamic ACAO without Vary | Add `Vary: Origin` header |
| `PREFLIGHT_DANGEROUS_METHODS` | Preflight allows DELETE/PUT | Restrict `ACAM` to GET/POST |

---

## Troubleshooting

### No Findings on Known Vulnerable Endpoint
```bash
# Check if endpoint requires auth
cors-analyzer scan https://api.example.com -v

# Disable reflection collapse (debug)
# Note: requires code change to threshold
```

### Browser Validation Fails
```bash
# Install Playwright
pip install playwright && playwright install

# Check if headless works
playwright install-deps  # Linux
```

### GUI Won't Launch
```bash
# Windows: install GUI dependencies
pip install -e .[gui]

# Linux: tkinter usually pre-installed
sudo apt-get install python3-tk
```

### Scan Hangs / Timeout
```bash
# Reduce concurrency
# Edit settings.yaml or use --timeout
cors-analyzer scan https://slow.example.com --timeout 60
```

### High Memory Usage
```bash
# The tool caches findings in memory
# For large scans, consider:
# - Disable --poc
# - Disable --browser
# - Use --no-discover
```