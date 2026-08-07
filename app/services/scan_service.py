import asyncio
from typing import Optional
from datetime import datetime, timezone
from urllib.parse import urlparse

from app.domain.entities.scan import Scan, ScanStatus, ScanConfig
from app.domain.entities.finding import Finding, FindingType, Severity, ConfidenceLevel
from app.domain.exceptions.domain_exceptions import ScanNotFoundError
from app.core.analyzer import CorsAnalyzer
from app.core.origin_generator import generate_test_origins
from app.core.framework_detector import FrameworkDetector
from app.core.api_discovery import ApiDiscovery
from app.core.policy_grouper import PolicyGrouper
from app.core.poc_generator import PocGenerator
from app.core.classification import ConfidenceLevel as ConfLevel, detection_to_exploitability, ORIGIN_SPECIFIC_TYPES, SERVER_LEVEL_TYPES
from app.adapters.http.httpx_client import HttpxClient
from app.adapters.browser.playwright_client import PlaywrightCorsValidator, CrossBrowserResult, BROWSER_TYPES
from app.services.storage_service import JsonStorage


SCAN_DEFAULTS = {
    "discover_apis": True,
    "detect_framework": True,
    "test_framework_bypasses": True,
    "group_by_policy": True,
    "generate_poc": False,
    "browser_validate": True,
    "auth_detection": True,
}

UNIVERSAL_REFLECTION_MIN_ORIGINS = 10
UNIVERSAL_REFLECTION_THRESHOLD = 0.85


class ScanService:
    @staticmethod
    def _extract_hostname(url: str) -> str:
        return urlparse(url).netloc.split(":")[0] or ""

    def __init__(self, storage=None):
        self._storage = storage or JsonStorage()
        self._analyzer = CorsAnalyzer()
        self._framework_detector = FrameworkDetector()
        self._poc_generator = PocGenerator()

    async def create_scan(self, target_url: str, config: Optional[ScanConfig] = None) -> Scan:
        scan = Scan(target_url=target_url, config=config or ScanConfig())
        return await self._storage.create_scan(scan)

    async def get_scan(self, scan_id: str) -> Scan:
        scan = await self._storage.get_scan(scan_id)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        return scan

    async def list_scans(self, limit: int = 50, offset: int = 0) -> list[Scan]:
        return await self._storage.list_scans(limit, offset)

    async def cancel_scan(self, scan_id: str) -> Scan:
        scan = await self.get_scan(scan_id)
        scan.status = ScanStatus.CANCELLED
        scan.completed_at = datetime.now(timezone.utc).isoformat()
        return await self._storage.update_scan(scan)

    async def execute_scan(self, scan_id: str, options: Optional[dict] = None) -> list[Finding]:
        scan = await self.get_scan(scan_id)
        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.now(timezone.utc).isoformat()
        await self._storage.update_scan(scan)

        opts = {**SCAN_DEFAULTS, **(options or {})}
        client = HttpxClient()
        grouper = PolicyGrouper()

        try:
            # Phase 1: API Discovery
            discovered_urls = [scan.target_url]
            if opts.get("discover_apis"):
                try:
                    api_urls = await self._discover_apis(client, scan.target_url)
                    discovered_urls.extend(api_urls)
                    scan.total_urls = len(discovered_urls)
                    await self._storage.update_scan(scan)
                except Exception:
                    pass

            all_findings: list[Finding] = []

            for i, url in enumerate(discovered_urls):
                if scan.status == ScanStatus.CANCELLED:
                    break

                findings = await self._scan_url(client, scan.id, url, opts)
                all_findings.extend(findings)
                scan.scanned_urls = i + 1
                scan.progress = int((i + 1) / len(discovered_urls) * 100)
                scan.findings_count = len(all_findings)
                await self._storage.update_scan(scan)

            # Phase 2: Browser validation
            if opts.get("browser_validate"):
                try:
                    browser_findings = await self._browser_validate(all_findings)
                    all_findings = browser_findings
                except Exception as e:
                    pass

            # Phase 3: Group by policy
            if opts.get("group_by_policy"):
                all_findings = self._deduplicate_by_policy(all_findings)

            # Phase 4: Generate POCs for confirmed exploitable
            if opts.get("generate_poc"):
                for f in all_findings:
                    if f.confidence == ConfLevel.CONFIRMED_EXPLOITABLE:
                        poc_path = f"poc_{f.id}.html"
                        self._poc_generator.save_poc(f, poc_path)

            if all_findings:
                await self._storage.save_findings(scan.id, all_findings)

            scan.status = ScanStatus.COMPLETED
            scan.completed_at = datetime.now(timezone.utc).isoformat()
            scan.findings_count = len(all_findings)
            self._update_severity_counts(scan, all_findings)
            await self._storage.update_scan(scan)
            return all_findings

        except Exception as e:
            scan.status = ScanStatus.FAILED
            scan.error_message = str(e)
            scan.completed_at = datetime.now(timezone.utc).isoformat()
            await self._storage.update_scan(scan)
            raise

        finally:
            await client.close()

    async def _discover_apis(self, client: HttpxClient, base_url: str) -> list[str]:
        """Discover API endpoints from the target."""
        discovery = ApiDiscovery(base_url)
        discovered_paths = discovery.discover_paths()
        valid_urls = []

        for ep in discovered_paths:
            try:
                resp = await client.request("GET", ep.url, timeout=5)
                if resp.status_code < 500:
                    valid_urls.append(ep.url)
                    # If it's Swagger, extract more endpoints
                    content_type = resp.headers.get("content-type", "")
                    if "json" in content_type and any(
                        p in ep.url.lower() for p in ["swagger", "openapi", "api-doc"]
                    ):
                        swagger_endpoints = discovery.discover_from_swagger(resp.text)
                        for sw_ep in swagger_endpoints:
                            valid_urls.append(sw_ep.url)
            except Exception:
                continue

        return valid_urls

    async def _scan_url(self, client: HttpxClient, scan_id: str, url: str, opts: dict) -> list[Finding]:
        findings: list[Finding] = []

        # Phase: Framework detection (initial request without malicious origin)
        framework = ""
        if opts.get("detect_framework"):
            try:
                resp = await client.request("GET", url, timeout=10)
                framework = self._analyzer.detect_framework(dict(resp.headers))
            except Exception:
                pass

        # Generate all test origins
        test_origins = generate_test_origins(url)

        # Add framework-specific bypasses
        hostname = self._extract_hostname(url)
        if framework and opts.get("test_framework_bypasses"):
            fb = self._framework_detector.get_bypass_origins(framework, hostname)
            for bp in fb:
                test_origins.append(bp)

        # Also add generic bypasses
        generic_bypasses = self._framework_detector.get_generic_bypasses(hostname)
        for bp in generic_bypasses:
            test_origins.append(bp)

        # Test each origin in parallel with concurrency limit
        sem = asyncio.Semaphore(50)

        async def _test_one(item: dict) -> list[Finding]:
            async with sem:
                origin = item["origin"]
                origin_type = item["type"]
                method = item.get("method", "GET")
                try:
                    headers = {"Origin": origin}
                    if method == "OPTIONS":
                        headers["Access-Control-Request-Method"] = "DELETE"
                        headers["Access-Control-Request-Headers"] = "Content-Type, Authorization"
                        resp = await client.options(url, headers=headers)
                    else:
                        resp = await client.request(method, url, headers=headers)
                    resp_findings = self._analyzer.analyze(
                        url=url, request_headers=headers,
                        response_headers=dict(resp.headers),
                        method=method, scan_id=scan_id,
                        origin_type=origin_type,
                    )
                    for rf in resp_findings:
                        rf.evidence = f"origin:{origin}"
                    return resp_findings
                except Exception:
                    return []

        tasks = [_test_one(item) for item in test_origins]
        for coro in asyncio.as_completed(tasks):
            findings.extend(await coro)

        # Universal reflection detection: if a high proportion of tested origins
        # are echoed back, collapse all origin-specific findings into a single
        # ORIGIN_REFLECTION. A real misconfigured CORS server with a specific
        # regex bug typically reflects only ~10-20% of test origins, while a
        # universal reflector (like httpbin) reflects 100%; 0.85 is a safer
        # middle ground than 0.7 to avoid collapsing genuine bypass findings.
        total_tested = len(test_origins)
        if total_tested > UNIVERSAL_REFLECTION_MIN_ORIGINS:
            # IMPORTANT: use f.type.value, NOT str(f.type). FindingType is
            # (str, Enum), so str(FindingType.X) returns "FindingType.X" under
            # Python 3.11+ (the repr), which never matches plain-string sets
            # like ORIGIN_SPECIFIC_TYPES. f.type.value always returns "X".
            accepted = [f for f in findings if f.type.value in ORIGIN_SPECIFIC_TYPES]
            if len(accepted) / total_tested > UNIVERSAL_REFLECTION_THRESHOLD:
                has_creds = any(f.type.value.endswith("_CREDENTIALS") for f in accepted)
                ref_type = "ORIGIN_REFLECTION_CREDENTIALS" if has_creds else "ORIGIN_REFLECTION"
                findings = [f for f in findings if f.type.value not in ORIGIN_SPECIFIC_TYPES]
                ref_finding = Finding(
                    type=FindingType(ref_type),
                    severity=Severity.CRITICAL if has_creds else Severity.HIGH,
                    cvss_score=9.8 if has_creds else 7.5,
                    cwe_id="CWE-346",
                    url=url,
                    scan_id=scan_id,
                    evidence=f"Server reflects {len(accepted)}/{total_tested} tested origins",
                    method="ANY",
                    confidence=detection_to_exploitability(ref_type, has_creds, False),
                )
                findings.append(ref_finding)

        # Redirect CORS test - check if redirect responses carry ACAO
        try:
            resp = await client.request("OPTIONS", url, headers={"Origin": "https://evil.com"}, follow_redirects=False)
            if self._analyzer.check_redirect_cors(resp.status_code, dict(resp.headers)):
                reff = self._analyzer.analyze(
                    url=url, request_headers={"Origin": "https://evil.com"},
                    response_headers=dict(resp.headers),
                    method="OPTIONS", scan_id=scan_id, origin_type="REDIRECT",
                )
                for rf in reff:
                    rf.type = "REDIRECT_CORS_BYPASS"
                    rf.evidence = f"status:{resp.status_code}"
                findings.extend(reff)
        except Exception:
            pass

        # Proxy header test - servers may use X-Forwarded-Host to build ACAO
        proxy_headers_list = ["X-Forwarded-Host", "Forwarded", "X-Original-URL", "X-Rewrite-URL"]
        for proxy_hdr in proxy_headers_list:
            try:
                headers = {"Origin": "https://evil.com", proxy_hdr: "evil.com"}
                resp = await client.request("GET", url, headers=headers)
                acao = resp.headers.get("access-control-allow-origin", "")
                if acao:
                    pf = self._analyzer.analyze(
                        url=url, request_headers=headers,
                        response_headers=dict(resp.headers),
                        method="GET", scan_id=scan_id, origin_type="PROXY_HEADER",
                    )
                    if pf:
                        for f in pf:
                            f.evidence = f"proxy_header:{proxy_hdr}"
                        findings.extend(pf)
            except Exception:
                continue

        # JSONP callback test
        try:
            sep = "&" if "?" in url else "?"
            callback_url = f"{url}{sep}callback=test"
            resp = await client.request("GET", callback_url, timeout=10)
            ct = resp.headers.get("content-type", "")
            if "javascript" in ct or "json" in ct or "text" in ct:
                if self._analyzer.check_jsonp(getattr(resp, 'text', '') or str(resp.content, 'utf-8', errors='replace')):
                    jf = Finding(
                        type="JSONP_ENDPOINT",
                        severity=Severity.MEDIUM,
                        cvss_score=5.3, cwe_id="CWE-346",
                        url=callback_url, method="GET",
                        scan_id=scan_id, evidence="callback=test parameter accepted",
                        framework=framework,
                    )
                    findings.append(jf)
        except Exception:
            pass

        return findings

    async def _browser_validate(self, findings: list[Finding]) -> list[Finding]:
        """Validate reflection findings across Chromium, Firefox, and WebKit.
        
        To keep performance reasonable, only tests ONE representative origin
        per URL. If the browser confirms reflection for that origin, 
        ALL reflection-type findings for that URL get upgraded.
        """
        # Pick one representative (url, origin) per URL
        url_origin_map: dict[str, str] = {}
        for f in findings:
            if f.url not in url_origin_map:
                origin = ""
                if hasattr(f, "evidence") and f.evidence:
                    if f.evidence.startswith("origin:"):
                        origin = f.evidence[7:]
                if not origin:
                    origin = f.request_headers.get("Origin", "")
                # Prefer a simple origin like https://evil.com for testing
                if origin and ("evil.com" in origin or origin == "null"):
                    url_origin_map[f.url] = origin

        if not url_origin_map:
            return findings

        validator = PlaywrightCorsValidator(headless=True, timeout=20000)
        try:
            await validator.start()
        except Exception:
            return findings

        try:
            confirmed_urls: set[str] = set()
            for url in url_origin_map:
                try:
                    cr = await validator.validate(url)
                    if cr.is_confirmed:
                        confirmed_urls.add(url)
                except Exception:
                    continue
            # Upgrade all findings for confirmed URLs
            for f in findings:
                if f.url in confirmed_urls:
                    f.confidence = ConfLevel.CONFIRMED_EXPLOITABLE
        finally:
            await validator.stop()

        return findings

    def _deduplicate_by_policy(self, findings: list[Finding]) -> list[Finding]:
        """Deduplicate findings: keep one per finding type per CORS policy.
        Server-level findings (MISSING_VARY, CSP, SameSite, cache) are
        deduplicated by type alone to avoid per-origin duplication."""
        seen: dict[tuple[str, str], Finding] = {}
        server_level_seen: set[str] = set()
        result = []
        for f in findings:
            # Use f.type.value (plain string) instead of str(f.type) which
            # returns the enum repr "FindingType.X" under Python 3.11+ and
            # would never match the plain-string SERVER_LEVEL_TYPES set.
            ftype = f.type.value if hasattr(f.type, "value") else str(f.type)
            if ftype in SERVER_LEVEL_TYPES:
                if ftype not in server_level_seen:
                    server_level_seen.add(ftype)
                    result.append(f)
            else:
                key = (f.policy_hash, ftype)
                if key not in seen:
                    seen[key] = f
                    result.append(f)
        return result

    async def get_findings(self, scan_id: str) -> list[Finding]:
        return await self._storage.get_findings(scan_id)

    def _update_severity_counts(self, scan: Scan, findings: list[Finding]) -> None:
        for finding in findings:
            sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
            if sev == "critical":
                scan.critical_count += 1
            elif sev == "high":
                scan.high_count += 1
            elif sev == "medium":
                scan.medium_count += 1
            elif sev == "low":
                scan.low_count += 1
            else:
                scan.info_count += 1
