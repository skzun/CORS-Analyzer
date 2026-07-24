import typer
import asyncio
import json
from typing import Optional
from pathlib import Path
from urllib.parse import urlparse

from app.config.settings import settings
from app.adapters.http.httpx_client import HttpxClient
from app.core.analyzer import CorsAnalyzer
from app.core.origin_generator import generate_test_origins
from app.core.framework_detector import FrameworkDetector
from app.core.api_discovery import ApiDiscovery
from app.core.policy_grouper import PolicyGrouper
from app.core.poc_generator import PocGenerator
from app.core.classification import ConfidenceLevel

app = typer.Typer(
    name="cors-analyzer",
    help="CORS Analysis Tool - Automated CORS vulnerability scanner",
    add_completion=False,
)


def run_async(coro):
    return asyncio.run(coro)


@app.callback()
def callback():
    pass


@app.command("scan")
def scan_target(
    target: str = typer.Argument(..., help="Target URL to scan"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file (JSON)"),
    timeout: int = typer.Option(settings.scan_timeout, "--timeout", "-t", help="Request timeout in seconds"),
    discover_apis: bool = typer.Option(True, "--discover/--no-discover", help="Auto-discover API endpoints"),
    group_policies: bool = typer.Option(True, "--group/--no-group", help="Group findings by CORS policy"),
    poc: bool = typer.Option(False, "--poc", help="Generate PoC HTML files for confirmed exploits"),
    framework_bypass: bool = typer.Option(True, "--fw-bypass/--no-fw-bypass", help="Test framework-specific bypasses"),
    browser_validate: bool = typer.Option(True, "--browser/--no-browser", help="Validate with real browsers (Chromium, Firefox, WebKit)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
):
    """Scan a target URL for CORS misconfigurations with advanced detection."""
    typer.echo(f"Target: {target}")
    typer.echo(f"Platform: {settings.platform_name} | Timeout: {timeout}s")
    typer.echo(f"Options: APIs={discover_apis}, Group={group_policies}, POC={poc}, FW Bypass={framework_bypass}, Browser={browser_validate}")

    async def _scan():
        client = HttpxClient(timeout=timeout)
        analyzer = CorsAnalyzer()
        fw_detector = FrameworkDetector()
        poc_gen = PocGenerator()
        grouper = PolicyGrouper()
        all_findings = []
        scanned_urls = [target]

        # Phase 1: API Discovery
        if discover_apis:
            typer.echo("Phase 1: Discovering API endpoints...")
            discovery = ApiDiscovery(target)
            api_paths = discovery.discover_paths()
            for ep in api_paths:
                try:
                    resp = await client.request("GET", ep.url, timeout=5)
                    if resp.status_code < 500:
                        scanned_urls.append(ep.url)
                        if verbose:
                            typer.echo(f"  Found: {ep.url} ({resp.status_code})")
                        ct = resp.headers.get("content-type", "")
                        if "json" in ct and any(p in ep.url.lower() for p in ["swagger", "openapi", "api-doc"]):
                            sw_eps = discovery.discover_from_swagger(resp.text)
                            for sw_ep in sw_eps:
                                scanned_urls.append(sw_ep.url)
                except Exception:
                    continue
            typer.echo(f"  Found {len(scanned_urls)} URL(s) to test")

        # Phase 2: Framework detection
        framework = ""
        if framework_bypass:
            typer.echo("Phase 2: Detecting framework...")
            try:
                resp = await client.request("GET", target, timeout=10)
                fw_info = fw_detector.detect(dict(resp.headers))
                if fw_info:
                    framework = fw_info.name
                    typer.echo(f"  Detected: {fw_info}")
                else:
                    typer.echo("  No framework detected")
            except Exception as e:
                typer.echo(f"  Detection failed: {e}")

        # Phase 3: CORS Testing
        typer.echo("Phase 3: Testing CORS configurations...")
        for url in scanned_urls:
            test_origins = generate_test_origins(url)

            if framework and framework_bypass:
                hostname = urlparse(url).netloc.split(":")[0]
                fb = fw_detector.get_bypass_origins(framework, hostname)
                test_origins.extend(fb)
                gb = fw_detector.get_generic_bypasses(hostname)
                test_origins.extend(gb)

            sem = asyncio.Semaphore(50)

            async def _test_one(item: dict) -> list:
                origin = item["origin"]
                origin_type = item["type"]
                method = item.get("method", "GET")
                try:
                    if verbose:
                        short = origin[:60] + "..." if len(origin) > 60 else origin
                        typer.echo(f"    Testing [{origin_type:30s}] {short}")
                    headers = {"Origin": origin}
                    if method == "OPTIONS":
                        headers["Access-Control-Request-Method"] = "DELETE"
                        headers["Access-Control-Request-Headers"] = "Content-Type, Authorization"
                        resp = await client.options(url, headers=headers)
                    else:
                        resp = await client.request(method, url, headers=headers)
                    findings = analyzer.analyze(
                        url=url, request_headers=headers,
                        response_headers=dict(resp.headers),
                        method=method, origin_type=origin_type,
                    )
                    for rf in findings:
                        rf.evidence = f"origin:{origin}"
                    if group_policies:
                        for f in findings:
                            grouper.add_result(url, dict(resp.headers), [f], framework)
                    return findings
                except Exception as e:
                    if verbose:
                        typer.echo(f"    Error: {e}")
                    return []

            tasks = [_test_one(item) for item in test_origins]
            for coro in asyncio.as_completed(tasks):
                all_findings.extend(await coro)

            # Redirect CORS test
            try:
                resp = await client.request("OPTIONS", url, headers={"Origin": "https://evil.com"}, follow_redirects=False)
                if analyzer.check_redirect_cors(resp.status_code, dict(resp.headers)):
                    rf = analyzer.analyze(
                        url=url, request_headers={"Origin": "https://evil.com"},
                        response_headers=dict(resp.headers),
                        method="OPTIONS", origin_type="REDIRECT",
                    )
                    for f in rf:
                        f.type = "REDIRECT_CORS_BYPASS"
                        f.evidence = f"status:{resp.status_code}"
                    all_findings.extend(rf)
            except Exception:
                pass

            # Proxy header test
            for proxy_hdr in ["X-Forwarded-Host", "Forwarded", "X-Original-URL", "X-Rewrite-URL"]:
                try:
                    headers = {"Origin": "https://evil.com", proxy_hdr: "evil.com"}
                    resp = await client.request("GET", url, headers=headers)
                    acao = resp.headers.get("access-control-allow-origin", "")
                    if acao:
                        pf = analyzer.analyze(
                            url=url, request_headers=headers,
                            response_headers=dict(resp.headers),
                            method="GET", origin_type="PROXY_HEADER",
                        )
                        if pf:
                            for f in pf:
                                f.evidence = f"proxy_header:{proxy_hdr}"
                            all_findings.extend(pf)
                except Exception:
                    continue

            # JSONP callback test
            try:
                sep = "&" if "?" in url else "?"
                callback_url = f"{url}{sep}callback=test"
                resp = await client.request("GET", callback_url, timeout=10)
                ct = resp.headers.get("content-type", "")
                if "javascript" in ct or "json" in ct or "text" in ct:
                    if analyzer.check_jsonp(getattr(resp, 'text', '') or str(resp.content, 'utf-8', errors='replace')):
                        from app.domain.entities.finding import Finding, Severity
                        jf = Finding(
                            type="JSONP_ENDPOINT",
                            severity=Severity.MEDIUM,
                            cvss_score=5.3, cwe_id="CWE-346",
                            url=callback_url, method="GET",
                            evidence="callback=test parameter accepted",
                            framework=framework,
                        )
                        all_findings.append(jf)
            except Exception:
                pass

        await client.close()

        # Phase 4: Browser validation
        if browser_validate:
            typer.echo("Phase 4: Validating with real browsers (Chromium, Firefox, WebKit)...")
            from app.adapters.browser.playwright_client import PlaywrightCorsValidator
            validator = PlaywrightCorsValidator(headless=True, timeout=20000)
            try:
                await validator.start()
                # Pick one representative origin per URL
                url_to_test: dict[str, str] = {}
                for f in all_findings:
                    if f.url not in url_to_test:
                        origin = ""
                        if hasattr(f, "evidence") and f.evidence:
                            if f.evidence.startswith("origin:"):
                                origin = f.evidence[7:]
                        if not origin:
                            origin = f.request_headers.get("Origin", "")
                        if origin and f.url and ("evil.com" in origin or origin == "null"):
                            url_to_test[f.url] = origin
                confirmed_urls: set[str] = set()
                for url, origin in url_to_test.items():
                    cr = await validator.validate(url)
                    if cr.is_confirmed:
                        browsers = ", ".join(cr.confirmed_by)
                        typer.echo(f"  [OK] {url} -> confirmed by: {browsers}")
                        confirmed_urls.add(url)
                    else:
                        if verbose:
                            typer.echo(f"  [- ] {url} -> not confirmed by any browser")
                # Upgrade all findings on confirmed URLs
                for f in all_findings:
                    if f.url in confirmed_urls:
                        f.confidence = ConfidenceLevel.CONFIRMED_EXPLOITABLE
            except ImportError:
                typer.echo("  Playwright not installed. Install: pip install playwright && playwright install")
            except Exception as e:
                if verbose:
                    typer.echo(f"  Browser validation error: {e}")
            finally:
                try:
                    await validator.stop()
                except Exception:
                    pass

        # Deduplicate by policy
        if group_policies:
            grouped = grouper.get_groups()
            all_findings = []
            for g in grouped:
                for f in g.findings:
                    all_findings.append(f)

        # Generate POCs
        if poc:
            poc_dir = Path("pocs")
            poc_dir.mkdir(exist_ok=True)
            for f in all_findings:
                if f.confidence == ConfidenceLevel.CONFIRMED_EXPLOITABLE:
                    poc_path = str(poc_dir / f"poc_{f.id}.html")
                    poc_gen.save_poc(f, poc_path)
                    typer.echo(f"  PoC generated: {poc_path}")

        return all_findings, grouped if group_policies else []

    findings, groups = run_async(_scan())

    # Summary
    critical = sum(1 for f in findings if f.severity.value == "critical")
    high = sum(1 for f in findings if f.severity.value == "high")
    medium = sum(1 for f in findings if f.severity.value == "medium")
    low = sum(1 for f in findings if f.severity.value == "low")
    confirmed = sum(1 for f in findings if f.confidence == ConfidenceLevel.CONFIRMED_EXPLOITABLE)
    potential = sum(1 for f in findings if f.confidence == ConfidenceLevel.POTENTIALLY_EXPLOITABLE)
    insecure = sum(1 for f in findings if f.confidence == ConfidenceLevel.INSECURE_CONFIG)

    typer.echo("\n=== Scan Results ===")
    typer.echo(f"  Total Findings: {len(findings)}")
    typer.echo(f"  Critical: {critical} | High: {high} | Medium: {medium} | Low: {low}")
    typer.echo(f"  [insecure_config]={insecure} [potentially_exploitable]={potential} [confirmed_exploitable]={confirmed}")

    if groups:
        typer.echo(f"\n  CORS Policy Groups: {len(groups)}")
        for g in groups:
            typer.echo(f"    Policy {g.policy_hash}: ACao={g.representative_headers.get('access-control-allow-origin', 'N/A')} | {g.endpoint_count} endpoints")

    if findings:
        typer.echo("\nFindings:")
        for f in findings:
            sev_tag = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED]", "low": "[LOW]", "info": "[INFO]"}
            tag = sev_tag.get(f.severity.value, "[?]")
            conf_tag = f"[{f.confidence.value}]" if f.confidence else ""
            typer.echo(f"  {tag} {conf_tag} {f.type}")
            typer.echo(f"     URL: {f.url}")
            if f.framework:
                typer.echo(f"     Framework: {f.framework}")
            if f.has_auth:
                typer.echo(f"     Auth: {f.auth_type}")
            typer.echo(f"     CWE: {f.cwe_id} | CVSS: {f.cvss_score}")

    if output:
        output_path = Path(output)
        output_path.write_text(json.dumps([{
            "type": f.type.value if hasattr(f.type, "value") else str(f.type),
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "confidence": f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence),
            "url": f.url,
            "framework": f.framework,
            "has_auth": f.has_auth,
            "auth_type": f.auth_type,
            "cvss_score": f.cvss_score,
            "cwe_id": f.cwe_id,
        } for f in findings], indent=2))
        typer.echo(f"\nResults saved to: {output}")


@app.command("version")
def version():
    """Show version information."""
    typer.echo(f"CORS Analyzer v{settings.version}")
    typer.echo(f"Platform: {settings.platform_name}")
    typer.echo(f"Data directory: {settings.data_dir}")


@app.command("gui")
def gui():
    """Launch the graphical user interface (Windows)."""
    try:
        from app.gui.app import run_gui
        run_gui()
    except ImportError as e:
        typer.echo(f"Error: GUI dependencies not available. {e}", err=True)
        typer.echo("On Windows, install with: pip install -e .[gui]", err=True)
        raise typer.Exit(code=1)


@app.command("list")
def list_scans(
    limit: int = typer.Option(50, "--limit", "-l", help="Maximum number of scans to list"),
):
    """List recent scans."""
    from app.services.scan_service import ScanService
    service = ScanService()

    async def _list():
        return await service.list_scans(limit=limit)

    scans = run_async(_list())
    if not scans:
        typer.echo("No scans found.")
        return

    typer.echo(f"{'ID':<40} {'Target':<50} {'Status':<12} {'Findings':<10}")
    typer.echo("-" * 112)
    for s in scans:
        typer.echo(f"{s.id:<40} {s.target_url:<50} {s.status.value:<12} {s.findings_count:<10}")


@app.command("poc")
def generate_poc(
    finding_id: str = typer.Argument(..., help="Finding ID from a previous scan"),
    output: str = typer.Option("poc.html", "--output", "-o", help="Output HTML file path"),
):
    """Generate a PoC HTML file for a specific finding."""
    from app.services.scan_service import ScanService
    from app.core.poc_generator import PocGenerator

    async def _get():
        service = ScanService()
        scans = await service.list_scans(limit=100)
        for scan in scans:
            findings = await service.get_findings(scan.id)
            for f in findings:
                if f.id == finding_id:
                    return f
        return None

    finding = run_async(_get())
    if not finding:
        typer.echo(f"Finding {finding_id} not found.")
        raise typer.Exit(1)

    gen = PocGenerator()
    path = gen.save_poc(finding, output)
    typer.echo(f"PoC saved to: {path}")


def run_cli():
    app(prog_name="cors-analyzer")
