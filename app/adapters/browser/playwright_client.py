"""Multi-browser CORS validation using Playwright (Chromium, Firefox, WebKit).

Uses a local HTTP server as the page origin. The browser sends the local
server's origin in the Origin header. If the target reflects any arbitrary
origin, the fetch succeeds and the vulnerability is CONFIRMED_EXPLOITABLE.
"""

import asyncio
import json
import socket
import threading
from dataclasses import dataclass, field
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Optional


BROWSER_TYPES = ["chromium", "firefox", "webkit"]

CORS_CHECK_PAGE = """<!DOCTYPE html>
<html><body>
<script>
(async () => {
    const url = arguments[0];
    try {
        const resp = await fetch(url, {
            mode: 'cors',
            credentials: 'include',
        });
        const acao = resp.headers.get('Access-Control-Allow-Origin');
        const creds = resp.headers.get('Access-Control-Allow-Credentials');
        const text = await resp.text();
        return {
            success: true,
            status: resp.status,
            acao: acao,
            credentials: creds,
            bodyLength: text.length,
        };
    } catch (e) {
        return {
            success: false,
            error: e.message,
        };
    }
})()
</script>
</body></html>
"""


@dataclass
class BrowserResult:
    browser: str
    success: bool
    status: int = 0
    acao: str = ""
    credentials: str = ""
    body_length: int = 0
    error: str = ""
    supported: bool = True


@dataclass
class CrossBrowserResult:
    url: str
    results: list[BrowserResult] = field(default_factory=list)

    @property
    def confirmed_by(self) -> list[str]:
        return [r.browser for r in self.results if r.success]

    @property
    def total_supported(self) -> int:
        return sum(1 for r in self.results if r.supported)

    @property
    def is_confirmed(self) -> bool:
        return any(r.success for r in self.results)


class LocalCorsServer:
    """Minimal HTTP server that serves the CORS check page."""

    def __init__(self):
        self._server: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.host = "127.0.0.1"
        self.port = 0

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(CORS_CHECK_PAGE.encode())

        def log_message(self, format, *args):
            pass  # suppress logs

    def start(self) -> str:
        self._server = HTTPServer((self.host, 0), self._Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://{self.host}:{self.port}"

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server = None


class PlaywrightCorsValidator:
    """Validate CORS findings using real browser engines with local server."""

    def __init__(self, headless: bool = True, timeout: int = 20000):
        self._headless = headless
        self._timeout = timeout
        self._playwright = None
        self._browsers: dict[str, any] = {}
        self._local_server: Optional[LocalCorsServer] = None

    async def start(self):
        """Launch local server and all browser engines."""
        if self._local_server:
            return

        # Start local HTTP server
        self._local_server = LocalCorsServer()
        self._page_origin = self._local_server.start()

        try:
            from playwright.async_api import async_playwright
            self._playwright = await async_playwright().start()
            launch_opts = {"headless": self._headless}

            for bt in BROWSER_TYPES:
                try:
                    browser_type = getattr(self._playwright, bt)
                    browser = await browser_type.launch(**launch_opts)
                    self._browsers[bt] = browser
                except Exception as e:
                    self._browsers[bt] = e
        except ImportError:
            self._playwright = None

    async def stop(self):
        """Close all browser engines and local server."""
        for bt, browser in self._browsers.items():
            if isinstance(browser, Exception):
                continue
            try:
                await browser.close()
            except Exception:
                pass
        self._browsers.clear()
        if self._playwright:
            await self._playwright.stop()
            self._playwright = None
        if self._local_server:
            self._local_server.stop()
            self._local_server = None

    @property
    def page_origin(self) -> str:
        return self._page_origin if self._local_server else "http://localhost:0"

    async def validate(self, url: str) -> CrossBrowserResult:
        """Test CORS request across all browsers.
        
        The browser loads a page from localhost, which makes a fetch()
        to the target URL. The browser sends Origin: http://localhost:XXXX.
        If the target reflects this origin, CORS succeeds => CONFIRMED.
        """
        result = CrossBrowserResult(url=url)

        for bt in BROWSER_TYPES:
            browser_obj = self._browsers.get(bt)
            if isinstance(browser_obj, Exception):
                result.results.append(BrowserResult(
                    browser=bt, success=False, supported=False,
                    error=f"Launch failed: {browser_obj}",
                ))
                continue
            if browser_obj is None:
                result.results.append(BrowserResult(
                    browser=bt, success=False, supported=False,
                    error="Not launched",
                ))
                continue

            br_result = await self._validate_single(browser_obj, bt, url)
            result.results.append(br_result)

        return result

    async def _validate_single(self, browser, browser_name: str, url: str) -> BrowserResult:
        """Validate CORS in a single browser using local server page."""
        try:
            context = await browser.new_context(
                bypass_csp=True,
                ignore_https_errors=True,
            )
            page = await context.new_page()
            page.set_default_timeout(self._timeout)

            # Load the check page from our local server (uses cached origin, does NOT create new server)
            await page.goto(self._page_origin, wait_until="domcontentloaded")

            # Execute CORS check against target
            js_result = await page.evaluate(
                "(url) => fetch(url, { mode: 'cors', credentials: 'include' })"
                ".then(r => ({ success: true, status: r.status, acao: r.headers.get('Access-Control-Allow-Origin'), credentials: r.headers.get('Access-Control-Allow-Credentials') }))"
                ".catch(e => ({ success: false, error: e.message }))",
                url
            )

            await context.close()

            if js_result.get("success"):
                return BrowserResult(
                    browser=browser_name,
                    success=True,
                    status=js_result.get("status", 0),
                    acao=js_result.get("acao", ""),
                    credentials=js_result.get("credentials", ""),
                )
            else:
                return BrowserResult(
                    browser=browser_name,
                    success=False,
                    error=js_result.get("error", "Unknown error"),
                )
        except Exception as e:
            return BrowserResult(
                browser=browser_name,
                success=False,
                error=str(e),
            )
