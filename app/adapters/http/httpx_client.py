import httpx
from typing import Optional
from dataclasses import dataclass, field


@dataclass
class HttpResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    url: str
    method: str


class HttpxClient:
    def __init__(self, timeout: int = 30, max_redirects: int = 10, verify_ssl: bool = True):
        self._timeout = timeout
        self._max_redirects = max_redirects
        self._verify_ssl = verify_ssl
        self._client: Optional[httpx.AsyncClient] = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            limits = httpx.Limits(max_connections=100, max_keepalive_connections=20)
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self._timeout),
                follow_redirects=True,
                verify=self._verify_ssl,
                limits=limits,
            )
        return self._client

    async def request(self, method: str, url: str, headers: Optional[dict[str, str]] = None, timeout: Optional[int] = None, follow_redirects: bool = True) -> HttpResponse:
        client = await self._get_client()
        resp = await client.request(method, url, headers=headers, timeout=timeout, follow_redirects=follow_redirects)
        return HttpResponse(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
            url=str(resp.url),
            method=method,
        )

    async def get(self, url: str, headers: Optional[dict[str, str]] = None) -> HttpResponse:
        return await self.request("GET", url, headers=headers)

    async def options(self, url: str, headers: Optional[dict[str, str]] = None) -> HttpResponse:
        return await self.request("OPTIONS", url, headers=headers)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None
