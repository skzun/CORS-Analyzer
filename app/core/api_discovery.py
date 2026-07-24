"""Automatic API endpoint discovery before CORS testing.

Discovers:
- Swagger/OpenAPI docs (v2, v3, JSON, YAML)
- GraphQL endpoints
- Common API paths
- JavaScript files with API endpoints
"""

import json
import re
from typing import Optional
from urllib.parse import urljoin, urlparse


COMMON_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/rest", "/rest/v1", "/rest/v2",
    "/swagger.json", "/swagger.yaml", "/swagger.yml",
    "/api-docs", "/api-docs.json", "/api-docs.yaml",
    "/v1", "/v2", "/v3",
    "/openapi.json", "/openapi.yaml",
    "/graphql", "/graphiql", "/gql",
    "/.well-known/openid-configuration",
    "/health", "/healthz", "/readyz",
    "/metrics", "/info",
    "/jsonp", "/jsonp.php", "/callback", "/cb",
    "/proxy", "/proxy.php",
    "/rpc", "/soap", "/xmlrpc",
]

COMMON_API_PREFIXES = [
    "/api/", "/rest/", "/v1/", "/v2/", "/v3/",
    "/graphql", "/service/", "/services/",
    "/internal/", "/private/", "/public/",
]

API_ENDPOINT_REGEX = re.compile(
    r'["\']((?:https?://[a-zA-Z0-9_.-]+)?(?:/api|/rest|/v[1-9]|/graphql)[a-zA-Z0-9_\-/.?&=]*)["\']'
)


class DiscoveredEndpoint:
    def __init__(self, url: str, source: str, method: str = "GET"):
        self.url = url
        self.source = source
        self.method = method

    def __repr__(self) -> str:
        return f"{self.method} {self.url} ({self.source})"


class ApiDiscovery:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self._parsed = urlparse(base_url)

    def discover_paths(self) -> list[DiscoveredEndpoint]:
        """Discover potential API endpoints from common paths."""
        endpoints = []
        for path in COMMON_API_PATHS:
            url = urljoin(self.base_url, path)
            endpoints.append(DiscoveredEndpoint(url, source="common_paths"))
        return endpoints

    def discover_from_swagger(self, swagger_content: str) -> list[DiscoveredEndpoint]:
        """Extract API endpoints from Swagger/OpenAPI spec."""
        endpoints = []
        try:
            spec = json.loads(swagger_content)
            paths = spec.get("paths", {})
            for path, methods in paths.items():
                full_url = urljoin(self.base_url, path)
                for method in methods:
                    if method.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                        endpoints.append(DiscoveredEndpoint(
                            full_url, source="swagger", method=method.upper()
                        ))
        except (json.JSONDecodeError, AttributeError):
            pass
        return endpoints

    def discover_from_js(self, js_content: str) -> list[DiscoveredEndpoint]:
        """Extract API endpoints from JavaScript source."""
        endpoints = []
        matches = API_ENDPOINT_REGEX.findall(js_content)
        for path in matches:
            if path.startswith("http"):
                url = path
            else:
                url = urljoin(self.base_url, path)
            # Filter common false positives
            if any(p in path for p in [
                "google-analytics", "facebook", "twitter",
                "jquery", "bootstrap",
            ]):
                continue
            endpoints.append(DiscoveredEndpoint(url, source="javascript"))
        return endpoints

    def categorize_endpoints(self, endpoints: list[DiscoveredEndpoint]) -> dict[str, list[DiscoveredEndpoint]]:
        """Categorize endpoints by type."""
        categories = {
            "openapi": [],
            "graphql": [],
            "rest": [],
            "health": [],
            "js_discovered": [],
            "other": [],
        }
        for ep in endpoints:
            path = ep.url.lower()
            if "swagger" in path or "openapi" in path or "api-doc" in path:
                categories["openapi"].append(ep)
            elif "graphql" in path or "graphiql" in path:
                categories["graphql"].append(ep)
            elif any(p in path for p in ["/api/", "/rest/", "/v1/", "/v2/"]):
                categories["rest"].append(ep)
            elif "health" in path or "readyz" in path or "metrics" in path:
                categories["health"].append(ep)
            elif ep.source == "javascript":
                categories["js_discovered"].append(ep)
            else:
                categories["other"].append(ep)
        return categories
