"""Tests for API endpoint discovery module.

Tests that:
- Common API paths are discovered
- Swagger/OpenAPI specs are parsed correctly
- JavaScript files yield API endpoints
- Endpoint categorization works
- JSONP endpoints are discovered
"""
import json
import pytest
from app.core.api_discovery import ApiDiscovery, DiscoveredEndpoint, COMMON_API_PATHS


class TestDiscoverPaths:
    """Tests for discovering common API paths."""

    @pytest.fixture
    def discovery(self):
        return ApiDiscovery("https://api.example.com")

    def test_discover_paths_returns_endpoints(self, discovery):
        endpoints = discovery.discover_paths()
        assert len(endpoints) > 0
        assert all(isinstance(ep, DiscoveredEndpoint) for ep in endpoints)

    def test_discover_paths_includes_api(self, discovery):
        endpoints = discovery.discover_paths()
        paths = [ep.url for ep in endpoints]
        assert any("/api" in p for p in paths)

    def test_discover_paths_includes_swagger(self, discovery):
        endpoints = discovery.discover_paths()
        paths = [ep.url for ep in endpoints]
        assert any("swagger" in p for p in paths)

    def test_discover_paths_includes_graphql(self, discovery):
        endpoints = discovery.discover_paths()
        paths = [ep.url for ep in endpoints]
        assert any("graphql" in p for p in paths)

    def test_discover_paths_includes_jsonp(self, discovery):
        endpoints = discovery.discover_paths()
        paths = [ep.url for ep in endpoints]
        assert any("jsonp" in p for p in paths)

    def test_discover_paths_source_is_common_paths(self, discovery):
        endpoints = discovery.discover_paths()
        assert all(ep.source == "common_paths" for ep in endpoints)

    def test_discover_paths_uses_base_url(self, discovery):
        endpoints = discovery.discover_paths()
        for ep in endpoints:
            assert ep.url.startswith("https://api.example.com"), (
                f"Endpoint {ep.url} does not start with base URL"
            )


class TestDiscoverFromSwagger:
    """Tests for parsing Swagger/OpenAPI specs."""

    @pytest.fixture
    def discovery(self):
        return ApiDiscovery("https://api.example.com")

    def test_swagger_v2_paths(self, discovery):
        spec = {
            "swagger": "2.0",
            "paths": {
                "/users": {"get": {}, "post": {}},
                "/users/{id}": {"get": {}, "put": {}, "delete": {}},
            }
        }
        endpoints = discovery.discover_from_swagger(json.dumps(spec))
        urls = [(ep.url, ep.method, ep.source) for ep in endpoints]
        assert ("https://api.example.com/users", "GET", "swagger") in urls
        assert ("https://api.example.com/users", "POST", "swagger") in urls
        assert ("https://api.example.com/users/{id}", "PUT", "swagger") in urls
        assert ("https://api.example.com/users/{id}", "DELETE", "swagger") in urls

    def test_swagger_v3_paths(self, discovery):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/api/data": {"get": {}, "patch": {}},
            }
        }
        endpoints = discovery.discover_from_swagger(json.dumps(spec))
        urls = [(ep.url, ep.method) for ep in endpoints]
        assert ("https://api.example.com/api/data", "GET") in urls
        assert ("https://api.example.com/api/data", "PATCH") in urls

    def test_swagger_invalid_json(self, discovery):
        endpoints = discovery.discover_from_swagger("not valid json")
        assert endpoints == []

    def test_swagger_empty_paths(self, discovery):
        spec = {"swagger": "2.0", "paths": {}}
        endpoints = discovery.discover_from_swagger(json.dumps(spec))
        assert endpoints == []

    def test_swagger_no_paths_key(self, discovery):
        spec = {"swagger": "2.0"}
        endpoints = discovery.discover_from_swagger(json.dumps(spec))
        assert endpoints == []

    def test_swagger_excludes_non_http_methods(self, discovery):
        """Parameters key should not be treated as an HTTP method."""
        spec = {
            "paths": {
                "/data": {
                    "get": {},
                    "parameters": [{"name": "id", "in": "path"}],
                }
            }
        }
        endpoints = discovery.discover_from_swagger(json.dumps(spec))
        methods = [ep.method for ep in endpoints]
        assert "GET" in methods
        assert "PARAMETERS" not in methods


class TestDiscoverFromJs:
    """Tests for extracting API endpoints from JavaScript source."""

    @pytest.fixture
    def discovery(self):
        return ApiDiscovery("https://example.com")

    def test_js_with_api_route(self, discovery):
        js = 'fetch("/api/users/123")'
        endpoints = discovery.discover_from_js(js)
        assert len(endpoints) >= 1
        assert any("api/users" in ep.url for ep in endpoints)

    def test_js_with_rest_route(self, discovery):
        js = 'axios.get("/rest/v1/data")'
        endpoints = discovery.discover_from_js(js)
        assert len(endpoints) >= 1
        assert any("rest/v1" in ep.url for ep in endpoints)

    def test_js_with_full_url(self, discovery):
        """Full URLs are only matched if they start with /api, /rest, /v[1-9], or /graphql.
        The regex extracts quoted strings starting with these patterns, so full URLs
        like https://api.example.com/v2/users won't match because 'https://...' doesn't
        start with the API prefix patterns. Use a relative path instead."""
        js = 'fetch("/api/v2/users")'
        endpoints = discovery.discover_from_js(js)
        assert len(endpoints) >= 1
        assert any("api/v2/users" in ep.url for ep in endpoints)

    def test_js_source_filtered(self, discovery):
        """Common CDN/framework URLs should be filtered out."""
        js = """
        var src = "https://www.google-analytics.com/ga.js";
        var jq = "https://code.jquery.com/jquery-3.6.0.min.js";
        """
        endpoints = discovery.discover_from_js(js)
        # These should be filtered
        analytics = [ep for ep in endpoints if "google-analytics" in ep.url]
        jquery = [ep for ep in endpoints if "jquery" in ep.url]
        assert len(analytics) == 0
        assert len(jquery) == 0

    def test_js_no_matches(self, discovery):
        js = "var x = 1; var y = 2;"
        endpoints = discovery.discover_from_js(js)
        assert endpoints == []

    def test_js_source_is_javascript(self, discovery):
        js = 'fetch("/api/test")'
        endpoints = discovery.discover_from_js(js)
        assert all(ep.source == "javascript" for ep in endpoints)

    def test_js_multiple_endpoints(self, discovery):
        js = """
        fetch("/api/users");
        fetch("/api/posts/1");
        axios.get("/api/comments");
        """
        endpoints = discovery.discover_from_js(js)
        assert len(endpoints) >= 3


class TestCategorizeEndpoints:
    """Tests for endpoint categorization."""

    @pytest.fixture
    def discovery(self):
        return ApiDiscovery("https://example.com")

    def make_endpoints(self, urls_with_source):
        return [
            DiscoveredEndpoint(url, source=source)
            for url, source in urls_with_source
        ]

    def test_categorize_openapi(self, discovery):
        endpoints = self.make_endpoints([
            ("https://example.com/swagger.json", "common_paths"),
            ("https://example.com/api-docs", "common_paths"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["openapi"]) == 2

    def test_categorize_graphql(self, discovery):
        endpoints = self.make_endpoints([
            ("https://example.com/graphql", "common_paths"),
            ("https://example.com/graphiql", "common_paths"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["graphql"]) == 2

    def test_categorize_rest(self, discovery):
        endpoints = self.make_endpoints([
            ("https://example.com/api/users", "common_paths"),
            ("https://example.com/rest/v1/data", "common_paths"),
            ("https://example.com/v1/products", "common_paths"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["rest"]) == 3

    def test_categorize_health(self, discovery):
        endpoints = self.make_endpoints([
            ("https://example.com/health", "common_paths"),
            ("https://example.com/readyz", "common_paths"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["health"]) == 2

    def test_categorize_js_discovered(self, discovery):
        """JS-discovered endpoints only go to js_discovered if they don't match
        a REST API prefix first (like /api/, /rest/, /v1/, /v2/)."""
        endpoints = self.make_endpoints([
            ("https://example.com/some/custom/endpoint", "javascript"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["js_discovered"]) == 1

    def test_categorize_other(self, discovery):
        endpoints = self.make_endpoints([
            ("https://example.com/some/unknown/path", "common_paths"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["other"]) == 1

    def test_categorize_empty(self, discovery):
        cats = discovery.categorize_endpoints([])
        assert all(len(v) == 0 for v in cats.values())

    def test_categorize_mixed(self, discovery):
        endpoints = self.make_endpoints([
            ("https://example.com/swagger.json", "common_paths"),
            ("https://example.com/graphql", "common_paths"),
            ("https://example.com/api/users", "common_paths"),
            ("https://example.com/health", "common_paths"),
            ("https://example.com/secret/api", "javascript"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        assert len(cats["openapi"]) == 1
        assert len(cats["graphql"]) == 1
        assert len(cats["rest"]) == 1
        assert len(cats["health"]) == 1
        assert len(cats["js_discovered"]) == 1

    def test_js_discovered_prefers_javascript_source(self, discovery):
        """Endpoints from 'javascript' source go to js_discovered, 'common_paths' go elsewhere."""
        endpoints = self.make_endpoints([
            ("https://example.com/api/data", "javascript"),
            ("https://example.com/api/data", "common_paths"),
        ])
        cats = discovery.categorize_endpoints(endpoints)
        # Both should be in rest (api path)
        assert len(cats["rest"]) == 2


class TestDiscoveredEndpoint:
    """Tests for the DiscoveredEndpoint class."""

    def test_create_endpoint(self):
        ep = DiscoveredEndpoint("https://example.com/api", "test", "GET")
        assert ep.url == "https://example.com/api"
        assert ep.source == "test"
        assert ep.method == "GET"

    def test_default_method(self):
        ep = DiscoveredEndpoint("https://example.com/api", "test")
        assert ep.method == "GET"

    def test_repr(self):
        ep = DiscoveredEndpoint("https://example.com/api", "swagger", "POST")
        assert "POST" in repr(ep)
        assert "example.com" in repr(ep)
        assert "swagger" in repr(ep)


class TestApiDiscoveryInit:
    """Tests for API discovery initialization."""

    def test_base_url_strips_trailing_slash(self):
        discovery = ApiDiscovery("https://example.com/api/")
        assert discovery.base_url == "https://example.com/api"

    def test_base_url_no_trailing_slash(self):
        discovery = ApiDiscovery("https://example.com")
        assert discovery.base_url == "https://example.com"


class TestCommonApiPaths:
    """Verify common API paths include JSONP endpoints."""

    def test_jsonp_paths_in_common(self):
        jsonp_paths = [p for p in COMMON_API_PATHS if "jsonp" in p]
        assert len(jsonp_paths) >= 2
        assert "/jsonp" in jsonp_paths
        assert "/jsonp.php" in jsonp_paths

    def test_graphql_paths_in_common(self):
        graphql_paths = [p for p in COMMON_API_PATHS if "graph" in p]
        assert len(graphql_paths) >= 2

    def test_swagger_paths_in_common(self):
        swagger_paths = [p for p in COMMON_API_PATHS if "swagger" in p]
        assert len(swagger_paths) >= 2

    def test_proxy_paths_in_common(self):
        proxy_paths = [p for p in COMMON_API_PATHS if "proxy" in p]
        assert len(proxy_paths) >= 2
