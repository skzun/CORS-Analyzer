import pytest
from app.core.parser import parse_cors_headers, parse_origin, is_origin_reflection, has_wildcard_with_credentials, is_dangerous_method, excessive_max_age, origin_matches_pattern
from app.domain.value_objects.cors_header import CorsHeaders
from app.domain.value_objects.origin import Origin


class TestParseCorsHeaders:
    def test_empty_headers(self):
        cors = parse_cors_headers({})
        assert cors.allow_origin is None
        assert cors.allow_credentials is False
        assert not cors.has_cors_headers()

    def test_with_acao(self):
        cors = parse_cors_headers({"Access-Control-Allow-Origin": "*"})
        assert cors.allow_origin == "*"
        assert cors.has_cors_headers()

    def test_with_credentials(self):
        cors = parse_cors_headers({"Access-Control-Allow-Credentials": "true"})
        assert cors.allow_credentials is True

    def test_with_methods(self):
        cors = parse_cors_headers({"Access-Control-Allow-Methods": "GET, POST, PUT"})
        assert cors.allow_methods == ["GET", "POST", "PUT"]

    def test_with_max_age(self):
        cors = parse_cors_headers({"Access-Control-Max-Age": "3600"})
        assert cors.max_age == 3600

    def test_invalid_max_age(self):
        cors = parse_cors_headers({"Access-Control-Max-Age": "invalid"})
        assert cors.max_age is None

    def test_vary_header(self):
        cors = parse_cors_headers({"Vary": "Origin, Accept-Encoding"})
        assert cors.vary == ["Origin", "Accept-Encoding"]
        assert cors.has_vary_origin is True

    def test_missing_vary(self):
        cors = parse_cors_headers({})
        assert cors.has_vary_origin is False


class TestParseOrigin:
    def test_valid_origin(self):
        origin = parse_origin("https://example.com")
        assert origin.value == "https://example.com"
        assert origin.scheme == "https"
        assert origin.hostname == "example.com"

    def test_null_origin(self):
        origin = parse_origin("null")
        assert origin.is_null is True

    def test_wildcard_origin(self):
        origin = parse_origin("*")
        assert origin.is_wildcard is True

    def test_origin_with_port(self):
        origin = parse_origin("https://example.com:8443")
        assert origin.port == 8443

    def test_crlf_detection(self):
        origin = parse_origin("https://evil.com\r\nX-Injected: malicious")
        assert origin.has_crlf() is True

    def test_safe_origin_no_crlf(self):
        origin = parse_origin("https://example.com")
        assert origin.has_crlf() is False


class TestOriginReflection:
    def test_basic_reflection(self):
        origin = parse_origin("https://evil.com")
        assert is_origin_reflection(origin, "https://evil.com") is True

    def test_no_reflection(self):
        origin = parse_origin("https://evil.com")
        assert is_origin_reflection(origin, "https://legit.com") is False

    def test_wildcard_not_reflection(self):
        origin = parse_origin("https://evil.com")
        assert is_origin_reflection(origin, "*") is False

    def test_null_not_reflection(self):
        origin = parse_origin("null")
        assert is_origin_reflection(origin, "null") is False


class TestWildcardCredentials:
    def test_wildcard_with_credentials(self):
        cors = parse_cors_headers({"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
        assert has_wildcard_with_credentials(cors) is True

    def test_wildcard_without_credentials(self):
        cors = parse_cors_headers({"Access-Control-Allow-Origin": "*"})
        assert has_wildcard_with_credentials(cors) is False

    def test_specific_origin_with_credentials(self):
        cors = parse_cors_headers({"Access-Control-Allow-Origin": "https://example.com", "Access-Control-Allow-Credentials": "true"})
        assert has_wildcard_with_credentials(cors) is False


class TestDangerousMethods:
    def test_delete_is_dangerous(self):
        assert is_dangerous_method("DELETE") is True

    def test_put_is_dangerous(self):
        assert is_dangerous_method("PUT") is True

    def test_patch_is_dangerous(self):
        assert is_dangerous_method("PATCH") is True

    def test_get_is_safe(self):
        assert is_dangerous_method("GET") is False

    def test_post_is_safe(self):
        assert is_dangerous_method("POST") is False


class TestExcessiveMaxAge:
    def test_excessive(self):
        assert excessive_max_age(86400) is True

    def test_reasonable(self):
        assert excessive_max_age(3600) is False

    def test_none(self):
        assert excessive_max_age(None) is False

    def test_custom_limit(self):
        assert excessive_max_age(100, limit=50) is True
        assert excessive_max_age(30, limit=50) is False


class TestOriginMatching:
    def test_wildcard_matches_anything(self):
        origin = parse_origin("https://evil.com")
        assert origin_matches_pattern(origin, "*") is True

    def test_exact_match(self):
        origin = parse_origin("https://example.com")
        assert origin_matches_pattern(origin, "https://example.com") is True

    def test_subdomain_wildcard(self):
        origin = parse_origin("https://sub.example.com")
        assert origin_matches_pattern(origin, "*.example.com") is True

    def test_subdomain_wildcard_root(self):
        origin = parse_origin("https://example.com")
        assert origin_matches_pattern(origin, "*.example.com") is True

    def test_tld_wildcard(self):
        origin = parse_origin("https://evil.com")
        assert origin_matches_pattern(origin, "*.com") is True

    def test_no_match(self):
        origin = parse_origin("https://evil.com")
        assert origin_matches_pattern(origin, "*.example.com") is False
