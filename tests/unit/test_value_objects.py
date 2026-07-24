import pytest
from app.domain.value_objects.origin import Origin
from app.domain.value_objects.severity import SeverityLevel
from app.domain.value_objects.cors_header import CorsHeaders


class TestOrigin:
    def test_create_valid(self):
        o = Origin("https://example.com")
        assert o.value == "https://example.com"
        assert o.hostname == "example.com"

    def test_empty_origin_raises(self):
        with pytest.raises(ValueError, match="cannot be empty"):
            Origin("")

    def test_too_long_origin(self):
        with pytest.raises(ValueError, match="too long"):
            Origin("x" * 2049)

    def test_null_origin(self):
        o = Origin("null")
        assert o.is_null is True

    def test_wildcard(self):
        o = Origin("*")
        assert o.is_wildcard is True

    def test_not_null(self):
        o = Origin("https://example.com")
        assert o.is_null is False

    def test_equality(self):
        assert Origin("https://example.com") == Origin("https://example.com")
        assert Origin("https://example.com") != Origin("https://evil.com")

    def test_string_representation(self):
        assert str(Origin("https://example.com")) == "https://example.com"


class TestSeverityLevel:
    def test_critical_cvss(self):
        assert SeverityLevel.CRITICAL.cvss_base == 9.8

    def test_high_cvss(self):
        assert SeverityLevel.HIGH.cvss_base == 7.5

    def test_medium_cvss(self):
        assert SeverityLevel.MEDIUM.cvss_base == 5.3

    def test_from_cvss_critical(self):
        assert SeverityLevel.from_cvss(9.5) == SeverityLevel.CRITICAL

    def test_from_cvss_high(self):
        assert SeverityLevel.from_cvss(7.5) == SeverityLevel.HIGH

    def test_from_cvss_medium(self):
        assert SeverityLevel.from_cvss(5.0) == SeverityLevel.MEDIUM

    def test_from_cvss_low(self):
        assert SeverityLevel.from_cvss(2.0) == SeverityLevel.LOW

    def test_from_cvss_info(self):
        assert SeverityLevel.from_cvss(0.0) == SeverityLevel.INFO

    def test_critical_cwe(self):
        assert SeverityLevel.CRITICAL.cwe_default == "CWE-346"


class TestCorsHeaders:
    def test_empty(self):
        h = CorsHeaders({})
        assert h.allow_origin is None

    def test_acao_wildcard(self):
        h = CorsHeaders({"access-control-allow-origin": "*"})
        assert h.allow_origin == "*"

    def test_credentials(self):
        h = CorsHeaders({"access-control-allow-credentials": "true"})
        assert h.allow_credentials is True

    def test_no_credentials(self):
        h = CorsHeaders({"access-control-allow-credentials": "false"})
        assert h.allow_credentials is False

    def test_methods(self):
        h = CorsHeaders({"access-control-allow-methods": "GET, POST"})
        assert h.allow_methods == ["GET", "POST"]

    def test_max_age(self):
        h = CorsHeaders({"access-control-max-age": "3600"})
        assert h.max_age == 3600

    def test_vary_present(self):
        h = CorsHeaders({"vary": "Origin"})
        assert h.has_vary_origin is True

    def test_vary_missing(self):
        h = CorsHeaders({})
        assert h.has_vary_origin is False

    def test_has_cors_headers_true(self):
        h = CorsHeaders({"access-control-allow-origin": "*"})
        assert h.has_cors_headers() is True

    def test_has_cors_headers_false(self):
        h = CorsHeaders({"content-type": "application/json"})
        assert h.has_cors_headers() is False

    def test_case_insensitive(self):
        h = CorsHeaders({"ACCESS-CONTROL-ALLOW-ORIGIN": "https://example.com"})
        assert h.allow_origin == "https://example.com"
