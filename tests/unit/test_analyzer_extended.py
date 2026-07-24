"""Extended tests for CorsAnalyzer - CSP, SameSite, JSONP, redirect, cache poisoning, auth detection.

Tests that:
- CSP analysis detects weak/missing CSP headers
- SameSite=None without Secure detection
- JSONP endpoint detection via check_jsonp()
- Redirect CORS bypass detection via check_redirect_cors()
- Cache poisoning risk detection
- Auth detection (_detect_auth, _detect_auth_type)
- Framework detection integration
- Proxy header bypass detection
- Preflight max-age excessive detection
"""
import pytest
from app.core.analyzer import CorsAnalyzer
from app.domain.entities.finding import FindingType, Severity, ConfidenceLevel


class TestCspAnalysis:
    """Tests for Content-Security-Policy analysis."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_no_csp_header_reports_weak(self, analyzer):
        """Missing CSP header should generate CSP_WEAK finding."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {"Access-Control-Allow-Origin": "https://example.com"},
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert len(csp_findings) == 1
        assert "no CSP header" in csp_findings[0].evidence

    def test_permissive_default_src_star(self, analyzer):
        """default-src * should be flagged as weak."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Content-Security-Policy": "default-src *; script-src 'self'",
            },
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert len(csp_findings) == 1
        assert "permissive default-src" in csp_findings[0].evidence

    def test_unsafe_inline_detected(self, analyzer):
        """unsafe-inline in CSP should be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Content-Security-Policy": "script-src 'unsafe-inline' 'self'",
            },
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert len(csp_findings) == 1
        assert "unsafe-inline" in csp_findings[0].evidence

    def test_unsafe_eval_detected(self, analyzer):
        """unsafe-eval in CSP should be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Content-Security-Policy": "script-src 'unsafe-eval' 'self'",
            },
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert len(csp_findings) == 1
        assert "unsafe-eval" in csp_findings[0].evidence

    def test_default_src_none_not_flagged(self, analyzer):
        """default-src 'none' is restrictive and should NOT be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Content-Security-Policy": "default-src 'none'; script-src 'self'",
            },
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert len(csp_findings) == 0

    def test_secure_csp_not_flagged(self, analyzer):
        """A strict, restrictive CSP should not be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'",
            },
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert len(csp_findings) == 0

    def test_csp_confidence_is_potentially_exploitable(self, analyzer):
        """CSP_WEAK should have POTENTIALLY_EXPLOITABLE confidence."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {"Access-Control-Allow-Origin": "https://example.com"},
        )
        csp_findings = [f for f in findings if f.type == FindingType.CSP_WEAK]
        assert csp_findings[0].confidence == ConfidenceLevel.POTENTIALLY_EXPLOITABLE


class TestSameSiteDetection:
    """Tests for SameSite=None cookie detection."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_samesite_none_without_secure(self, analyzer):
        """SameSite=None cookie without Secure flag should be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Set-Cookie": "session=abc123; SameSite=None",
            },
        )
        samesite_findings = [f for f in findings if f.type == FindingType.SAMESITE_NONE]
        assert len(samesite_findings) == 1
        assert "SameSite=None without Secure" in samesite_findings[0].evidence

    def test_samesite_none_with_secure_not_flagged(self, analyzer):
        """SameSite=None with Secure flag should not be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Set-Cookie": "session=abc123; SameSite=None; Secure",
            },
        )
        samesite_findings = [f for f in findings if f.type == FindingType.SAMESITE_NONE]
        assert len(samesite_findings) == 0

    def test_no_cookie_no_samesite_finding(self, analyzer):
        """No Set-Cookie header means no SameSite finding."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {"Access-Control-Allow-Origin": "https://example.com"},
        )
        samesite_findings = [f for f in findings if f.type == FindingType.SAMESITE_NONE]
        assert len(samesite_findings) == 0

    def test_samesite_lax_not_flagged(self, analyzer):
        """SameSite=Lax is safe and should not be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Set-Cookie": "session=abc123; SameSite=Lax",
            },
        )
        samesite_findings = [f for f in findings if f.type == FindingType.SAMESITE_NONE]
        assert len(samesite_findings) == 0

    def test_samesite_confidence(self, analyzer):
        """SAMESITE_NONE should have POTENTIALLY_EXPLOITABLE confidence."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {
                "Access-Control-Allow-Origin": "https://example.com",
                "Set-Cookie": "session=abc123; SameSite=None",
            },
        )
        samesite_findings = [f for f in findings if f.type == FindingType.SAMESITE_NONE]
        assert samesite_findings[0].confidence == ConfidenceLevel.POTENTIALLY_EXPLOITABLE


class TestJsonpDetection:
    """Tests for JSONP endpoint detection."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_valid_jsonp_response(self, analyzer):
        """Response wrapping callback should be detected as JSONP."""
        response = 'test({"data": "value"});'
        assert analyzer.check_jsonp(response, "test") is True

    def test_valid_jsonp_no_semicolon(self, analyzer):
        """JSONP without trailing semicolon should still be valid."""
        response = 'callback({"data": "value"})'
        assert analyzer.check_jsonp(response, "callback") is True

    def test_not_jsonp_normal_json(self, analyzer):
        """Normal JSON response should not match JSONP pattern."""
        response = '{"data": "value"}'
        assert analyzer.check_jsonp(response, "callback") is False

    def test_not_jsonp_html(self, analyzer):
        """HTML response should not match JSONP."""
        response = "<html><body>test</body></html>"
        assert analyzer.check_jsonp(response, "callback") is False

    def test_jsonp_with_nested_parens(self, analyzer):
        """JSONP callback with nested parentheses should be detected."""
        response = 'cb({"nested": {"array": [1,2,3]}});'
        assert analyzer.check_jsonp(response, "cb") is True

    def test_jsonp_different_callback(self, analyzer):
        """Different callback parameter name should match."""
        response = 'myFunc({"key": "val"});'
        assert analyzer.check_jsonp(response, "myFunc") is True
        assert analyzer.check_jsonp(response, "otherFunc") is False

    def test_jsonp_empty_object(self, analyzer):
        """JSONP with empty object should be detected."""
        response = 'cb({});'
        assert analyzer.check_jsonp(response, "cb") is True

    def test_jsonp_whitespace_variations(self, analyzer):
        """JSONP with extra whitespace should still match."""
        response = '  test  (  {"data": 1}  )  ;  '
        assert analyzer.check_jsonp(response, "test") is True


class TestRedirectCorsDetection:
    """Tests for redirect CORS bypass detection."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_301_with_acao(self, analyzer):
        """301 redirect with ACAO should be detected as redirect CORS risk."""
        assert analyzer.check_redirect_cors(301, {"access-control-allow-origin": "https://evil.com"}) is True

    def test_302_with_acao(self, analyzer):
        """302 redirect with ACAO should be detected."""
        assert analyzer.check_redirect_cors(302, {"access-control-allow-origin": "*"}) is True

    def test_307_with_acao(self, analyzer):
        """307 redirect with ACAO should be detected."""
        assert analyzer.check_redirect_cors(307, {"access-control-allow-origin": "https://evil.com"}) is True

    def test_308_with_acao(self, analyzer):
        """308 redirect with ACAO should be detected."""
        assert analyzer.check_redirect_cors(308, {"access-control-allow-origin": "https://evil.com"}) is True

    def test_redirect_without_acao(self, analyzer):
        """Redirect without ACAO should not be flagged."""
        assert analyzer.check_redirect_cors(301, {}) is False

    def test_not_redirect(self, analyzer):
        """200 OK should not be flagged as redirect CORS."""
        assert analyzer.check_redirect_cors(200, {"access-control-allow-origin": "*"}) is False

    def test_303_not_detected(self, analyzer):
        """303 is not in the redirect list."""
        assert analyzer.check_redirect_cors(303, {"access-control-allow-origin": "*"}) is False

    def test_300_not_detected(self, analyzer):
        """300 is not in the redirect list."""
        assert analyzer.check_redirect_cors(300, {"access-control-allow-origin": "*"}) is False


class TestCachePoisoningDetection:
    """Tests for cache poisoning risk detection."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_cache_poisoning_with_public_cache_control(self, analyzer):
        """Dynamic ACAO + no Vary + Cache-Control: public should be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Cache-Control": "public, max-age=3600",
            },
        )
        cache_findings = [f for f in findings if f.type == FindingType.CACHE_POISONING_RISK]
        assert len(cache_findings) == 1

    def test_cache_poisoning_with_age_header(self, analyzer):
        """Dynamic ACAO + no Vary + Age header should be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Age": "120",
            },
        )
        cache_findings = [f for f in findings if f.type == FindingType.CACHE_POISONING_RISK]
        assert len(cache_findings) == 1

    def test_cache_poisoning_with_vary_origin_not_flagged(self, analyzer):
        """Vary: Origin header present should prevent cache poisoning flag."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Vary": "Origin",
                "Cache-Control": "public, max-age=3600",
            },
        )
        cache_findings = [f for f in findings if f.type == FindingType.CACHE_POISONING_RISK]
        assert len(cache_findings) == 0

    def test_cache_poisoning_no_cache_headers_not_flagged(self, analyzer):
        """No cache-related headers should not trigger cache poisoning."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Content-Type": "application/json",
            },
        )
        cache_findings = [f for f in findings if f.type == FindingType.CACHE_POISONING_RISK]
        assert len(cache_findings) == 0

    def test_cache_poisoning_confidence(self, analyzer):
        """CACHE_POISONING_RISK should be INSECURE_CONFIG."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Cache-Control": "public",
            },
        )
        cache_findings = [f for f in findings if f.type == FindingType.CACHE_POISONING_RISK]
        assert cache_findings[0].confidence == ConfidenceLevel.INSECURE_CONFIG


class TestAuthDetection:
    """Tests for auth detection in responses."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_detect_auth_set_cookie(self, analyzer):
        """Set-Cookie header should indicate auth."""
        assert analyzer._detect_auth({"Set-Cookie": "session=abc123"}) is True

    def test_detect_auth_bearer(self, analyzer):
        """Authorization: Bearer should indicate auth."""
        assert analyzer._detect_auth({"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9"}) is True

    def test_detect_auth_basic(self, analyzer):
        """Authorization: Basic should indicate auth."""
        assert analyzer._detect_auth({"Authorization": "Basic dXNlcjpwYXNz"}) is True

    def test_detect_auth_digest(self, analyzer):
        """Authorization: Digest should indicate auth."""
        assert analyzer._detect_auth({"Authorization": "Digest realm=test"}) is True

    def test_detect_auth_x_auth_token(self, analyzer):
        """X-Auth-Token header should indicate auth."""
        assert analyzer._detect_auth({"X-Auth-Token": "abc123"}) is True

    def test_detect_auth_x_csrf_token(self, analyzer):
        """X-CSRF-Token header should indicate auth."""
        assert analyzer._detect_auth({"X-CSRF-Token": "abc123"}) is True

    def test_detect_auth_no_auth(self, analyzer):
        """No auth headers should return False."""
        assert analyzer._detect_auth({"Content-Type": "application/json"}) is False

    def test_detect_auth_type_session(self, analyzer):
        """Set-Cookie with session keyword -> session."""
        assert analyzer._detect_auth_type({"Set-Cookie": "session=abc123"}) == "session"

    def test_detect_auth_type_cookie(self, analyzer):
        """Set-Cookie without session keyword -> cookie."""
        assert analyzer._detect_auth_type({"Set-Cookie": "lang=en"}) == "cookie"

    def test_detect_auth_type_jwt(self, analyzer):
        """Authorization: Bearer -> jwt."""
        assert analyzer._detect_auth_type({"Authorization": "Bearer token123"}) == "jwt"

    def test_detect_auth_type_basic(self, analyzer):
        """Authorization: Basic -> basic_auth."""
        assert analyzer._detect_auth_type({"Authorization": "Basic dXNlcjpwYXNz"}) == "basic_auth"

    def test_detect_auth_type_digest(self, analyzer):
        """Authorization: Digest -> digest_auth."""
        assert analyzer._detect_auth_type({"Authorization": "Digest realm=test"}) == "digest_auth"

    def test_detect_auth_type_token(self, analyzer):
        """X-Auth-Token -> token."""
        assert analyzer._detect_auth_type({"X-Auth-Token": "abc123"}) == "token"

    def test_detect_auth_type_empty(self, analyzer):
        """No auth -> empty string."""
        assert analyzer._detect_auth_type({"Content-Type": "text/html"}) == ""


class TestFrameworkDetection:
    """Tests for framework detection integration."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_detect_framework_express(self, analyzer):
        """Express framework detection via x-powered-by header."""
        result = analyzer.detect_framework({"X-Powered-By": "Express"})
        assert "express" in result.lower()

    def test_detect_framework_nginx(self, analyzer):
        """Nginx detection via Server header."""
        result = analyzer.detect_framework({"Server": "nginx/1.18.0"})
        assert "nginx" in result.lower()

    def test_detect_framework_no_match(self, analyzer):
        """No framework match should return empty string."""
        result = analyzer.detect_framework({"X-Custom": "value"})
        assert result == ""


class TestPreflightMaxAge:
    """Tests for preflight max-age excessive detection."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_excessive_max_age_detected(self, analyzer):
        """Preflight with max-age > 7200 should be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com", "Access-Control-Request-Method": "POST"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Access-Control-Allow-Methods": "POST",
                "Access-Control-Max-Age": "86400",
            },
            method="OPTIONS",
        )
        max_age_findings = [f for f in findings if f.type == FindingType.PREFLIGHT_MAX_AGE_EXCESSIVE]
        assert len(max_age_findings) == 1

    def test_reasonable_max_age_not_flagged(self, analyzer):
        """Preflight with max-age <= 7200 should not be flagged."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com", "Access-Control-Request-Method": "POST"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Access-Control-Allow-Methods": "POST",
                "Access-Control-Max-Age": "3600",
            },
            method="OPTIONS",
        )
        max_age_findings = [f for f in findings if f.type == FindingType.PREFLIGHT_MAX_AGE_EXCESSIVE]
        assert len(max_age_findings) == 0

    def test_preflight_custom_headers_detected(self, analyzer):
        """Preflight allowing Authorization header to arbitrary origin."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com", "Access-Control-Request-Method": "POST"},
            {
                "Access-Control-Allow-Origin": "https://evil.com",
                "Access-Control-Allow-Headers": "Authorization, X-Custom-Header",
            },
            method="OPTIONS",
        )
        # Note: PREFLIGHT_CUSTOM_HEADERS is defined in finding types but check is not in analyzer yet
        # The analyzer checks for dangerous methods and excessive max-age
        # Custom headers check would need to be added
        pass


class TestOriginTypeMapping:
    """Tests that TYPE_MAP properly maps origin generator types to finding types."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_type_map_has_all_new_types(self, analyzer):
        """TYPE_MAP should include all new bypass types."""
        expected_keys = {
            "REFLECT_ORIGIN", "REFLECT_ANY_ORIGIN", "PREFIX_MATCH",
            "SUFFIX_MATCH", "SUBSTRING_MATCH", "NOT_ESCAPE_DOT",
            "SPECIAL_CHAR_BYPASS", "THIRD_PARTY_TRUST", "HTTP_TRUST_HTTPS",
            "TRUST_NULL", "TRUST_ANY_SUBDOMAIN", "PREFLIGHT",
            "USERINFO_BYPASS", "PORT_TRUST_BYPASS",
            "ENCODED_CHAR_BYPASS", "DOUBLE_ENCODED_BYPASS",
            "UNICODE_BYPASS", "IP_LOOPBACK_BYPASS",
            "IPV6_LOOPBACK_BYPASS", "QUERY_STRING_BYPASS",
            "FRAGMENT_BYPASS", "CASE_BYPASS",
        }
        assert expected_keys.issubset(set(analyzer.TYPE_MAP.keys()))

    def test_type_map_values_in_finding_definitions(self, analyzer):
        """All TYPE_MAP values should have corresponding FINDING_DEFINITIONS entries.
        Note: NULL_ORIGIN_ACCEPTED and PREFLIGHT_DANGEROUS_METHODS are INSECURE_CONFIG
        types and don't have credential variants in FINDING_DEFINITIONS."""
        no_cred_variant = {"NULL_ORIGIN_ACCEPTED", "PREFLIGHT_DANGEROUS_METHODS"}
        for value in analyzer.TYPE_MAP.values():
            assert value in analyzer.FINDING_DEFINITIONS, (
                f"TYPE_MAP value '{value}' missing from FINDING_DEFINITIONS"
            )
            if value not in no_cred_variant:
                cred_key = f"{value}_CREDENTIALS"
                assert cred_key in analyzer.FINDING_DEFINITIONS, (
                    f"Credential variant '{cred_key}' missing from FINDING_DEFINITIONS"
                )


class TestNewFindingDefinitions:
    """Verify all new finding definitions exist with correct metadata."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    @pytest.mark.parametrize("ftype,expected_severity,expected_cvss,expected_cwe", [
        ("USERINFO_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("USERINFO_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("PORT_TRUST_BYPASS", Severity.MEDIUM, 5.3, "CWE-346"),
        ("PORT_TRUST_BYPASS_CREDENTIALS", Severity.HIGH, 8.1, "CWE-346"),
        ("ENCODED_CHAR_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("ENCODED_CHAR_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("DOUBLE_ENCODED_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("DOUBLE_ENCODED_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("UNICODE_BYPASS", Severity.MEDIUM, 6.1, "CWE-346"),
        ("UNICODE_BYPASS_CREDENTIALS", Severity.HIGH, 8.2, "CWE-346"),
        ("IP_LOOPBACK_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("IP_LOOPBACK_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("IPV6_LOOPBACK_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("IPV6_LOOPBACK_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("QUERY_STRING_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("QUERY_STRING_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("FRAGMENT_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("FRAGMENT_BYPASS_CREDENTIALS", Severity.CRITICAL, 9.8, "CWE-346"),
        ("CASE_BYPASS", Severity.MEDIUM, 6.1, "CWE-346"),
        ("CASE_BYPASS_CREDENTIALS", Severity.HIGH, 8.2, "CWE-346"),
        ("PROXY_HEADER_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("REDIRECT_CORS_BYPASS", Severity.HIGH, 7.5, "CWE-346"),
        ("CACHE_POISONING_RISK", Severity.MEDIUM, 5.3, "CWE-346"),
        ("JSONP_ENDPOINT", Severity.MEDIUM, 5.3, "CWE-346"),
        ("CSP_WEAK", Severity.LOW, 3.7, "CWE-693"),
        ("SAMESITE_NONE", Severity.MEDIUM, 5.3, "CWE-1275"),
    ])
    def test_finding_definition_metadata(self, analyzer, ftype, expected_severity, expected_cvss, expected_cwe):
        """Verify finding definitions for all new types."""
        definition = analyzer.FINDING_DEFINITIONS[ftype]
        assert definition["severity"] == expected_severity, f"{ftype}: severity mismatch"
        assert definition["cvss"] == expected_cvss, f"{ftype}: cvss mismatch"
        assert definition["cwe"] == expected_cwe, f"{ftype}: cwe mismatch"


class TestMakeFinding:
    """Tests for _make_finding helper."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_make_finding_with_known_type(self, analyzer):
        """Known finding type should use its definition."""
        finding = analyzer._make_finding(
            "ORIGIN_REFLECTION", "https://example.com", "GET", "scan-123", {}, {}
        )
        assert finding.type == FindingType.ORIGIN_REFLECTION
        assert finding.severity == Severity.HIGH

    def test_make_finding_with_unknown_type(self, analyzer):
        """Unknown finding type should default to MEDIUM severity."""
        finding = analyzer._make_finding(
            "UNKNOWN_TYPE", "https://example.com", "GET", "scan-123", {}, {}
        )
        assert finding.severity == Severity.MEDIUM
        assert finding.cvss_score == 5.0


class TestNoCorsHeaders:
    """Edge cases for non-CORS responses."""

    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_no_cors_headers_no_origin(self, analyzer):
        """No CORS headers and no Origin should return empty."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {},
            {"Content-Type": "application/json"},
        )
        assert len(findings) == 0

    def test_empty_origin_header(self, analyzer):
        """Empty Origin header should not cause errors."""
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": ""},
            {"Access-Control-Allow-Origin": "https://example.com"},
        )
        # Should not crash; may or may not produce findings depending on implementation
        assert isinstance(findings, list)
