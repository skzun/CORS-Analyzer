import pytest
from app.core.analyzer import CorsAnalyzer
from app.domain.entities.finding import FindingType, Severity


class TestCorsAnalyzer:
    @pytest.fixture
    def analyzer(self):
        return CorsAnalyzer()

    def test_no_cors_headers_returns_empty(self, analyzer):
        findings = analyzer.analyze("https://example.com", {"Origin": "https://evil.com"}, {"Content-Type": "application/json"})
        assert len(findings) == 0

    def test_origin_reflection_detected(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/api/data",
            {"Origin": "https://evil.com"},
            {"Access-Control-Allow-Origin": "https://evil.com", "Content-Type": "application/json"},
        )
        assert len(findings) >= 1
        assert any(f.type == FindingType.ORIGIN_REFLECTION for f in findings)

    def test_origin_reflection_with_credentials(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/user/profile",
            {"Origin": "https://evil.com", "Cookie": "session=abc"},
            {"Access-Control-Allow-Origin": "https://evil.com", "Access-Control-Allow-Credentials": "true", "Content-Type": "application/json"},
        )
        assert any(f.type == FindingType.ORIGIN_REFLECTION_CREDENTIALS for f in findings)

    def test_null_origin_accepted(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "null"},
            {"Access-Control-Allow-Origin": "null", "Content-Type": "application/json"},
        )
        assert any(f.type == FindingType.NULL_ORIGIN_ACCEPTED for f in findings)

    def test_wildcard_with_credentials(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true", "Content-Type": "application/json"},
        )
        assert any(f.type == FindingType.WILDCARD_WITH_CREDENTIALS for f in findings)

    def test_wildcard_without_credentials(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {"Access-Control-Allow-Origin": "*", "Content-Type": "application/json"},
        )
        assert any(f.type == FindingType.WILDCARD_ORIGIN for f in findings)

    def test_preflight_dangerous_methods(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com", "Access-Control-Request-Method": "DELETE"},
            {"Access-Control-Allow-Origin": "https://evil.com", "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE", "Access-Control-Max-Age": "3600"},
            method="OPTIONS",
        )
        assert any(f.type == FindingType.PREFLIGHT_DANGEROUS_METHODS for f in findings)

    def test_header_injection_detected(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com\r\nX-Injected: malicious"},
            {"Access-Control-Allow-Origin": "https://evil.com", "X-Injected": "malicious"},
        )
        assert any(f.type == FindingType.HEADER_INJECTION_CRLF for f in findings)

    def test_missing_vary_header(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://example.com"},
            {"Access-Control-Allow-Origin": "https://example.com", "Content-Type": "application/json"},
        )
        assert any(f.type == FindingType.MISSING_VARY_ORIGIN for f in findings)

    def test_tld_wildcard_multi_level(self, analyzer):
        findings = analyzer.analyze(
            "https://api.example.com/data",
            {"Origin": "https://evil.api.example.com"},
            {"Access-Control-Allow-Origin": "*.api.example.com", "Content-Type": "application/json"},
        )
        assert any(f.type == FindingType.TLD_WILDCARD for f in findings)

    def test_multiple_findings_in_one_response(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com/data",
            {"Origin": "https://evil.com"},
            {"Access-Control-Allow-Origin": "https://evil.com", "Access-Control-Allow-Credentials": "true", "Content-Type": "application/json"},
        )
        assert len(findings) >= 2
        types = [f.type for f in findings]
        assert FindingType.ORIGIN_REFLECTION_CREDENTIALS in types
        assert FindingType.MISSING_VARY_ORIGIN in types

    def test_finding_has_correct_severity(self, analyzer):
        findings = analyzer.analyze(
            "https://example.com",
            {"Origin": "https://evil.com"},
            {"Access-Control-Allow-Origin": "https://evil.com", "Access-Control-Allow-Credentials": "true"},
        )
        for f in findings:
            if f.type == FindingType.ORIGIN_REFLECTION_CREDENTIALS:
                assert f.severity == Severity.CRITICAL
            elif f.type == FindingType.ORIGIN_REFLECTION:
                assert f.severity == Severity.HIGH
