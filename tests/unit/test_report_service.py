import pytest
import json
from app.services.report_service import ReportService
from app.domain.entities.scan import Scan, ScanStatus
from app.domain.entities.finding import Finding, FindingType, Severity


class TestReportService:
    def test_to_json_empty_findings(self):
        scan = Scan(id="scan-1", target_url="https://example.com")
        result = ReportService.to_json(scan, [])
        data = json.loads(result)
        assert data["scan"]["id"] == "scan-1"
        assert data["scan"]["target_url"] == "https://example.com"
        assert len(data["findings"]) == 0

    def test_to_json_with_findings(self):
        scan = Scan(id="scan-1", target_url="https://example.com", critical_count=1, high_count=1)
        findings = [
            Finding(type=FindingType.ORIGIN_REFLECTION, severity=Severity.HIGH, url="https://example.com/api", cvss_score=7.5, cwe_id="CWE-346"),
            Finding(type=FindingType.WILDCARD_WITH_CREDENTIALS, severity=Severity.CRITICAL, url="https://example.com/user", cvss_score=9.8, cwe_id="CWE-346"),
        ]
        result = ReportService.to_json(scan, findings)
        data = json.loads(result)
        assert len(data["findings"]) == 2
        assert data["findings"][0]["type"] == FindingType.ORIGIN_REFLECTION.value

    def test_to_html_generates_table(self):
        scan = Scan(id="scan-1", target_url="https://example.com", critical_count=1)
        findings = [
            Finding(type=FindingType.ORIGIN_REFLECTION, severity=Severity.HIGH, url="https://example.com", evidence="Origin reflected"),
        ]
        result = ReportService.to_html(scan, findings)
        assert "<table>" in result
        assert "CORS Scan Report" in result
        assert "Origin reflected" in result
