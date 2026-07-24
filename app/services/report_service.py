import json

from app.domain.entities.finding import Finding
from app.domain.entities.scan import Scan


class ReportService:
    @staticmethod
    def to_json(scan: Scan, findings: list[Finding]) -> str:
        return json.dumps({
            "scan": {
                "id": scan.id,
                "target_url": scan.target_url,
                "status": scan.status.value,
                "created_at": scan.created_at,
                "completed_at": scan.completed_at,
                "progress": scan.progress,
                "stats": {
                    "critical": scan.critical_count,
                    "high": scan.high_count,
                    "medium": scan.medium_count,
                    "low": scan.low_count,
                    "info": scan.info_count,
                },
            },
            "findings": [
                {
                    "type": f.type.value if hasattr(f.type, "value") else f.type,
                    "severity": f.severity.value if hasattr(f.severity, "value") else f.severity,
                    "title": f.title,
                    "description": f.description,
                    "evidence": f.evidence,
                    "cvss_score": f.cvss_score,
                    "cwe_id": f.cwe_id,
                    "url": f.url,
                    "method": f.method,
                    "remediation": f.remediation,
                }
                for f in findings
            ],
        }, indent=2)

    @staticmethod
    def to_html(scan: Scan, findings: list[Finding]) -> str:
        rows = ""
        for f in findings:
            severity_display = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            ftype = f.type.value if hasattr(f.type, "value") else str(f.type)
            rows += f"<tr><td>{severity_display}</td><td>{ftype}</td><td>{f.url}</td><td>{f.evidence}</td></tr>\n"

        return f"""<!DOCTYPE html>
<html><head><title>CORS Scan Report - {scan.id}</title>
<style>body{{font-family:sans-serif;margin:20px}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left}}
th{{background-color:#4CAF50;color:white}}
.critical{{background-color:#f44336;color:white}}
.high{{background-color:#ff9800}}
.medium{{background-color:#ffeb3b}}
.low{{background-color:#4caf50;color:white}}</style></head><body>
<h1>CORS Scan Report</h1>
<h2>Target: {scan.target_url}</h2>
<p>Status: {scan.status.value} | Progress: {scan.progress}%</p>
<p>Critical: {scan.critical_count} | High: {scan.high_count} | Medium: {scan.medium_count} | Low: {scan.low_count}</p>
<table><thead><tr><th>Severity</th><th>Type</th><th>URL</th><th>Evidence</th></tr></thead><tbody>
{rows}</tbody></table></body></html>"""
