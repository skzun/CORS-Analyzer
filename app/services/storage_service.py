import json
from typing import Optional
from pathlib import Path
from datetime import datetime, timezone

from app.domain.entities.scan import Scan, ScanStatus, ScanConfig
from app.domain.entities.finding import Finding, FindingType, Severity
from app.config.settings import settings


class JsonStorage:
    def __init__(self):
        self._scans_path: Path = settings.db_path
        self._findings_dir: Path = settings.data_dir / "findings"
        self._findings_dir.mkdir(parents=True, exist_ok=True)
        self._ensure_file()

    def _ensure_file(self):
        if not self._scans_path.exists():
            self._scans_path.write_text("[]", encoding="utf-8")

    def _load_scans(self) -> list[dict]:
        try:
            return json.loads(self._scans_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, FileNotFoundError):
            return []

    def _save_scans(self, scans: list[dict]):
        self._scans_path.write_text(json.dumps(scans, indent=2, default=str), encoding="utf-8")

    def _findings_path(self, scan_id: str) -> Path:
        return self._findings_dir / f"{scan_id}.json"

    def _load_findings(self, scan_id: str) -> list[dict]:
        path = self._findings_path(scan_id)
        if not path.exists():
            return []
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, FileNotFoundError):
            return []

    def _save_findings(self, scan_id: str, findings: list[dict]):
        self._findings_path(scan_id).write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")

    async def create_scan(self, scan: Scan) -> Scan:
        scans = self._load_scans()
        scans.append({
            "id": scan.id, "target_url": scan.target_url,
            "status": scan.status.value if hasattr(scan.status, "value") else scan.status,
            "created_at": scan.created_at, "started_at": scan.started_at,
            "completed_at": scan.completed_at, "progress": scan.progress,
            "total_urls": scan.total_urls, "scanned_urls": scan.scanned_urls,
            "findings_count": scan.findings_count,
            "critical_count": scan.critical_count, "high_count": scan.high_count,
            "medium_count": scan.medium_count, "low_count": scan.low_count,
            "info_count": scan.info_count, "error_message": scan.error_message,
            "config": {"timeout": scan.config.timeout, "max_redirects": scan.config.max_redirects,
                       "follow_redirects": scan.config.follow_redirects, "include_subdomains": scan.config.include_subdomains},
        })
        self._save_scans(scans)
        self._save_findings(scan.id, [])
        return scan

    async def get_scan(self, scan_id: str) -> Optional[Scan]:
        scans = self._load_scans()
        for s in scans:
            if s["id"] == scan_id:
                return self._dict_to_scan(s)
        return None

    async def update_scan(self, scan: Scan) -> Scan:
        scans = self._load_scans()
        for i, s in enumerate(scans):
            if s["id"] == scan.id:
                scans[i] = {
                    "id": scan.id, "target_url": scan.target_url,
                    "status": scan.status.value if hasattr(scan.status, "value") else scan.status,
                    "created_at": scan.created_at, "started_at": scan.started_at,
                    "completed_at": scan.completed_at, "progress": scan.progress,
                    "total_urls": scan.total_urls, "scanned_urls": scan.scanned_urls,
                    "findings_count": scan.findings_count,
                    "critical_count": scan.critical_count, "high_count": scan.high_count,
                    "medium_count": scan.medium_count, "low_count": scan.low_count,
                    "info_count": scan.info_count, "error_message": scan.error_message,
                    "config": {"timeout": scan.config.timeout, "max_redirects": scan.config.max_redirects,
                               "follow_redirects": scan.config.follow_redirects, "include_subdomains": scan.config.include_subdomains},
                }
                self._save_scans(scans)
                return scan
        return scan

    async def list_scans(self, limit: int = 50, offset: int = 0) -> list[Scan]:
        scans = self._load_scans()
        scans.reverse()
        return [self._dict_to_scan(s) for s in scans[offset:offset + limit]]

    async def delete_scan(self, scan_id: str) -> bool:
        scans = self._load_scans()
        new_scans = [s for s in scans if s["id"] != scan_id]
        if len(new_scans) == len(scans):
            return False
        self._save_scans(new_scans)
        path = self._findings_path(scan_id)
        if path.exists():
            path.unlink()
        return True

    async def save_findings(self, scan_id: str, findings: list[Finding]):
        data = [{
            "id": f.id, "scan_id": f.scan_id,
            "type": f.type.value if hasattr(f.type, "value") else str(f.type),
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "title": f.title, "description": f.description, "evidence": f.evidence,
            "cvss_score": f.cvss_score, "cwe_id": f.cwe_id, "url": f.url,
            "method": f.method, "remediation": f.remediation, "created_at": f.created_at,
        } for f in findings]
        self._save_findings(scan_id, data)

    async def get_findings(self, scan_id: str) -> list[Finding]:
        data = self._load_findings(scan_id)
        return [self._dict_to_finding(d) for d in data]

    def _dict_to_scan(self, d: dict) -> Scan:
        config_dict = d.get("config", {})
        return Scan(
            id=d.get("id", ""), target_url=d.get("target_url", ""),
            status=ScanStatus(d.get("status", "pending")),
            config=ScanConfig(
                timeout=config_dict.get("timeout", 30),
                max_redirects=config_dict.get("max_redirects", 10),
                follow_redirects=config_dict.get("follow_redirects", True),
                include_subdomains=config_dict.get("include_subdomains", False),
            ),
            created_at=d.get("created_at", ""), started_at=d.get("started_at"),
            completed_at=d.get("completed_at"), progress=d.get("progress", 0),
            total_urls=d.get("total_urls", 0), scanned_urls=d.get("scanned_urls", 0),
            findings_count=d.get("findings_count", 0),
            critical_count=d.get("critical_count", 0), high_count=d.get("high_count", 0),
            medium_count=d.get("medium_count", 0), low_count=d.get("low_count", 0),
            info_count=d.get("info_count", 0), error_message=d.get("error_message"),
        )

    def _dict_to_finding(self, d: dict) -> Finding:
        return Finding(
            id=d.get("id", ""), scan_id=d.get("scan_id", ""),
            type=FindingType(d["type"]) if d.get("type") in [ft.value for ft in FindingType] else FindingType.ORIGIN_REFLECTION,
            severity=Severity(d["severity"]) if d.get("severity") in [s.value for s in Severity] else Severity.MEDIUM,
            title=d.get("title", ""), description=d.get("description", ""),
            evidence=d.get("evidence", ""), cvss_score=d.get("cvss_score", 0.0),
            cwe_id=d.get("cwe_id", ""), url=d.get("url", ""), method=d.get("method", "GET"),
            remediation=d.get("remediation", ""), created_at=d.get("created_at", ""),
        )
