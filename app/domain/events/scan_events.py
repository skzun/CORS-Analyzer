from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class ScanStarted:
    scan_id: str
    target_url: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ScanCompleted:
    scan_id: str
    findings_count: int
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ScanFailed:
    scan_id: str
    error: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class FindingDiscovered:
    scan_id: str
    finding_type: str
    severity: str
    url: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
