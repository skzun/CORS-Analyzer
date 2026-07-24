from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from enum import Enum


class TargetStatus(str, Enum):
    PENDING = "pending"
    SCANNED = "scanned"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class Target:
    id: str = ""
    scan_id: str = ""
    url: str = ""
    method: str = "GET"
    status: TargetStatus = TargetStatus.PENDING
    depth: int = 0
    parent_url: Optional[str] = None
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scanned_at: Optional[str] = None
    findings_count: int = 0
    error: Optional[str] = None
