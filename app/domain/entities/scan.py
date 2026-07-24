from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import uuid


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanConfig:
    max_redirects: int = 10
    timeout: int = 30
    follow_redirects: bool = True
    test_credentials: bool = False
    custom_headers: dict[str, str] = field(default_factory=dict)
    scan_depth: str = "standard"
    exclude_paths: list[str] = field(default_factory=list)
    include_subdomains: bool = False
    max_concurrent: int = 10


@dataclass
class Scan:
    id: str = field(default_factory=lambda: f"scan-{uuid.uuid4().hex[:12]}")
    target_url: str = ""
    status: ScanStatus = ScanStatus.PENDING
    config: ScanConfig = field(default_factory=ScanConfig)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    progress: int = 0
    total_urls: int = 0
    scanned_urls: int = 0
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    error_message: Optional[str] = None
