from typing import Optional
from app.domain.entities.finding import Finding


class FindingRepository:
    async def create(self, finding: Finding) -> Finding:
        raise NotImplementedError

    async def create_many(self, findings: list[Finding]) -> list[Finding]:
        raise NotImplementedError

    async def get(self, finding_id: str) -> Optional[Finding]:
        raise NotImplementedError

    async def list_by_scan(self, scan_id: str) -> list[Finding]:
        raise NotImplementedError
