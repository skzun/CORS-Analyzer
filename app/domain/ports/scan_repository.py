from typing import Optional
from app.domain.entities.scan import Scan


class ScanRepository:
    async def create(self, scan: Scan) -> Scan:
        raise NotImplementedError

    async def get(self, scan_id: str) -> Optional[Scan]:
        raise NotImplementedError

    async def update(self, scan: Scan) -> Scan:
        raise NotImplementedError

    async def delete(self, scan_id: str) -> bool:
        raise NotImplementedError

    async def list(self, limit: int = 50, offset: int = 0) -> list[Scan]:
        raise NotImplementedError

    async def count(self) -> int:
        raise NotImplementedError
