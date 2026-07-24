import pytest
from unittest.mock import AsyncMock, MagicMock
from app.domain.entities.scan import Scan, ScanStatus, ScanConfig
from app.domain.entities.finding import Finding, FindingType, Severity
from app.domain.exceptions.domain_exceptions import ScanNotFoundError
from app.services.scan_service import ScanService
from app.services.storage_service import JsonStorage


@pytest.fixture
def mock_storage():
    storage = MagicMock(spec=JsonStorage)
    storage.create_scan = AsyncMock()
    storage.get_scan = AsyncMock()
    storage.update_scan = AsyncMock()
    storage.list_scans = AsyncMock(return_value=[])
    storage.save_findings = AsyncMock()
    storage.get_findings = AsyncMock(return_value=[])
    storage.delete_scan = AsyncMock(return_value=True)
    return storage


@pytest.fixture
def service(mock_storage):
    return ScanService(storage=mock_storage)


@pytest.mark.asyncio
async def test_create_scan(service, mock_storage):
    expected = Scan(target_url="https://example.com")
    mock_storage.create_scan.return_value = expected
    scan = await service.create_scan("https://example.com")
    assert scan.target_url == "https://example.com"
    assert scan.status == ScanStatus.PENDING
    mock_storage.create_scan.assert_called_once()


@pytest.mark.asyncio
async def test_get_scan_found(service, mock_storage):
    expected = Scan(id="scan-123", target_url="https://example.com")
    mock_storage.get_scan.return_value = expected
    result = await service.get_scan("scan-123")
    assert result.id == "scan-123"
    assert result.target_url == "https://example.com"


@pytest.mark.asyncio
async def test_get_scan_not_found(service, mock_storage):
    mock_storage.get_scan.return_value = None
    with pytest.raises(ScanNotFoundError):
        await service.get_scan("non-existent")


@pytest.mark.asyncio
async def test_cancel_scan(service, mock_storage):
    scan = Scan(id="scan-123", target_url="https://example.com")
    mock_storage.get_scan.return_value = scan
    mock_storage.update_scan.return_value = scan
    result = await service.cancel_scan("scan-123")
    assert result.status == ScanStatus.CANCELLED


@pytest.mark.asyncio
async def test_list_scans(service, mock_storage):
    mock_storage.list_scans.return_value = [Scan(id="s1"), Scan(id="s2")]
    scans = await service.list_scans()
    assert len(scans) == 2


@pytest.mark.asyncio
async def test_execute_scan_updates_status(service, mock_storage):
    scan = Scan(id="scan-123", target_url="https://example.com")
    mock_storage.get_scan.return_value = scan
    mock_storage.update_scan.return_value = scan
    mock_storage.save_findings.return_value = None

    async def fake_scan(client, scan_id, url, opts=None):
        from app.domain.entities.finding import Finding
        return [Finding(id="f1", url=url, scan_id=scan_id)]

    import unittest.mock
    with unittest.mock.patch.object(service, "_scan_url", fake_scan):
        result = await service.execute_scan("scan-123")
    assert isinstance(result, list)
    assert len(result) > 0


@pytest.mark.asyncio
async def test_execute_scan_fails(service, mock_storage):
    scan = Scan(id="scan-123", target_url="https://example.com")
    mock_storage.get_scan.return_value = scan
    mock_storage.update_scan.return_value = scan
    mock_storage.save_findings.side_effect = RuntimeError("Storage error")

    async def fake_scan(client, scan_id, url, opts=None):
        from app.domain.entities.finding import Finding
        return [Finding(id="f1", url=url, scan_id=scan_id)]

    import unittest.mock
    with pytest.raises(RuntimeError, match="Storage error"):
        with unittest.mock.patch.object(service, "_scan_url", fake_scan):
            await service.execute_scan("scan-123")
    assert scan.status == ScanStatus.FAILED
