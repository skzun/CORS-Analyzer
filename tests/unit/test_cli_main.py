"""Unit tests for app.cli.main Typer CLI commands.

These tests exercise the CLI surface using typer.testing.CliRunner with all
network / async / GUI / filesystem side-effects mocked out so they run fast
and hermetically.
"""

import builtins
import json
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

from app.cli.main import app
from app.domain.entities.finding import (
    ConfidenceLevel,
    Finding,
    FindingType,
    Severity,
)
from app.domain.entities.scan import Scan, ScanStatus


runner = CliRunner()


def _stub_run_async(return_value):
    """Return a mock replacing run_async that closes the coroutine it receives.

    The real run_async does `asyncio.run(coro)`. When we short-circuit it in
    tests with a fixed return value, the un-awaited coroutine leaks a
    RuntimeWarning. This helper makes the mock inspect/close the coroutine
    before returning the canned value, keeping tests warning-clean.
    """

    def _side_effect(coro):
        # coro is an un-awaited coroutine object produced by the CLI's inner
        # async def _scan() / _list() / _get(). Close it so the GC doesn't
        # raise "coroutine was never awaited".
        try:
            coro.close()
        except Exception:
            pass
        return return_value

    mock = MagicMock(side_effect=_side_effect)
    return mock


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _make_finding(
    fid="finding-abc12345",
    ftype=FindingType.ORIGIN_REFLECTION,
    severity=Severity.HIGH,
    url="https://example.com",
    confidence=ConfidenceLevel.POTENTIALLY_EXPLOITABLE,
):
    return Finding(
        id=fid,
        type=ftype,
        severity=severity,
        url=url,
        method="GET",
        cvss_score=7.5,
        cwe_id="CWE-346",
        confidence=confidence,
        request_headers={"Origin": "https://evil.com"},
    )


def _make_scan(sid="scan-aaaa1111", target="https://example.com", status=ScanStatus.COMPLETED, count=1):
    return Scan(id=sid, target_url=target, status=status, findings_count=count)


# --------------------------------------------------------------------------- #
# version
# --------------------------------------------------------------------------- #

def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "CORS Analyzer v" in result.stdout


def test_version_command_contains_platform():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "Platform:" in result.stdout
    # Should also include the data directory line
    assert "Data directory:" in result.stdout


# --------------------------------------------------------------------------- #
# gui
# --------------------------------------------------------------------------- #

def test_gui_command_import_error(monkeypatch):
    """Simulate GUI dependencies being unavailable -> exit 1 with err msg."""

    def _raise_import(name, *args, **kwargs):
        raise ImportError("simulated missing dep")

    # Inject a finder that fails when app.gui.app is imported; this triggers
    # the ImportError branch in the `gui` command.
    class _FailingFinder:
        def find_spec(self, fullname, path, target=None):
            if fullname == "app.gui.app":
                raise ImportError("simulated missing dep")
            return None

    # Insert at front so it takes precedence over the real finder.
    finder = _FailingFinder()
    sys.meta_path.insert(0, finder)
    # Drop any cached import so the failed import is re-attempted.
    sys.modules.pop("app.gui.app", None)
    try:
        result = runner.invoke(app, ["gui"])
    finally:
        sys.meta_path.remove(finder)
        # Drop app.gui.app if it somehow got imported; ignore if not present.
        sys.modules.pop("app.gui.app", None)

    assert result.exit_code == 1
    assert "GUI dependencies not available" in (result.stdout + result.output)


def test_gui_command_invokes_run_gui():
    """When the import succeeds, run_gui() should be invoked exactly once."""
    fake_gui_module = MagicMock()
    fake_gui_module.run_gui = MagicMock()

    with patch.dict(sys.modules, {"app.gui.app": fake_gui_module}):
        result = runner.invoke(app, ["gui"])

    assert result.exit_code == 0
    fake_gui_module.run_gui.assert_called_once()


# --------------------------------------------------------------------------- #
# list
# --------------------------------------------------------------------------- #

def test_list_command_empty():
    with patch("app.services.scan_service.ScanService") as SvcMock:
        inst = MagicMock()
        inst.list_scans = AsyncMock(return_value=[])
        SvcMock.return_value = inst
        result = runner.invoke(app, ["list"])

    assert result.exit_code == 0
    assert "No scans found" in result.stdout
    inst.list_scans.assert_awaited_once()


def test_list_command_with_scans():
    scans = [
        _make_scan(sid="scan-1", target="https://a.example.com", status=ScanStatus.COMPLETED, count=3),
        _make_scan(sid="scan-2", target="https://b.example.com", status=ScanStatus.FAILED, count=0),
    ]
    with patch("app.services.scan_service.ScanService") as SvcMock:
        inst = MagicMock()
        inst.list_scans = AsyncMock(return_value=scans)
        SvcMock.return_value = inst
        result = runner.invoke(app, ["list"])

    assert result.exit_code == 0
    out = result.stdout
    # Column headers
    assert "ID" in out
    assert "Target" in out
    assert "Status" in out
    assert "Findings" in out
    # Row contents
    assert "scan-1" in out
    assert "https://a.example.com" in out
    assert "scan-2" in out
    assert "https://b.example.com" in out


def test_list_command_uses_limit():
    with patch("app.services.scan_service.ScanService") as SvcMock:
        inst = MagicMock()
        inst.list_scans = AsyncMock(return_value=[])
        SvcMock.return_value = inst
        result = runner.invoke(app, ["list", "--limit", "7"])

    assert result.exit_code == 0
    # The service should have been awaited with limit=7 (default is 50)
    assert inst.list_scans.await_args.kwargs.get("limit") == 7


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #

def test_scan_command_help():
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    # Either the docstring or option help text should be present
    out = result.stdout
    assert "Scan a target URL" in out or "scan" in out.lower()
    assert "--output" in out
    assert "--discover" in out or "no-discover" in out
    assert "--browser" in out or "no-browser" in out


def test_scan_command_missing_target():
    """`scan` without a target arg should exit non-zero (missing required arg)."""
    result = runner.invoke(app, ["scan"])
    assert result.exit_code != 0


def test_scan_command_invokes_async_scan(monkeypatch):
    """Patch run_async so the full async _scan() never executes; instead we
    verify the command flow runs and prints the summary for the mocked
    findings."""
    f = _make_finding()

    with patch("app.cli.main.run_async", _stub_run_async(([f], []))) as mocked:
        result = runner.invoke(app, ["scan", "https://example.com", "--no-browser", "--no-discover"])

    assert result.exit_code == 0
    # run_async should have been called exactly once with _scan() coroutine
    assert mocked.call_count == 1
    # The summary block should be printed
    assert "Scan Results" in result.stdout
    assert "Total Findings:" in result.stdout


def test_scan_command_with_output_file(tmp_path):
    """--output writes JSON of findings to the given file path."""
    f = _make_finding(fid="finding-output1", url="https://example.com/x", severity=Severity.CRITICAL)
    out_path = tmp_path / "out.json"

    with patch("app.cli.main.run_async", _stub_run_async(([f], []))):
        result = runner.invoke(app, [
            "scan",
            "https://example.com",
            "--no-browser",
            "--no-discover",
            "-o",
            str(out_path),
        ])

    assert result.exit_code == 0
    assert out_path.exists()
    data = json.loads(out_path.read_text())
    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["url"] == "https://example.com/x"
    assert data[0]["severity"] == "critical"
    assert "saved to" in result.stdout


def test_scan_command_with_no_browser_flag():
    """When --no-browser is passed, browser_validate should be False; we
    verify by inspecting the args echoed early by the CLI."""
    with patch("app.cli.main.run_async", _stub_run_async(([], []))) as mocked:
        result = runner.invoke(app, ["scan", "https://example.com", "--no-browser", "--no-discover"])
    assert result.exit_code == 0
    # The CLI prints "Options: ... Browser=False"
    assert "Browser=False" in result.stdout
    # And run_async was called -> the command made it through to the scan body
    assert mocked.call_count == 1


def test_scan_command_with_no_discover_flag():
    """--no-discover turns API discovery off."""
    with patch("app.cli.main.run_async", _stub_run_async(([], []))):
        result = runner.invoke(app, ["scan", "https://example.com", "--no-discover", "--no-browser"])
    assert result.exit_code == 0
    # The CLI prints "Options: APIs=False, ..."
    assert "APIs=False" in result.stdout


def test_scan_command_prints_target_and_platform():
    """Sanity: scan starts by echoing Target + Platform + Options."""
    with patch("app.cli.main.run_async", _stub_run_async(([], []))):
        result = runner.invoke(app, ["scan", "https://example.com", "--no-browser", "--no-discover"])
    assert result.exit_code == 0
    assert "Target: https://example.com" in result.stdout
    assert "Platform:" in result.stdout
    assert "Options:" in result.stdout


# --------------------------------------------------------------------------- #
# poc
# --------------------------------------------------------------------------- #

def test_poc_command_finding_not_found():
    """Finding lookup returns None -> exit 1 with not-found message."""
    with patch("app.services.scan_service.ScanService") as SvcMock:
        inst = MagicMock()
        inst.list_scans = AsyncMock(return_value=[])
        inst.get_findings = AsyncMock(return_value=[])
        SvcMock.return_value = inst

        result = runner.invoke(app, ["poc", "finding-doesnotexist"])

    assert result.exit_code == 1
    assert "Finding finding-doesnotexist not found" in result.stdout


def test_poc_command_success(tmp_path):
    """Finding is found -> PocGenerator.save_poc called and path echoed."""
    finding = _make_finding(fid="finding-poc1")
    out_html = tmp_path / "poc.html"

    with patch("app.services.scan_service.ScanService") as SvcMock, \
         patch("app.core.poc_generator.PocGenerator") as GenMock:
        inst = MagicMock()
        inst.list_scans = AsyncMock(return_value=[_make_scan()])
        inst.get_findings = AsyncMock(return_value=[finding])
        SvcMock.return_value = inst

        gen_inst = MagicMock()
        gen_inst.save_poc = MagicMock(return_value=str(out_html))
        GenMock.return_value = gen_inst

        result = runner.invoke(app, ["poc", "finding-poc1", "-o", str(out_html)])

    assert result.exit_code == 0
    gen_inst.save_poc.assert_called_once_with(finding, str(out_html))
    assert "PoC saved to" in result.stdout
    assert str(out_html) in result.stdout


def test_poc_command_help_shows_output_option():
    result = runner.invoke(app, ["poc", "--help"])
    assert result.exit_code == 0
    assert "--output" in result.stdout or "-o" in result.stdout
    assert "finding" in result.stdout.lower()
