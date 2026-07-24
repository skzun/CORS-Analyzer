@echo off
chcp 65001 >nul
title CORS Analyzer - Windows Build

cd /d "%~dp0.."
echo Current directory: %cd%
echo.

echo ============================================
echo  CORS Analyzer - Windows .exe Builder
echo ============================================
echo.

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python 3.11+ is required
    echo        Download from: https://www.python.org/downloads/
    pause
    exit /b 1
)
python --version


if exist "CorsAnalyzer.spec" del "CorsAnalyzer.spec"
if exist "cors-analyzer.spec" del "cors-analyzer.spec"
if exist "run_cli.spec" del "run_cli.spec"
if exist "run_gui.spec" del "run_gui.spec"

echo.
echo [1/5] Installing Python dependencies...
pip install -e .
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] pip install failed.
    pause
    exit /b 1
)
echo       OK

echo.
echo [2/5] Installing PyInstaller...
pip install pyinstaller
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] PyInstaller install failed.
    pause
    exit /b 1
)
echo       OK

echo.
echo [3/5] Cleaning previous builds...
if exist "build\CorsAnalyzer" rmdir /s /q "build\CorsAnalyzer" 2>nul
if exist "dist" rmdir /s /q "dist" 2>nul
echo       OK

echo.
echo [4/5] Building GUI executable (CorsAnalyzer.exe)...
echo.
echo  NOTE: CLI is not bundled as .exe. Run directly:
echo    python -m app scan https://example.com
echo.
pyinstaller --onefile --windowed --name "CorsAnalyzer" ^
    --add-data "app;app" ^
    --hidden-import "app.config.settings" ^
    --hidden-import "app.cli.main" ^
    --hidden-import "app.gui.app" ^
    --hidden-import "app.core.analyzer" ^
    --hidden-import "app.core.parser" ^
    --hidden-import "app.core.origin_generator" ^
    --hidden-import "app.core.framework_detector" ^
    --hidden-import "app.core.api_discovery" ^
    --hidden-import "app.core.policy_grouper" ^
    --hidden-import "app.core.poc_generator" ^
    --hidden-import "app.core.classification" ^
    --hidden-import "app.adapters.http.httpx_client" ^
    --hidden-import "app.adapters.browser.playwright_client" ^
    --hidden-import "app.domain.entities.finding" ^
    --hidden-import "app.domain.entities.scan" ^
    --hidden-import "app.domain.value_objects.cors_header" ^
    --hidden-import "app.domain.value_objects.origin" ^
    --hidden-import "app.domain.value_objects.severity" ^
    --hidden-import "app.services.scan_service" ^
    --hidden-import "app.services.storage_service" ^
    --exclude-module "unittest" ^
    --exclude-module "pytest" ^
    --collect-all "playwright" ^
    run_gui.py
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] GUI build failed.
    pause
    exit /b 1
)
echo       OK - dist\CorsAnalyzer.exe

echo.
echo [5/5] Installing Playwright browser engines (Chromium, Firefox, WebKit)...
echo.
python -m playwright install chromium firefox webkit
if %errorlevel% neq 0 (
    echo.
    echo [WARNING] Playwright browser install failed.
    echo           Run manually: python -m playwright install chromium firefox webkit
)
echo       OK

echo.
echo ============================================
echo  BUILD COMPLETE!
echo ============================================
echo.
echo  Output:
echo    dist\CorsAnalyzer.exe    (GUI - double-click)
echo.
echo  CLI usage: python -m app scan https://example.com
echo.
dir /s dist\*.exe 2>nul | find "bytes"
echo.
pause
