@echo off
title CORS Analyzer - Browser Setup
echo ============================================
echo   CORS Analyzer - Browser Setup
echo   Installing Playwright + Chromium, Firefox, WebKit
echo ============================================
echo.

pip install playwright
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to install Playwright
    pause
    exit /b 1
)

echo.
echo Installing browser binaries...
python -m playwright install chromium firefox webkit
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to install browser binaries
    echo Try: python -m playwright install
    pause
    exit /b 1
)

echo.
echo ============================================
echo   Setup complete!
echo   Browsers installed: Chromium, Firefox, WebKit
echo   Run: cors-analyzer scan https://example.com
echo ============================================
pause
