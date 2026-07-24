@echo off
REM Install CORS Analyzer on Windows

echo Installing CORS Analyzer...

:: Install package
pip install -e .

:: Verify installation
python -m pytest tests/unit/ -v --timeout=30

echo.
echo Installation complete!
echo.
echo Usage:
echo   cors-analyzer scan https://target.com
echo   cors-analyzer gui
echo.
