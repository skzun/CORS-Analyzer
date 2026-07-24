@echo off
REM Build CORS Analyzer for Windows

echo Building CORS Analyzer for Windows...

:: Install CORS Analyzer
pip install -e .

:: Verify installation
python -m pytest tests/unit/ -v --timeout=30

:: Create a standalone exe (optional)
if "%1"=="--exe" (
    echo Creating standalone executable...
    pip install pyinstaller
    pyinstaller --onefile --name cors-analyzer --collect-all app app/cli/main.py
    pyinstaller --onefile --name cors-analyzer-gui --collect-all app app/gui/app.py
    echo Executables created in dist/
)

echo Build complete.
echo.
echo Usage:
echo   cors-analyzer scan https://target.com
echo   cors-analyzer-gui
