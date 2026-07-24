#!/bin/bash
# Install CORS Analyzer on Linux/macOS

set -e

echo "Installing CORS Analyzer..."

# Create virtual environment (recommended)
if [ ! -d "venv" ]; then
    python3 -m venv venv
fi
source venv/bin/activate

# Install package
pip install -e .

# Verify installation
python -m pytest tests/unit/ -v --timeout=30

echo ""
echo "Installation complete!"
echo ""
echo "Usage:"
echo "  cors-analyzer scan https://target.com"
echo "  cors-analyzer gui    (requires tkinter: sudo apt install python3-tk)"
echo ""
