"""Entry point for the CORS Analyzer GUI (.exe)."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.gui.app import run_gui

if __name__ == "__main__":
    run_gui()
