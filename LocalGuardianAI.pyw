"""Windowless Windows entry point for Local Guardian AI (runs via pythonw.exe with zero console)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from desktop_app import launch_desktop_app

if __name__ == "__main__":
    launch_desktop_app()
