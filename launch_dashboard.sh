#!/usr/bin/env bash
# Local Guardian AI — macOS & Linux Standalone Desktop GUI Launcher
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PYTHON_BIN="python3"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

# Start Ollama headless daemon silently in background if installed and not running
if command -v ollama >/dev/null 2>&1; then
  if ! curl -fsS --max-time 2 "http://127.0.0.1:11434/api/tags" >/dev/null 2>&1; then
    nohup ollama serve >/dev/null 2>&1 &
    sleep 1
  fi
fi

# Optional browser mode: ./launch_dashboard.sh --web
if [ "$1" = "--web" ]; then
  exec "$PYTHON_BIN" "${SCRIPT_DIR}/server.py"
fi

# Launch standalone native desktop GUI silently (detached from terminal)
nohup "$PYTHON_BIN" "${SCRIPT_DIR}/desktop_app.py" >/dev/null 2>&1 &
disown 2>/dev/null || true
