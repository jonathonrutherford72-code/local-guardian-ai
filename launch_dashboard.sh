#!/usr/bin/env bash
# Local Guardian AI — macOS & Linux One-Click Launcher
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

DASH_URL="http://127.0.0.1:8765"

open_url() {
  if command -v open >/dev/null 2>&1; then
    open "$1" >/dev/null 2>&1 || true
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$1" >/dev/null 2>&1 || true
  fi
}

# If dashboard is already running, just open the browser
if curl -fsS --max-time 2 "${DASH_URL}/api/status" >/dev/null 2>&1; then
  echo "Local Guardian AI is already running at ${DASH_URL}"
  open_url "${DASH_URL}"
  exit 0
fi

# Start Ollama headless daemon if installed and not already listening on 11434
if command -v ollama >/dev/null 2>&1; then
  if ! curl -fsS --max-time 2 "http://127.0.0.1:11434/api/tags" >/dev/null 2>&1; then
    echo "Starting local Ollama server in background..."
    nohup ollama serve >/dev/null 2>&1 &
    sleep 1
  fi
fi

PYTHON_BIN="python3"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

echo "Starting Local Guardian AI Dashboard on ${DASH_URL} ..."
exec "$PYTHON_BIN" "${SCRIPT_DIR}/server.py" "$@"
