@echo off
title Local Guardian AI
cd /d "%~dp0"

REM Check if dashboard is already running on port 8765
powershell -NoProfile -Command "try { Invoke-WebRequest -Uri 'http://127.0.0.1:8765/api/status' -TimeoutSec 2 -UseBasicParsing | Out-Null; exit 0 } catch { exit 1 }"
if %errorlevel%==0 (
    start "" "http://127.0.0.1:8765"
    exit /b 0
)

REM Start Ollama headless server in background if port 11434 is not responding
if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" (
    powershell -NoProfile -Command "try { Invoke-WebRequest -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2 -UseBasicParsing | Out-Null } catch { Start-Process -FilePath \"$env:LOCALAPPDATA\Programs\Ollama\ollama.exe\" -ArgumentList 'serve' -WindowStyle Hidden }"
)

echo Starting Local Guardian AI Dashboard on http://127.0.0.1:8765 ...
python "%~dp0server.py"
pause
