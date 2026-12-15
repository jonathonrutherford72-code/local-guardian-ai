@echo off
cd /d "%~dp0"

REM Optional legacy browser mode: launch_dashboard.bat --web
if /I "%~1"=="--web" (
    python "%~dp0server.py"
    exit /b 0
)

REM Launch Local Guardian AI as a standalone native desktop GUI with ZERO CLI window
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "%~dp0desktop_app.py"
) else (
    start "" /b python "%~dp0desktop_app.py"
)
exit /b 0
