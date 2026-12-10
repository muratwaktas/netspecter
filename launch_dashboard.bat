@echo off
setlocal EnableDelayedExpansion
title NetSpecter SOC Dashboard Control Center
color 0B

echo.
echo ===============================================================================
echo   NETSPECTER - CYBER THREAT ^& ATTACK SURFACE SOC DASHBOARD
echo ===============================================================================
echo.

cd /d "%~dp0"
echo [*] Working Directory: %CD%

set "PYTHON_EXE="
if exist "%CD%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%CD%\.venv\Scripts\python.exe"
) else if exist "..\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=..\.venv\Scripts\python.exe"
)

if "%PYTHON_EXE%"=="" (
    where python >nul 2>&1
    if !ERRORLEVEL! EQU 0 (
        set "PYTHON_EXE=python"
    ) else (
        echo [!] Python executable not found in .venv or system PATH.
        echo [!] Please ensure Python or virtualenv is installed.
        pause
        exit /b 1
    )
)

echo [*] Python Interpreter: !PYTHON_EXE!
echo [*] Dashboard URL:      http://127.0.0.1:8443
echo [*] Starting NetSpecter Web SOC Dashboard server...
echo.

"!PYTHON_EXE!" -m netspecter.cli.main dashboard --host 127.0.0.1 --port 8443 --open-browser

if !ERRORLEVEL! NEQ 0 (
    echo.
    echo [!] Dashboard server stopped with exit code !ERRORLEVEL!.
    pause
)
