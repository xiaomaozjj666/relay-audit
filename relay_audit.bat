@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul 2>&1
cd /d "%~dp0"

set "EXIT_CODE=0"
set "RAN=0"

:: Method 1: Prefer project .venv Python with repo source on PYTHONPATH
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHONPATH=%~dp0;%PYTHONPATH%"
    "%~dp0.venv\Scripts\python.exe" -m relay_audit %*
    set "EXIT_CODE=!ERRORLEVEL!"
    set "RAN=1"
)

:: Method 2: Use installed relay-audit command
if !RAN! EQU 0 (
    where relay-audit >nul 2>nul
    if !ERRORLEVEL! EQU 0 (
        relay-audit %*
        set "EXIT_CODE=!ERRORLEVEL!"
        set "RAN=1"
    )
)

:: Method 3: Fallback to py launcher
if !RAN! EQU 0 (
    where py >nul 2>nul
    if !ERRORLEVEL! EQU 0 (
        set "PYTHONPATH=%~dp0;%PYTHONPATH%"
        py -m relay_audit %*
        set "EXIT_CODE=!ERRORLEVEL!"
        set "RAN=1"
    )
)

:: Method 4: Fallback to python command
if !RAN! EQU 0 (
    where python >nul 2>nul
    if !ERRORLEVEL! EQU 0 (
        set "PYTHONPATH=%~dp0;%PYTHONPATH%"
        python -m relay_audit %*
        set "EXIT_CODE=!ERRORLEVEL!"
        set "RAN=1"
    )
)

:: Method 5: Try common Python install paths
if !RAN! EQU 0 (
    for %%P in (
        "%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
        "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
        "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
        "C:\Python314\python.exe"
        "C:\Python313\python.exe"
        "C:\Python312\python.exe"
    ) do (
        if !RAN! EQU 0 if exist "%%~P" (
            set "PYTHONPATH=%~dp0;%PYTHONPATH%"
            "%%~P" -m relay_audit %*
            set "EXIT_CODE=!ERRORLEVEL!"
            set "RAN=1"
        )
    )
)

:: All methods failed
if !RAN! EQU 0 (
    echo.
    echo [x] Cannot find relay-audit or Python. Please:
    echo     1. Run: pip install -e .
    echo     2. Make sure Python is in PATH
    echo     Or use: python -m relay_audit
    echo.
    set "EXIT_CODE=1"
)

:: Pause on interactive mode or error
if "%~1"=="" (
    echo.
    pause
) else if !EXIT_CODE! NEQ 0 (
    echo.
    echo [i] Error exit code: !EXIT_CODE!
    pause
)

exit /b !EXIT_CODE!
