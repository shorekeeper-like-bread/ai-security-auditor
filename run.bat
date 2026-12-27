@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0"
title AI Security Auditor
set "PYTHONUTF8=1"
if not defined AISEC_HOME set "AISEC_HOME=%USERPROFILE%\.aisec"
if not exist "%AISEC_HOME%\venv\Scripts\python.exe" call "%~dp0setup.bat"
if not exist "%AISEC_HOME%\venv\Scripts\python.exe" exit /b 1
"%AISEC_HOME%\venv\Scripts\python.exe" "scripts\launch.py" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" if not defined AISEC_NOPAUSE pause
exit /b %RC%
