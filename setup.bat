@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0"
title AI Security Auditor - Setup
set "PYTHONUTF8=1"
set "PY="
set "CHECK=import sys; v=sys.version_info; sys.exit(0 if (3,12)<=v[:2]<=(3,14) and v[:3]!=(3,14,1) else 1)"
for %%V in (3.12 3.13 3.14) do if not defined PY py -%%V -c "%CHECK%" >nul 2>nul && set "PY=py -%%V"
if not defined PY python -c "%CHECK%" >nul 2>nul && set "PY=python"
if not defined PY goto nopython
%PY% "scripts\bootstrap.py" %*
set "RC=%ERRORLEVEL%"
goto done

:nopython
echo.
echo  Chua tim thay Python 3.12, 3.13 hoac 3.14 tren may nay.
echo  Cach 1: tai tai https://www.python.org/downloads/ (nho chon "Add python.exe to PATH")
echo  Cach 2: mo Terminal va go:  winget install Python.Python.3.12
echo  Sau do chay lai setup.bat
set "RC=1"

:done
echo.
if not defined AISEC_NOPAUSE pause
exit /b %RC%
