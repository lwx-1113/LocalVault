@echo off
setlocal
set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%ROOT%"
set "LOCAL_VAULT_ROOT=%ROOT%"
"%ROOT%\.venv\Scripts\python.exe" -X utf8 -m app.launcher --root "%ROOT%" --stop
exit /b %ERRORLEVEL%
