@echo off
setlocal
set "ROOT=%~dp0.."
for %%I in ("%ROOT%") do set "ROOT=%%~fI"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%ROOT%"
set "LOCAL_VAULT_ROOT=%ROOT%"
"%ROOT%\.venv\Scripts\python.exe" -X utf8 -m app.cli --root "%ROOT%" %*
exit /b %ERRORLEVEL%
