@echo off
rem M0NSTER launcher for native Windows (cmd / PowerShell). Prefer WSL2 for the OS-level cage.
set "M0N_ROOT=%~dp0.."
if defined PYTHONPATH (set "PYTHONPATH=%M0N_ROOT%;%PYTHONPATH%") else (set "PYTHONPATH=%M0N_ROOT%")
where py >nul 2>nul && (py -3 -m m0nster %* & exit /b %ERRORLEVEL%)
python -m m0nster %*
