@echo off
setlocal

chcp 65001 > nul

set "SCRIPT_DIR=%~dp0"
set "SCRIPT=%SCRIPT_DIR%Codex-NetworkFullCheck.ps1"

if not exist "%SCRIPT%" (
  echo Cannot find "%SCRIPT%".
  echo.
  pause
  exit /b 1
)

echo Running Codex network full-link check...
echo The PowerShell summary will be shown in Chinese.
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"

echo.
echo Done. The summary above is the main result.
echo Detailed reports are saved under:
echo "%SCRIPT_DIR%network-check-reports"
echo.
pause
