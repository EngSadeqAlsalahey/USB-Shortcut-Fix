@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
title USB Shortcut Fix
set "SCRIPT_FILE=%~f0"
set "SCRIPT_DIR=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$raw = [IO.File]::ReadAllText($env:SCRIPT_FILE, [Text.Encoding]::UTF8); $sep = '#===POWERSHELL' + '_START==='; $idx = $raw.IndexOf($sep); if ($idx -lt 0) { Write-Host '[ERR] PowerShell payload marker not found.' -ForegroundColor Red; exit 1 }; $code = $raw.Substring($idx + $sep.Length); & ([scriptblock]::Create($code))"
exit /b %ERRORLEVEL%
