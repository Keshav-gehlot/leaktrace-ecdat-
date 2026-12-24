# Builds release\leaktrace.exe and release\LeakTrace-Agent.exe from the repo's .venv and checks them.
#   powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
# release\ and build\ are ignored by git: never commit them.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
$py = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "no .venv here; see WINDOWS.md for the first-time setup" }
& $py scripts\build_apps.py
if ($LASTEXITCODE -ne 0) { throw "the build failed" }
& .\release\leaktrace.exe smoke
if ($LASTEXITCODE -ne 0) { throw "the built program failed its end-to-end check" }
& .\release\leaktrace.exe demo | Select-Object -Last 1
if ($LASTEXITCODE -ne 0) { throw "the built program failed the demo" }
