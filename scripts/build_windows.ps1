# Builds release\leaktrace.exe (one file, no Python needed) from the repo's .venv and checks it.
#   powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
# release\ and build\ are ignored by git: never commit them.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
$py = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "no .venv here; see WINDOWS.md for the first-time setup" }

& $py -c "import PyInstaller"
if ($LASTEXITCODE -ne 0) {
    & $py -m pip install "pyinstaller>=6.22"
    if ($LASTEXITCODE -ne 0) { throw "could not install PyInstaller" }
}
$src = (Resolve-Path "src\leaktrace").Path
# the .py files go in as data too: the demo's last step scans LeakTrace's own source
# slh-dsa is compiled with mypyc; its helper module has a hashed name PyInstaller cannot see
$mypyc = @(Get-ChildItem ".venv\Lib\site-packages\*__mypyc*.pyd" | ForEach-Object { "--hidden-import"; $_.Name.Split(".")[0] })
& $py -m PyInstaller --noconfirm --clean --onefile --console --name leaktrace `
    --distpath release --workpath build\pyinstaller --specpath build\pyinstaller --paths src `
    --hidden-import leaktrace.demo --hidden-import leaktrace.smoke --hidden-import leaktrace.agent --hidden-import ecdat.__main__ @mypyc `
    --add-data "$src\*.py;leaktrace" --add-data "$src\console.html;leaktrace" src\leaktrace\__main__.py
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

& .\release\leaktrace.exe smoke
if ($LASTEXITCODE -ne 0) { throw "the built program failed its end-to-end check" }
& .\release\leaktrace.exe demo | Select-Object -Last 1
if ($LASTEXITCODE -ne 0) { throw "the built program failed the demo" }
Write-Host "Built release\leaktrace.exe"
