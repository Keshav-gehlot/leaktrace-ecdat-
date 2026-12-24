# Running LeakTrace on Windows

**To use the built programs, no Python needed: docs/INSTALL.md.** This page is for running it from source.

Tested on GitHub's Windows Server runner (Python 3.12) on every push: all tests,
`scripts/smoke.py` and the demo. Steps for your own PC (PowerShell):

```powershell
cd "E:\all the papers and projects\LeakTrace-ECDAT"
git pull                                   # or: git clone https://github.com/Keshav-gehlot/leaktrace-ecdat- .
py -3.12 -m venv .venv                     # Python 3.10–3.13 from python.org
.\.venv\Scripts\Activate.ps1               # if blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -e ".[dev]"
pytest -q                                  # all tests should pass
python scripts\smoke.py                    # end-to-end check, ends with "ALL PASS"
python -m leaktrace.demo                   # the Review 1 demo
```

### Command Prompt (cmd.exe) instead of PowerShell
```bat
cd /d "E:\all the papers and projects"
git clone https://github.com/Keshav-gehlot/leaktrace-ecdat- leaktrace-code
cd leaktrace-code
python --version
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -e ".[dev]"
python -m pytest -q
python scripts\smoke.py
```
Windows folder names ignore case, so `leaktrace-ecdat` would clash with an existing `LeakTrace-ECDAT` folder; use a new name such as `leaktrace-code`. `cd` without `/d` does not change drive in cmd. Run one command per line (`;` does not chain commands in cmd).
`python --version` must show 3.10 or newer; if `py -3.12` says "No suitable Python runtime", use `python` as above, or install 3.12 from python.org.

## One-step start
```powershell
leaktrace start          # server + web console on 127.0.0.1; opens the browser signed in as the administrator, prints the admin token
```
Keys, admin token and database go to `%LOCALAPPDATA%\LeakTrace` (`--home DIR` to change). The folder holds
private keys: do not share or commit it. To encrypt them, stop the server, then
`set LEAKTRACE_KEY_PASSPHRASE=<12 or more characters>` and
`leaktrace protect-keys --keys "%LOCALAPPDATA%\LeakTrace\leaktrace-keys"`; set it again before each start. Then `leaktrace cosign --server http://127.0.0.1:8750 --register`
(with `LEAKTRACE_ADMIN_TOKEN` set) adds a witness, so the third line of the receipt check passes. With `--every 30` it stays and signs whatever is added, which key requests need.

If you moved the project folder and see `No module named 'leaktrace'`, the virtual environment still points
at the old place: run `python -m pip install -e ".[dev]"` again.
Run it again after `git pull` too when `pyproject.toml` changed (22 Dec 2026: four packages for PDF, Office and Access files).

## Build leaktrace.exe (no Python needed to run it)
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
.\release\leaktrace.exe           # same as "leaktrace start"; double-click works too
.\release\LeakTrace-Agent.exe     # the device app with the notice window
.\release\leaktrace.exe demo      # also: smoke, ecdat, agent, serve, cosign, trust, request, verify, open, scan
```
The script checks the result with `smoke` and `demo`. Every push is also built on GitHub (.github/workflows/build.yml).
To read photos and scans that people hand in, install Tesseract with its Windows installer; it is found by itself.
 `release\` and `build\` are not committed. The file is not
code-signed, so SmartScreen may warn on another PC. It contains `slh-dsa` (LGPL-3.0): check the licence terms
before giving the program to anyone outside the project.

## Run the server and the agent yourself
Terminal 1 (server):
```powershell
$env:LEAKTRACE_ADMIN_TOKEN = python -c "import secrets;print(secrets.token_urlsafe(24))"
$env:LEAKTRACE_TESTMARK_KEY = "test-only-key"
$env:LEAKTRACE_ADMIN_TOKEN                 # copy it for terminal 2
python -m leaktrace.central --db leaktrace.db
```
Terminal 2 (admin calls; `Invoke-RestMethod` instead of curl):
```powershell
$S = "http://127.0.0.1:8750"; $H = @{ Authorization = "Bearer <token from terminal 1>" }
Invoke-RestMethod -Method Post -Uri "$S/accounts" -Headers $H -Body '{"name":"Alice","role":"finance"}'
$dev = Invoke-RestMethod -Method Post -Uri "$S/devices" -Headers $H -Body '{"account_id":1,"label":"my-pc"}'
$env:LEAKTRACE_DEVICE_TOKEN = $dev.token
python -m leaktrace.agent --server $S --outbox queue.jsonl --once
```
The agent watches Downloads, Desktop, OneDrive, Dropbox and Google Drive in your user folder. On Windows it
runs at idle CPU priority and reads the battery state from Windows (`GetSystemPowerStatus`), skipping
the cycle on battery unless `--run-on-battery` is given.

To run the agent every 30 minutes in the background, only on mains power:
```powershell
$py = (Resolve-Path .\.venv\Scripts\pythonw.exe).Path
$act = New-ScheduledTaskAction -Execute $py -Argument "-m leaktrace.agent --server $S --outbox $env:LOCALAPPDATA\LeakTrace\queue.jsonl --once" -WorkingDirectory (Get-Location)
$trg = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 30)
$set = New-ScheduledTaskSettingsSet -DontStopIfGoingOnBatteries:$false -AllowStartIfOnBatteries:$false -Priority 7
Register-ScheduledTask -TaskName "LeakTrace agent" -Action $act -Trigger $trg -Settings $set
```
(The device token must be set as a user environment variable for the task: `setx LEAKTRACE_DEVICE_TOKEN <token>`.)
Only on organisation-managed PCs, after employees are told (docs/paper/LEGAL_NOTES.md §2.1).

The other walkthrough steps are in TESTING.md (bash). For PowerShell, send JSON bodies with
`Invoke-RestMethod -Method Post -Body (Get-Content body.json -Raw)`.
