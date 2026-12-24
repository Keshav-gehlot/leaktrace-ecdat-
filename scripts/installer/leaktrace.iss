; Windows installer (Inno Setup 6), made by scripts/build_installers.py. Installs for the current user, so it needs
; no administrator. Quiet use: LeakTrace-Setup.exe /VERYSILENT /COMPONENTS=agent   (or server, or agent,server)
#define Root "..\.."

[Setup]
AppId={{6B0C2E0B-6B6C-4B7E-9C0B-0D6C1C5C8F41}
AppName=LeakTrace
AppVersion={#Version}
VersionInfoVersion={#Version}
AppPublisher=LeakTrace project
DefaultDirName={autopf}\LeakTrace
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=LeakTrace-Setup
SetupIconFile={#Root}\scripts\icon.ico
UninstallDisplayIcon={app}\leaktrace.ico
WizardStyle=modern
; the background check has no window to close it with; an update closes it and starts the new one
CloseApplications=force
RestartApplications=no
SetupMutex=LeakTraceSetup

[Types]
Name: "both"; Description: "Both, to try LeakTrace on one computer"
Name: "agent"; Description: "A person's computer: only the device app"
Name: "server"; Description: "The server computer: only the server and console"
Name: "custom"; Description: "Choose"; Flags: iscustom

[Components]
Name: "agent"; Description: "LeakTrace Agent. It asks for a code and shows the privacy notice; nothing is checked before you agree"; Types: both agent
Name: "server"; Description: "LeakTrace Server with its web console"; Types: both server

[Tasks]
Name: "desktop"; Description: "Icons on the desktop"; Flags: unchecked

[Files]
Source: "{#Root}\release\LeakTrace-Agent.exe"; DestDir: "{app}"; Components: agent; Flags: ignoreversion
Source: "{#Root}\release\leaktrace.exe"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "{#Facts}\LeakTrace-Agent.json"; DestDir: "{app}"; Components: agent; Flags: ignoreversion
Source: "{#Facts}\leaktrace.json"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "{#Root}\scripts\icon.ico"; DestDir: "{app}"; DestName: "leaktrace.ico"; Flags: ignoreversion
Source: "{#Root}\release\LICENSES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\LeakTrace Agent"; Filename: "{app}\LeakTrace-Agent.exe"; Components: agent
Name: "{autoprograms}\LeakTrace Server"; Filename: "{app}\leaktrace.exe"; Parameters: "start"; Components: server
Name: "{autodesktop}\LeakTrace Agent"; Filename: "{app}\LeakTrace-Agent.exe"; Components: agent; Tasks: desktop
Name: "{autodesktop}\LeakTrace Server"; Filename: "{app}\leaktrace.exe"; Parameters: "start"; Components: server; Tasks: desktop

[Run]
; after an update: checks go on where the person had agreed; without an agreement this ends at once
Filename: "{app}\LeakTrace-Agent.exe"; Parameters: "--background"; Components: agent; Flags: nowait
Filename: "{app}\leaktrace.exe"; Parameters: "start"; Description: "Start LeakTrace Server"; Components: server; Flags: nowait postinstall skipifsilent
Filename: "{app}\LeakTrace-Agent.exe"; Description: "Open LeakTrace Agent"; Components: agent; Flags: nowait postinstall skipifsilent unchecked

[UninstallRun]
Filename: "{app}\LeakTrace-Agent.exe"; Parameters: "--leave"; Components: agent; RunOnceId: "leave"; Flags: waituntilterminated skipifdoesntexist
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""Get-Process leaktrace,LeakTrace-Agent -ErrorAction SilentlyContinue | Where-Object Path -like '{app}\*' | Stop-Process -Force; Start-Sleep 2"""; RunOnceId: "close"; Flags: runhidden waituntilterminated

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Data: String;
begin
  Data := ExpandConstant('{localappdata}\LeakTrace');
  if (CurUninstallStep = usPostUninstall) and DirExists(Data) and not UninstallSilent then
    MsgBox('The server''s database and keys were kept, because they are evidence:' + #13#10 + Data + #13#10#13#10 +
           'Delete that folder yourself when nobody needs it any more.', mbInformation, MB_OK);
end;
