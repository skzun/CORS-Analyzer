; CORS Analyzer - Inno Setup Installer Script
; Requires Inno Setup 6+ (https://jrsoftware.org/isinfo.php)

#define MyAppName "CORS Analyzer"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "CORS Analyzer Team"
#define MyAppURL "https://github.com/example/cors-analyzer"
#define MyAppExeName "CorsAnalyzer.exe"

[Setup]
AppId={{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=CorsAnalyzer-{#MyAppVersion}-Setup
Compression=lzma
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
SetupIconFile=..\build\cors-analyzer.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "portuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: checkedonce

[Files]
Source: "..\dist\CorsAnalyzer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\cors-analyzer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\CORS Analyzer CLI"; Filename: "{app}\cors-analyzer.exe"; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; WorkingDir: "{app}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent

[Registry]
Root: "HKCU"; Subkey: "Software\Classes\cors-analyzer"; ValueType: string; ValueName: ""; ValueData: "URL:CORS Analyzer"; Flags: uninsdeletekey
Root: "HKCU"; Subkey: "Software\Classes\cors-analyzer"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: "HKCU"; Subkey: "Software\Classes\cors-analyzer\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\cors-analyzer.exe"" scan ""%1"""

[Code]
function InitializeSetup: Boolean;
begin
  Result := True;
end;
