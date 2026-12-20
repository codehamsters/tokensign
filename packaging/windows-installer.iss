; Inno Setup script: per-user installer (no admin rights needed).
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{8C1B7E52-3D5B-4C3A-9B57-2B1E7F5D9A10}
AppName=DSCSign
AppVersion={#AppVersion}
AppPublisher=codehamsters
AppPublisherURL=https://github.com/codehamsters/tokensign
DefaultDirName={localappdata}\Programs\DSCSign
DefaultGroupName=DSCSign
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=DSCSign-Setup-Windows-x64
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\DSCSign.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\DSCSign\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\DSCSign"; Filename: "{app}\DSCSign.exe"
Name: "{userdesktop}\DSCSign"; Filename: "{app}\DSCSign.exe"; Tasks: desktopicon

[Registry]
; Offer DSCSign in the "Open with" menu for PDFs.
Root: HKCU; Subkey: "Software\Classes\DSCSign.PDF"; ValueType: string; ValueData: "PDF document"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\DSCSign.PDF\DefaultIcon"; ValueType: string; ValueData: "{app}\DSCSign.exe,0"
Root: HKCU; Subkey: "Software\Classes\DSCSign.PDF\shell\open\command"; ValueType: string; ValueData: """{app}\DSCSign.exe"" ""%1"""
Root: HKCU; Subkey: "Software\Classes\.pdf\OpenWithProgids"; ValueType: none; ValueName: "DSCSign.PDF"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\Applications\DSCSign.exe\SupportedTypes"; ValueType: string; ValueName: ".pdf"; ValueData: ""; Flags: uninsdeletekey

[Run]
Filename: "{app}\DSCSign.exe"; Description: "Open DSCSign"; Flags: nowait postinstall skipifsilent
