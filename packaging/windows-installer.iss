; Inno Setup script: per-user installer (no admin rights needed).
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{8C1B7E52-3D5B-4C3A-9B57-2B1E7F5D9A10}
AppName=TokenSign
AppVersion={#AppVersion}
AppPublisher=codehamsters
AppPublisherURL=https://github.com/codehamsters/tokensign
DefaultDirName={localappdata}\Programs\TokenSign
DefaultGroupName=TokenSign
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=TokenSign-Setup-Windows-x64
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\TokenSign.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\TokenSign\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\TokenSign"; Filename: "{app}\TokenSign.exe"
Name: "{userdesktop}\TokenSign"; Filename: "{app}\TokenSign.exe"; Tasks: desktopicon

[Registry]
; Offer TokenSign in the "Open with" menu for PDFs.
Root: HKCU; Subkey: "Software\Classes\TokenSign.PDF"; ValueType: string; ValueData: "PDF document"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\TokenSign.PDF\DefaultIcon"; ValueType: string; ValueData: "{app}\TokenSign.exe,0"
Root: HKCU; Subkey: "Software\Classes\TokenSign.PDF\shell\open\command"; ValueType: string; ValueData: """{app}\TokenSign.exe"" ""%1"""
Root: HKCU; Subkey: "Software\Classes\.pdf\OpenWithProgids"; ValueType: none; ValueName: "TokenSign.PDF"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\Applications\TokenSign.exe\SupportedTypes"; ValueType: string; ValueName: ".pdf"; ValueData: ""; Flags: uninsdeletekey

[Run]
Filename: "{app}\TokenSign.exe"; Description: "Open TokenSign"; Flags: nowait postinstall skipifsilent
