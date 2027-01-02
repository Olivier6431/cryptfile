; Installeur Windows, fabriqué par build.ps1 avec Inno Setup 6.

#ifndef Version
  #error Lancez packaging\build.ps1, qui fournit la version et le dossier.
#endif

[Setup]
; Ne changez jamais AppId : il relie une mise à jour à la version déjà installée.
AppId={{B6C173F7-B594-43A8-96B9-9781F031F1F1}
AppName=cryptfile
AppVersion={#Version}
AppPublisher=Olivier6431
AppPublisherURL=https://github.com/Olivier6431/cryptfile
VersionInfoVersion={#Version}
DefaultDirName={autopf}\cryptfile
DisableProgramGroupPage=yes
OutputBaseFilename=cryptfile-{#Version}-windows-x64-setup
UninstallDisplayIcon={app}\cryptfile.exe
WizardStyle=modern
SolidCompression=yes
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Pour l'utilisateur seul, sans droits d'administrateur, sauf s'il choisit tout le PC.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
; Ne ferme jamais cryptfile de force : une opération peut être en cours.
CloseApplications=no
RestartApplications=no

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#Source}\*"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\cryptfile"; Filename: "{app}\cryptfile.exe"
Name: "{autodesktop}\cryptfile"; Filename: "{app}\cryptfile.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\cryptfile.exe"; Description: "{cm:LaunchProgram,cryptfile}"; Flags: nowait postinstall skipifsilent

[Code]
const
  StillOpen = 'cryptfile est ouvert. Attendez la fin de l''opération en cours, ' +
    'fermez sa fenêtre, puis recommencez.';

// Windows refuse l'ouverture en écriture d'un programme en cours d'utilisation.
function IsProgramOpen: Boolean;
var
  Path: String;
begin
  Result := False;
  Path := ExpandConstant('{app}\cryptfile.exe');
  if FileExists(Path) then
    try
      TFileStream.Create(Path, fmOpenReadWrite or fmShareExclusive).Free;
    except
      Result := True;
    end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if IsProgramOpen then
    Result := StillOpen;
end;

function InitializeUninstall: Boolean;
begin
  Result := not IsProgramOpen;
  if not Result then
    SuppressibleMsgBox(StillOpen, mbError, MB_OK, IDOK);
end;
