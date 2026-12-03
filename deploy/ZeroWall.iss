
#define SRC_PATH	AddBackslash(SourcePath) + "..\src"

#include SRC_PATH + "\version\fort_version.h"

#define APP_EXE_NAME	APP_BASE + ".exe"
#define APP_UI_EXE_NAME	APP_BASE + "UI.exe"
#define APP_ICO_NAME	APP_BASE + ".ico"
#define APP_SVC_NAME	APP_BASE + "Svc"

#define APP_EXE		StringChange("{app}\%exe%", "%exe%", APP_EXE_NAME)
#define APP_UI_EXE	StringChange("{app}\%exe%", "%exe%", APP_UI_EXE_NAME)

#define LANG_PATH	AddBackslash(SourcePath) + "languages"
#define LANG_CUSTOM	LANG_PATH + "\custom"

[Setup]
; NOTE: The value of AppId uniquely identifies this application.
; Do not use the same AppId value in installers for other applications.
; (To generate a new GUID, click Tools | Generate GUID inside the IDE.)
AppId={{a50873d6-3ad1-46d2-a891-abae18b16aa5}
SetupMutex=Global\{#APP_BASE}Setup
; Don't use AppMutex
RestartApplications=no
AppName={#APP_NAME}
AppVersion={#APP_VERSION_STR}
VersionInfoVersion={#APP_VERSION_STR}
VersionInfoProductTextVersion={#APP_VERSION_STR}{#APP_VERSION_BUILD_STR}
AppVerName={#APP_NAME}
AppCopyright={#APP_LEGALCOPYRIGHT}
AppPublisher={#APP_PUBLISHER}
AppPublisherURL={#APP_URL}
AppSupportURL={#APP_URL}
AppUpdatesURL={#APP_UPDATES_URL}
DefaultGroupName={#APP_NAME}
DefaultDirName={param:PATH|{code:DefaultAppDir}}
AlwaysShowDirOnReadyPage=yes
AlwaysShowGroupOnReadyPage=yes
AllowNoIcons=yes
OutputDir=out
OutputBaseFilename={#APP_BASE}-{#APP_VERSION_STR}{#APP_VERSION_BUILD_STR}{#FILE_SUFFIX}
Uninstallable=not WizardIsTaskSelected('portable')
UninstallFilesDir={app}\uninst
UninstallDisplayIcon={app}\{#APP_UI_EXE_NAME}
SetupIconFile={#SRC_PATH}\ui_bin\{#APP_ICO_NAME}
CloseApplications=yes
ArchitecturesInstallIn64BitMode=x64os arm64
ArchitecturesAllowed={#PROC_ARCHS}
Compression=lzma/normal
SolidCompression=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl,{#LANG_CUSTOM}\Default.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl,{#LANG_CUSTOM}\German.isl"
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl,{#LANG_CUSTOM}\Spanish.isl"
Name: "fa"; MessagesFile: "{#LANG_PATH}\Farsi.isl,{#LANG_CUSTOM}\Farsi.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl,{#LANG_CUSTOM}\French.isl"
Name: "it"; MessagesFile: "compiler:Languages\Italian.isl,{#LANG_CUSTOM}\Italian.isl"
Name: "ja"; MessagesFile: "compiler:Languages\Japanese.isl,{#LANG_CUSTOM}\Japanese.isl"
Name: "ko"; MessagesFile: "compiler:Languages\Korean.isl,{#LANG_CUSTOM}\Korean.isl"
Name: "pl"; MessagesFile: "compiler:Languages\Polish.isl,{#LANG_CUSTOM}\Polish.isl"
Name: "pt"; MessagesFile: "compiler:Languages\Portuguese.isl,{#LANG_CUSTOM}\Portuguese.isl"
Name: "pt_BR"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl,{#LANG_CUSTOM}\BrazilianPortuguese.isl"
Name: "ro"; MessagesFile: "{#LANG_PATH}\Romanian.isl,{#LANG_CUSTOM}\Romanian.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl,{#LANG_CUSTOM}\Russian.isl"
Name: "sl"; MessagesFile: "compiler:Languages\Slovenian.isl,{#LANG_CUSTOM}\Slovenian.isl"
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl,{#LANG_CUSTOM}\Turkish.isl"
Name: "vi"; MessagesFile: "{#LANG_PATH}\Vietnamese.isl,{#LANG_CUSTOM}\Vietnamese.isl"
Name: "zh_CN"; MessagesFile: "{#LANG_PATH}\ChineseSimplified.isl,{#LANG_CUSTOM}\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"
Name: "explorer"; Description: "{cm:WindowsExplorerIntegration}"
Name: "service"; Description: "{cm:WindowsService}"
Name: "portable"; Description: "{cm:Portable}"; Flags: unchecked

[Files]
Source: "build\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "data\*.ini"; DestDir: "{app}"; Flags: ignoreversion
Source: "data\qt.conf"; DestDir: "{app}"; Flags: ignoreversion
Source: "data\inst.tmp"; DestDir: "{app}"; Flags: ignoreversion deleteafterinstall

[Dirs]
; Also when taken over from an install of the 32-bit install mode
; TODO: COMPAT: Remove the following line after v4.1.0 (via v4.0.0)
Name: "{app}"; Flags: uninsalwaysuninstall
Name: "{app}\Data"; Flags: uninsneveruninstall; Permissions: users-modify; Tasks: portable
; Lock ProgramData config, secrets (.entropy, seal.key, vt_config.json, security.json) & staging dir
; strictly to Administrators and SYSTEM at install time (zero runtime ACL API calls)
Name: "{commonappdata}\{#APP_NAME}"; Flags: uninsneveruninstall; Permissions: admins-full system-full; Tasks: not portable
Name: "{commonappdata}\{#APP_NAME}\updates"; Flags: uninsneveruninstall; Permissions: admins-full system-full; Tasks: not portable

[Icons]
; Start menu shortcut
Name: "{group}\{#APP_NAME}"; Filename: "{#APP_UI_EXE}"; WorkingDir: "{app}"; \
  Tasks: not portable

; Uninstaller shortcut
Name: "{group}\{cm:UninstallProgram,{#APP_NAME}}"; Filename: "{uninstallexe}"; Tasks: not portable

; Desktop shortcut
Name: "{commondesktop}\{#APP_NAME}"; Filename: "{#APP_UI_EXE}"; WorkingDir: "{app}"; \
  Tasks: desktopicon

[Run]
; 1. Uninstall -> 2. Portable -> 3. Service (never install service/auto-run in portable mode)

Filename: "{#APP_EXE}"; Parameters: "-u explorer"; Flags: runasoriginaluser runhidden
Filename: "{#APP_EXE}"; Parameters: "-u most"; Flags: runhidden

Filename: "{#APP_EXE}"; Parameters: "-i portable"; Flags: runhidden; Tasks: portable
Filename: "{#APP_EXE}"; Parameters: "-i service"; Flags: runhidden; Tasks: service and not portable
Filename: "{#APP_EXE}"; Parameters: "-i auto-run"; Flags: runhidden; Tasks: service and not portable; Check: (not IsUpgrade)
Filename: "{#APP_EXE}"; Parameters: "-i explorer"; Flags: runasoriginaluser runhidden; Tasks: explorer and not portable

Filename: "sc.exe"; Parameters: "start {#APP_SVC_NAME}"; Description: "Start service"; \
  Flags: runhidden; Tasks: service and not portable

Filename: "{#APP_UI_EXE}"; \
  Description: {cm:LaunchProgram,{#APP_NAME}}; Flags: nowait postinstall runasoriginaluser; Check: ShouldLaunch

Filename: "notepad"; Parameters: "{app}\README.portable"; Description: "README.portable"; \
  Flags: nowait postinstall skipifsilent runasoriginaluser; Tasks: portable

[UninstallRun]
Filename: "{#APP_EXE}"; Parameters: "-u"; Flags: runhidden; RunOnceId: "Uninstall"

[InstallDelete]
Type: filesandordirs; Name: "{app}\driver"
Type: filesandordirs; Name: "{app}\i18n"
Type: files; Name: "{app}\README*.*"; Check: not WizardIsTaskSelected('portable')
Type: files; Name: "{app}\qt*.*"
; TODO: COMPAT: Remove the following 4 lines after v4.1.0
Type: filesandordirs; Name: "{app}\plugins"
Type: files; Name: "{app}\curl*.*"
Type: files; Name: "{app}\ChangeLog"
Type: files; Name: "{app}\delay-start.bat"

[UninstallDelete]
Type: files; Name: "{app}\restart.bat"
Type: files; Name: "{app}\*.tmp"
Type: filesandordirs; Name: "{app}\logs"
Type: filesandordirs; Name: "{app}\cache"

[Registry]
Root: HKLM; Subkey: "SOFTWARE\{#APP_NAME}"; Flags: dontcreatekey uninsdeletekeyifempty
Root: HKLM; Subkey: "SOFTWARE\{#APP_NAME}"; ValueName: "passwordHash"; Flags: dontcreatekey uninsdeletevalue
Root: HKCU; Subkey: "SOFTWARE\{#APP_NAME}"; Flags: dontcreatekey uninsdeletekeyifempty

[Code]
var 
  IsUpgradeVar: boolean;

function ParamExists(const Value: string): Boolean;
var
  I: Integer;  
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Value) = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

function IsSilentInstall: Boolean;
begin
  Result := ParamExists('/SILENT') or ParamExists('/VERYSILENT');
end;

function IsNoCancel: Boolean;
begin
  Result := ParamExists('/NOCANCEL');
end;

function ShouldLaunch: Boolean;
begin
  Result := ParamExists('/LAUNCH') or not IsSilentInstall;
end;

#if CHECK_WIN10 == "Y"
function IsProcessorFeaturePresent(Feature: Integer): Boolean;
external 'IsProcessorFeaturePresent@kernel32.dll stdcall';

function IsSSE4Supported(): Boolean;
begin
  Result := IsProcessorFeaturePresent(38); // PF_SSE4_2_INSTRUCTIONS_AVAILABLE
end;
#endif

function LanguageName(Param: String): String;
begin
  Result := ActiveLanguage;
end;

function UninstallKey(): String;
begin
  Result := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{a50873d6-3ad1-46d2-a891-abae18b16aa5}_is1';
end;

function GetUninstallString(): String;
begin
  if RegQueryStringValue(HKLM, UninstallKey(), 'UninstallString', Result) then
    Exit;

  { An install of the 32-bit install mode, e.g. an old one on Windows 10 ARM64 }
  { TODO: COMPAT: Remove after v4.1.0 (via v4.0.0) }
  if RegQueryStringValue(HKLM32, UninstallKey(), 'UninstallString', Result) then
    Exit;

  RegQueryStringValue(HKCU, UninstallKey(), 'UninstallString', Result);
end;

function DefaultAppDir(Param: String): String;
begin
  { TODO: COMPAT: Remove after v4.1.0 (via v4.0.0), restoring DefaultDirName's default
    to the common Program Files }
  { Upgrade an install of the 32-bit install mode (e.g. an old one on Windows 10 ARM64)
    in its directory }
  if Is64BitInstallMode()
      and RegQueryStringValue(HKLM32, UninstallKey(), 'Inno Setup: App Path', Result) then
    Exit;

  Result := ExpandConstant('{commonpf}\{#APP_NAME}');
end;

procedure SetupIsUpgrade();
begin
  IsUpgradeVar := GetUninstallString() <> '';
end;

function IsUpgrade(): Boolean;
begin
  Result := IsUpgradeVar;
end;

function IsWindows10OrNewer(): Boolean;
var
  Version: TWindowsVersion;
begin
  GetWindowsVersionEx(Version);
  Result := (Version.Major > 10) or ((Version.Major = 10) and (Version.Build >= 17763));
end;

function AskPassword(): String;
var
  Form: TSetupForm;
  OKButton, CancelButton: TButton;
  PwdEdit: TPasswordEdit;
begin
  Form := CreateCustomForm(256, 100, True, True);
  try
    Form.Caption := ExpandConstant('{cm:UninstallPassword}');
    Form.BorderIcons := [biSystemMenu];
    Form.BorderStyle := bsDialog;

    OKButton := TButton.Create(Form);
    OKButton.Parent := Form;
    OKButton.Width := ScaleX(75);
    OKButton.Height := ScaleY(23);
    OKButton.Left := Form.ClientWidth - ScaleX(75 + 6 + 75 + 50);
    OKButton.Top := Form.ClientHeight - ScaleY(23 + 10);
    OKButton.Caption := ExpandConstant('{cm:UninstallPasswordOK}');
    OKButton.ModalResult := mrOk;
    OKButton.Default := true;

    CancelButton := TButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Width := ScaleX(75);
    CancelButton.Height := ScaleY(23);
    CancelButton.Left := Form.ClientWidth - ScaleX(75 + 50);
    CancelButton.Top := Form.ClientHeight - ScaleY(23 + 10);
    CancelButton.Caption := ExpandConstant('{cm:UninstallPasswordCancel}');
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;

    PwdEdit := TPasswordEdit.Create(Form);
    PwdEdit.Parent := Form;
    PwdEdit.Width := ScaleX(210);
    PwdEdit.Height := ScaleY(23);
    PwdEdit.Left := ScaleX(23);
    PwdEdit.Top := ScaleY(23);

    Form.ActiveControl := PwdEdit;

    if Form.ShowModal() = mrOk then
    begin
      Result := PwdEdit.Text;
    end;
  finally
    Form.Free();
  end;
end;

function CheckPasswordHash(): Boolean;
var
  passwordHash: String;
begin
  { Skip on auto-update }
  if IsSilentInstall() and IsNoCancel() then
  begin
    Result := True;
    Exit;
  end;

  RegQueryStringValue(HKEY_LOCAL_MACHINE, ExpandConstant('SOFTWARE\{#APP_NAME}'),
      'passwordHash', passwordHash);

  if passwordHash = '' then
  begin
    Result := True;
    Exit;
  end;

  if GetSHA1OfString(AskPassword()) <> passwordHash then
  begin
    SuppressibleMsgBox(ExpandConstant('{cm:WrongPassword}'), mbError, MB_OK, IDOK);

    Result := False;
    Exit;
  end;

  Result := True;
end;

procedure CloseZeroWallUI();
var
  Wnd: HWND;
  Attempts: Integer;
begin
  Wnd := FindWindowByClassName('ZeroWallTrayHostWindow');
  if Wnd = 0 then
    Exit;

  PostMessage(Wnd, $0010, 0, 0); { WM_CLOSE }

  for Attempts := 1 to 25 do
  begin
    Sleep(100);
    if FindWindowByClassName('ZeroWallTrayHostWindow') = 0 then
      Break;
  end;
end;

function StopZeroWallService(const Restarting: Boolean): Boolean;
var
  path: String;
  params: String;
  ResultCode: Integer;
begin
  path := ExpandConstant('{#APP_EXE}');

  if not FileExists(path) then
  begin
    Result := True;
    Exit;
  end;

  params := '-s';
  if Restarting then
  begin
    params := params + ' restart';
  end;

  Exec(path, params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode)

  Result := (ResultCode = 0);
end;

function Unpack(): Boolean;
var
  path: String;
  params: String;
  ResultCode: Integer;
begin
  path := ExpandConstant('{param:UNPACK}');

  if path = '' then
  begin
    Result := False;
    Exit;
  end;

  path := path + ExpandConstant('\{#APP_BASE}');

  if DirExists(path) then
  begin
    SuppressibleMsgBox('UNPACK Error: Path already exists: ' + path, mbCriticalError, MB_OK, IDOK);

    Result := True;
    Exit;
  end;

  ExtractTemporaryFiles('*.*');

  params := ExpandConstant('"{tmp}') + '\{app}\*" "' + path + '\" /Q /Y /E /H';

  Exec('xcopy.exe', params, GetCurrentDir(), SW_HIDE, ewWaitUntilTerminated, ResultCode)

  Result := True;
end;

function OpenUrl(Url: String): Boolean;
var
  ErrCode: Integer;
begin
  Result := ShellExec('open', Url, '', '', SW_SHOW, ewNoWait, ErrCode);
end;

function InitializeSetup: Boolean;
begin
  if Unpack() then
  begin
    Result := False;
    Exit;
  end;

  if not CheckPasswordHash() then
  begin
    Result := False;
    Exit;
  end;

  SetupIsUpgrade();

  if IsUpgrade() then
  begin
    Result := True;
    Exit;
  end;

  if not IsWindows10OrNewer() then
  begin
    SuppressibleMsgBox(ExpandConstant('{cm:NotCompatibleWithWindows}'), mbCriticalError, MB_OK, IDOK);

    Result := False;
    Exit;
  end;

  Result := True;
end;

function InitializeUninstall(): Boolean;
begin
  Result := CheckPasswordHash();
end;

procedure UnregisterPrevious32BitInstall();
var
  AppPath: String;
begin
  { TODO: COMPAT: Remove after v4.1.0 (via v4.0.0) and its call in PrepareToInstall():
    instead refuse an upgrade of a version older than 4.0.0 (e.g. while the 32-bit install
    mode's uninstall key exists) by a SuppressibleMsgBox() asking to install 4.0.0 first }
  { Inno Setup keeps an install of the 32-bit install mode (e.g. an old one on Windows 10 ARM64)
    registered apart: drop its registration, the 64-bit one takes its files over }
  if not Is64BitInstallMode()
      or not RegQueryStringValue(HKLM32, UninstallKey(), 'Inno Setup: App Path', AppPath) then
    Exit;

  if CompareText(AppPath, ExpandConstant('{app}')) <> 0 then
    Exit;

  RegDeleteKeyIncludingSubkeys(HKLM32, UninstallKey());
  DelTree(AppPath + '\uninst', True, True, True);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  CloseZeroWallUI();
  StopZeroWallService(True);

  UnregisterPrevious32BitInstall();

  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DeleteData: Boolean;
begin
  case CurUninstallStep of
    usUninstall:
      begin
        CloseZeroWallUI();
      end;
    usPostUninstall:
      begin
        if UninstallSilent then
          DeleteData := ParamExists('/DELDATA')
        else
          DeleteData := MsgBox(ExpandConstant('{cm:IsDeleteData}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;

        if DeleteData then
          begin
            DelTree(ExpandConstant('{%ProgramData}\{#APP_NAME}'), True, True, True);
            DelTree(ExpandConstant('{localappdata}\{#APP_NAME}'), True, True, True);
            DelTree(ExpandConstant('{app}\Data'), True, True, True);
          end;
      end;
  end;
end;
