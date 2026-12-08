; AI Antivirus one-file installer (Inno Setup 6.3 or newer).
;
; This installer does NOT contain install logic of its own. It only
;   1. unpacks the build bundle (window exe + service folder, same layout as dist\) into a CLOSED temp folder,
;   2. runs  AIAntivirusService.exe --install --quiet  from there (the program verifies the bundle against its
;      manifest, installs the service and the window, registers autostart and writes install.log),
;   3. makes sure WebView2 is present, adds shortcuts.
; Uninstall runs  AIAntivirusService.exe --remove --quiet  from the installed folder.
;
; Build:  iscc /DAppVersion=0.2.17-beta /DBundleDir=<path to dist> installer\aiantivirus.iss
; The file must stay UTF-8 with BOM (Russian texts below).

#ifndef AppVersion
  #error Pass the version: iscc /DAppVersion=x.y.z /DBundleDir=<dist> aiantivirus.iss
#endif
#ifndef BundleDir
  #error Pass the bundle folder (AIAntivirus.exe + AIAntivirusService\): iscc /DBundleDir=<dist> ...
#endif
#ifndef OutDir
  #define OutDir "Output"
#endif
; Version resource of the setup exe. ProductName and ProductVersion must match those of the signed programs
; (tools\version_info.py; CODE_SIGNING_POLICY.md). ProductVersion is aiav\version.py VERSION, NumVersion its
; numbers only (x.y.z.w); build.yml passes both, a plain numeric AppVersion works without them.
#ifndef ProductVersion
  #define ProductVersion AppVersion
#endif
#ifndef NumVersion
  #define NumVersion AppVersion
#endif

[Setup]
; Fixed GUID: lets a newer setup replace an older one in "Apps and features".
AppId={{6B0E3C58-2D7A-4F4B-9C61-5A1E8B7D2F90}
AppName=AI Antivirus
AppVersion={#AppVersion}
AppVerName=AI Antivirus {#AppVersion}
AppPublisher=AI Antivirus Team
AppPublisherURL=https://github.com/aiantivirus/ai-antivirus
AppSupportURL=https://github.com/aiantivirus/ai-antivirus/issues
; The only thing kept in {app} is the uninstaller; Program Files is writable by administrators only.
DefaultDirName={commonpf64}\AI Antivirus Setup
DisableDirPage=yes
DefaultGroupName=AI Antivirus
DisableProgramGroupPage=yes
UninstallDisplayName=AI Antivirus
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutDir}
OutputBaseFilename=AIAntivirusSetup-{#AppVersion}
VersionInfoProductName=AI Antivirus
VersionInfoProductTextVersion={#ProductVersion}
VersionInfoProductVersion={#NumVersion}
VersionInfoVersion={#NumVersion}
VersionInfoTextVersion={#ProductVersion}
VersionInfoCompany=AI Antivirus Team
VersionInfoDescription=AI Antivirus Setup
VersionInfoCopyright=Copyright (C) 2026 AI Antivirus Team. License: GPL-3.0
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
CloseApplications=no
RestartIfNeededByRun=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
english.DesktopIcon=Create a &desktop shortcut
russian.DesktopIcon=Создать ярлык на &рабочем столе
english.StartWindow=Start the AI Antivirus window
russian.StartWindow=Запустить окно AI Antivirus
english.StageFailed=Could not prepare the protected temporary folder (%1). Nothing was installed.
russian.StageFailed=Не удалось подготовить защищённую временную папку (%1). Ничего не установлено.
english.ConfirmNotice=The AI Antivirus installer will now ask Windows for your confirmation in a separate window titled "AI Antivirus". Please read it and press "Yes" to continue.
russian.ConfirmNotice=Сейчас установщик AI Antivirus покажет отдельное окно подтверждения с заголовком "AI Antivirus". Прочитайте его и нажмите "Да", чтобы продолжить.
english.InstallDeclined=The installation was cancelled in the confirmation window. Nothing was changed.
russian.InstallDeclined=Установка отменена в окне подтверждения. Ничего не изменено.
english.InstallFailed=The service installer failed (exit code %1).%n%nThe reason is written to:%n%2%n%nIf that file does not exist, the program has shown its own error window. The previous version, if any, was kept or rolled back.
russian.InstallFailed=Установщик службы завершился с ошибкой (код %1).%n%nПричина записана в файл:%n%2%n%nЕсли файла нет, программа показала своё окно с ошибкой. Прежняя версия, если она была, сохранена или возвращена.
english.InstallNotStarted=Could not start the service installer (system error %1: %2).
russian.InstallNotStarted=Не удалось запустить установщик службы (ошибка системы %1: %2).
english.WebView2Missing=The AI Antivirus window needs the Microsoft WebView2 Runtime, and it was not found on this computer.%n%nDownload and install it now from Microsoft (about 2 MB, needs internet)?
russian.WebView2Missing=Окну AI Antivirus нужен Microsoft WebView2 Runtime, на этом компьютере его нет.%n%nСкачать и установить его сейчас с сайта Microsoft (около 2 МБ, нужен интернет)?
english.WebView2Declined=The service is installed and protects the computer, but the window will not open until WebView2 Runtime is installed. Get it from https://developer.microsoft.com/microsoft-edge/webview2/ and start AI Antivirus again.
russian.WebView2Declined=Служба установлена и защищает компьютер, но окно не откроется, пока не установлен WebView2 Runtime. Скачайте его на https://developer.microsoft.com/microsoft-edge/webview2/ и снова запустите AI Antivirus.
english.WebView2Failed=WebView2 Runtime could not be downloaded or installed (%1). The service is installed, but the window will not open until WebView2 Runtime is installed. Get it from https://developer.microsoft.com/microsoft-edge/webview2/ and start AI Antivirus again.
russian.WebView2Failed=WebView2 Runtime не удалось скачать или установить (%1). Служба установлена, но окно не откроется, пока он не установлен. Скачайте его на https://developer.microsoft.com/microsoft-edge/webview2/ и снова запустите AI Antivirus.
english.DownloadingWebView2=Downloading Microsoft WebView2 Runtime...
russian.DownloadingWebView2=Скачивание Microsoft WebView2 Runtime...
english.UninstallNotice=AI Antivirus will be removed from Windows (the service, the window and autostart).%n%nYour data stays on the disk: quarantine, logs and bases in:%n%1%n%nA confirmation window from AI Antivirus will follow. Continue?
russian.UninstallNotice=AI Antivirus будет удалён из Windows (служба, окно и автозапуск).%n%nВаши данные остаются на диске: карантин, журналы и базы в папке:%n%1%n%nДальше появится окно подтверждения от AI Antivirus. Продолжить?
english.DataDirUnknown=(folder not found in the registry; usually C:\ProgramData\AI Antivirus Service)
russian.DataDirUnknown=(папка не найдена в реестре; обычно C:\ProgramData\AI Antivirus Service)

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"; Flags: unchecked

[Files]
; Unpacked into the closed folder prepared in CurStepChanged(ssInstall); the layout is exactly that of dist\.
Source: "{#BundleDir}\AIAntivirus.exe"; DestDir: "{code:GetStage}"; Flags: ignoreversion
Source: "{#BundleDir}\AIAntivirusService\*"; DestDir: "{code:GetStage}\AIAntivirusService"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; The window is put there by the service installer (ssPostInstall); on failure Setup removes these shortcuts again.
Name: "{autoprograms}\AI Antivirus"; Filename: "{commonpf64}\AI Antivirus Window\AIAntivirus.exe"
Name: "{autodesktop}\AI Antivirus"; Filename: "{commonpf64}\AI Antivirus Window\AIAntivirus.exe"; Tasks: desktopicon

[Run]
; Without arguments, so the user sees the window; as the ordinary user, not as the elevated installer.
Filename: "{commonpf64}\AI Antivirus Window\AIAntivirus.exe"; Description: "{cm:StartWindow}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; The installed program copies itself to a loader and returns at once, so the removal finishes a few seconds
; after this step. It asks for its own confirmation and writes the result to install.log.
Filename: "{commonpf64}\AI Antivirus\AIAntivirusService.exe"; Parameters: "--remove --quiet"; RunOnceId: "RemoveService"; Flags: waituntilterminated; Check: ServiceInstalled

[Code]
const
  WV2_CLIENT = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WV2_URL = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703';
  REG_PROG = 'SOFTWARE\AI Antivirus';
  EXIT_OK = 0;
  EXIT_DECLINED = 3; // svcsetup.DECLINED_EXIT

var
  StagePath: String;
  DownloadPage: TDownloadWizardPage;

function GetStage(Param: String): String;
begin
  Result := StagePath;
end;

function ServiceInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonpf64}\AI Antivirus\AIAntivirusService.exe'));
end;

function DataDir: String;
begin
  if not RegQueryStringValue(HKLM64, REG_PROG, 'DataDir', Result) then
    Result := '';
end;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage(SetupMessage(msgWizardPreparing), CustomMessage('DownloadingWebView2'),
    @OnDownloadProgress);
end;

function InitializeSetup: Boolean;
begin
  // {tmp} is unique for this run of Setup; the bundle folder inside it must not exist yet.
  StagePath := ExpandConstant('{tmp}\aiav-bundle');
  Result := True;
end;

function RunIcacls(Params: String; var Code: Integer): Boolean;
begin
  Result := Exec(ExpandConstant('{sys}\icacls.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  Log(Format('icacls %s -> %d', [Params, Code]));
end;

procedure Abandon(Msg: String);
begin
  // Silent runs: the box is suppressed; the message is in the Setup log (SetupLogging=yes).
  Log('FAIL: ' + Msg);
  SuppressibleMsgBox(Msg, mbCriticalError, MB_OK, IDOK);
  Abort;
end;

// Close the folder BEFORE the files are unpacked into it, so that no other account can change them in between.
// What svcsetup.source_closed (and acl.owner_only) accepts for the build folder (here: StagePath):
// - owner is SYSTEM, Administrators or the account that owns it, and the DACL of the folder is PROTECTED
// (does not inherit from the temp folder above, which gives rights to the ordinary user);
// - every allowed ACE belongs to the owner, SYSTEM, Administrators or CREATOR OWNER;
// - the service folder and AIAntivirus.exe carry only such ACEs too.
// Owner = Administrators (S-1-5-32-544); the only ACEs are SYSTEM (S-1-5-18) and Administrators, inherited by
// everything created inside (OI)(CI). After unpacking, "icacls <folder>\* /reset /T" drops any explicit ACE a child
// might have got, leaving only the inherited ones. It is applied to the CHILDREN only: /reset on the folder itself
// would turn inheritance back on.
procedure PrepareStage;
var
  Code: Integer;
begin
  if DirExists(StagePath) or not CreateDir(StagePath) then
    Abandon(FmtMessage(CustomMessage('StageFailed'), ['create']));
  if not RunIcacls('"' + StagePath + '" /setowner *S-1-5-32-544 /Q', Code) then
    Abandon(FmtMessage(CustomMessage('StageFailed'), ['setowner ' + IntToStr(Code)]));
  if not RunIcacls('"' + StagePath + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /Q', Code) then
    Abandon(FmtMessage(CustomMessage('StageFailed'), ['acl ' + IntToStr(Code)]));
end;

procedure CloseStageChildren;
var
  Code: Integer;
begin
  if not RunIcacls('"' + StagePath + '\*" /reset /T /C /Q', Code) then
    Abandon(FmtMessage(CustomMessage('StageFailed'), ['reset ' + IntToStr(Code)]));
end;

procedure RemoveShortcuts;
begin
  DeleteFile(ExpandConstant('{autoprograms}\AI Antivirus.lnk'));
  DeleteFile(ExpandConstant('{autodesktop}\AI Antivirus.lnk'));
end;

// Evergreen runtime: the "pv" value under the EdgeUpdate client GUID, machine-wide (both registry views) or
// per-user. Missing, empty or 0.0.0.0 means not installed.
function WebView2Present: Boolean;
var
  Sub, V: String;
begin
  Sub := 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WV2_CLIENT;
  Result := (RegQueryStringValue(HKLM32, Sub, 'pv', V) and (V <> '') and (V <> '0.0.0.0'))
    or (RegQueryStringValue(HKLM64, Sub, 'pv', V) and (V <> '') and (V <> '0.0.0.0'))
    or (RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WV2_CLIENT, 'pv', V)
        and (V <> '') and (V <> '0.0.0.0'));
end;

procedure EnsureWebView2;
var
  Code: Integer;
  Why: String;
  Ok: Boolean;
begin
  if WebView2Present then
    Exit;
  if SuppressibleMsgBox(CustomMessage('WebView2Missing'), mbConfirmation, MB_YESNO, IDNO) <> IDYES then
  begin
    MsgBox(CustomMessage('WebView2Declined'), mbInformation, MB_OK);
    Log('WebView2: missing, user declined the download');
    Exit;
  end;
  Ok := False;
  Why := '';
  DownloadPage.Clear;
  DownloadPage.Add(WV2_URL, 'MicrosoftEdgeWebview2Setup.exe', '');
  DownloadPage.Show;
  try
    try
      DownloadPage.Download;
      Ok := True;
    except
      Why := GetExceptionMessage;
    end;
  finally
    DownloadPage.Hide;
  end;
  if Ok then
  begin
    Ok := Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'), '/silent /install', '', SW_HIDE,
      ewWaitUntilTerminated, Code);
    if not Ok then
      Why := SysErrorMessage(Code)
    else if not WebView2Present then
    begin
      Ok := False;
      Why := 'bootstrapper exit code ' + IntToStr(Code);
    end;
  end;
  Log('WebView2: ' + Why);
  if not Ok then
    MsgBox(FmtMessage(CustomMessage('WebView2Failed'), [Why]), mbInformation, MB_OK);
end;

procedure RunServiceInstaller;
var
  Code: Integer;
  Svc, Log2: String;
begin
  CloseStageChildren;
  Svc := StagePath + '\AIAntivirusService\AIAntivirusService.exe';
  SuppressibleMsgBox(CustomMessage('ConfirmNotice'), mbInformation, MB_OK, IDOK);
  if not Exec(Svc, '--install --quiet', StagePath + '\AIAntivirusService', SW_SHOWNORMAL, ewWaitUntilTerminated, Code) then
  begin
    RemoveShortcuts;
    Abandon(FmtMessage(CustomMessage('InstallNotStarted'), [IntToStr(Code), SysErrorMessage(Code)]));
  end;
  Log('AIAntivirusService.exe --install --quiet -> exit code ' + IntToStr(Code));
  if Code = EXIT_OK then
    Exit;
  RemoveShortcuts;
  if Code = EXIT_DECLINED then
    Abandon(CustomMessage('InstallDeclined'));
  if DataDir = '' then
    Log2 := CustomMessage('DataDirUnknown')
  else
    Log2 := DataDir + '\install.log';
  Abandon(FmtMessage(CustomMessage('InstallFailed'), [IntToStr(Code), Log2]));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    PrepareStage
  else if CurStep = ssPostInstall then
  begin
    RunServiceInstaller;
    EnsureWebView2;
  end;
end;

procedure DeinitializeSetup;
begin
  // The unpacked bundle is no longer needed (the program keeps its own verified copy); remove it.
  if (StagePath <> '') and DirExists(StagePath) then
    if not DelTree(StagePath, True, True, True) then
      Log('could not remove ' + StagePath);
end;

function InitializeUninstall: Boolean;
var
  Dir: String;
begin
  Dir := DataDir;
  if Dir = '' then
    Dir := CustomMessage('DataDirUnknown');
  Result := UninstallSilent or
    (MsgBox(FmtMessage(CustomMessage('UninstallNotice'), [Dir]), mbConfirmation, MB_YESNO) = IDYES);
end;
