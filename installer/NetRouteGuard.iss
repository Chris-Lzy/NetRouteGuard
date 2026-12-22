; NetRouteGuard v4.0 Inno Setup 6 Installer Script
; Requires Inno Setup 6 (ISCC.exe)

#define MyAppName "NetRouteGuard"
#define MyAppVersion "4.0.2"
#define MyAppPublisher "Loncoo"
#define MyAppURL "https://loncoo.com"
#define MyAppExeName "NetRouteGuard.exe"
#define MyAutoStartTask "NetRouteGuard_AutoStart"

[Setup]
AppId={{7E8B5F2A-3D4C-4B9E-8F1A-2C6D9E0B4A12}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=NetRouteGuard_Setup_v{#MyAppVersion}
SetupIconFile=..\app.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："
Name: "autostart"; Description: "开机自动启动（提权计划任务，静默进入托盘；可在软件设置中关闭）"; GroupDescription: "附加任务："

[Files]
Source: "..\target\release\net_route_guard.exe"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\app.ico"; DestDir: "{app}"; Flags: ignoreversion
; Optional bundled Mihomo core + Geo files if present at packaging time
#if DirExists("..\bundle\core")
Source: "..\bundle\core\*"; DestDir: "{app}\core"; Flags: ignoreversion recursesubdirs createallsubdirs
#endif

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\app.ico"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\app.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
procedure StopRunningProcesses();
var
  ResultCode: Integer;
  TrayHwnd: HWND;
  WaitMs: Integer;
begin
  { Try graceful full quit first (v4.0.2+ supports WM_APP_NRG_FULL_QUIT = WM_APP + 0x45) }
  TrayHwnd := FindWindowByClassName('NetRouteGuardTrayWnd');
  if TrayHwnd <> 0 then
  begin
    PostMessage(TrayHwnd, $8045, 0, 0);
    WaitMs := 0;
    while (WaitMs < 2500) and (FindWindowByClassName('NetRouteGuardTrayWnd') <> 0) do
    begin
      Sleep(150);
      WaitMs := WaitMs + 150;
    end;
    if FindWindowByClassName('NetRouteGuardTrayWnd') = 0 then
      Sleep(700);
  end;
  { Fallback force-stop for older versions (v4.0.0/v4.0.1) that hide on WM_CLOSE or slow exit }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM NetRouteGuard.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM mihomo.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(250);
end;

procedure CreateAutoStartTask();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{app}\{#MyAppExeName}'),
       '--install-autostart',
       ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure DeleteAutoStartTask();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{app}\{#MyAppExeName}'),
       '--remove-autostart',
       ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\schtasks.exe'),
       '/Delete /TN "{#MyAutoStartTask}" /F',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    WizardForm.StatusLabel.Caption := '正在关闭旧版本 NetRouteGuard...';
    StopRunningProcesses();
  end
  else if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('autostart') then
      CreateAutoStartTask()
    else
      DeleteAutoStartTask();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningProcesses();
    DeleteAutoStartTask();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{userappdata}\NetRouteGuard');
    if DirExists(DataDir) then
    begin
      if MsgBox('是否同时删除用户配置、订阅与加密密钥？' + #13#10 + DataDir, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
    end;
  end;
end;
