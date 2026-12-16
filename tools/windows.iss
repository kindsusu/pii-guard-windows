; Compile with ISCC /DAppVersion=x.y.z tools\windows.iss after build_bundle.py.
#ifndef AppVersion
  #error Missing AppVersion
#endif

[Setup]
AppId=Kindsusu.PiiGuard.Windows
AppName=PII Guard
AppVersion={#AppVersion}
AppPublisher=kindsusu
AppPublisherURL=https://github.com/kindsusu/pii-guard-windows
DefaultDirName={autopf}\pii-guard
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=PII-Guard-Setup-{#AppVersion}
UninstallDisplayIcon={app}\pii-guard.exe
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
LicenseFile=..\LICENSE
InfoBeforeFile=installer-notice.txt

[Languages]
#ifdef HasKorean
Name: "ko"; MessagesFile: "compiler:Languages\Korean.isl"
#endif
Name: "en"; MessagesFile: "compiler:Default.isl"

[InstallDelete]
; importlib.metadata may select an older version if two package directories coexist.
; This pattern targets only the app's bundled package metadata.
Type: filesandordirs; Name: "{app}\_internal\pii_guard-*.dist-info"

[Files]
Source: "..\dist\pii-guard\*"; DestDir: "{app}"; Excludes: "*.cmd,설정.json"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\pii-guard\설정.json"; DestDir: "{app}"; Flags: onlyifdoesntexist
Source: "..\dist\pii-guard\점검.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\pii-guard\시작.cmd"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\PII Guard"; Filename: "{app}\pii-guard.exe"; Parameters: "desktop"; WorkingDir: "{app}"

Name: "{commonprograms}\PII Guard\Chrome - PII Guard"; Filename: "https://chromewebstore.google.com/detail/pii-guard/cbgnbnkcajfegcacinppmajoebdfploc"
Name: "{commonprograms}\PII Guard\Edge - PII Guard"; Filename: "https://microsoftedge.microsoft.com/addons/detail/pii-guard/feckhiejbgkfnoeikdjeijeoeeganfbh"

[UninstallDelete]
Type: files; Name: "{app}\native\pii_guard.native.json"
Type: files; Name: "{app}\native\pii-guard-native.bat"
Type: dirifempty; Name: "{app}\native"

[Code]
procedure SignalNativeHosts;
begin
  CreateMutex('Global\Kindsusu.PiiGuard.Windows.Installing');
  if FileExists(ExpandConstant('{app}\pii-guard.exe')) then
    Sleep(1200);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  SignalNativeHosts;
end;

function ConfigureGuard(Args: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\pii-guard.exe'), Args, ExpandConstant('{app}'),
    SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    if not ConfigureGuard('setup') then
      RaiseException('PII Guard setup failed. Check the managed settings and close running applications.');
end;

function InitializeUninstall(): Boolean;
begin
  SignalNativeHosts;
  Result := ConfigureGuard('setup --uninstall');
  if not Result then
    SuppressibleMsgBox('Could not unregister PII Guard. Check the managed settings before uninstalling.', mbError, MB_OK, IDOK);
end;
