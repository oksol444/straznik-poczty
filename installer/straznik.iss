; Instalator Strażnika Poczty (Inno Setup 6). Budowanie: python installer/build.py
#define AppName "Strażnik Poczty"
; wersję podaje build.py z desktop/__init__.py (/DAppVersion=...)
#ifndef AppVersion
  #define AppVersion "1.0.3"
#endif
#define AppExe "StraznikPoczty.exe"

[Setup]
AppId={{7C2E5B8A-3F41-4D6B-9A2E-5F0C1B7D9E34}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Strażnik Poczty
; TODO: wpisać prawdziwy adres strony i pomocy, zanim się je odkomentuje
;AppPublisherURL=https://...
;AppSupportURL=https://...
DefaultDirName={localappdata}\Programs\StraznikPoczty
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\build\installer
OutputBaseFilename=StraznikPoczty-Setup-{#AppVersion}
SetupIconFile=straznik.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
; wygląd (Inno Setup 6.6+), grafiki z make_wizard_images.py
WizardStyle=modern dark includetitlebar
WizardBackColor=#0d1526
WizardSmallImageBackColor=#0d1526
WizardImageFile=wizard\side_202x386.png,wizard\side_240x459.png,wizard\side_300x574.png,wizard\side_404x772.png
WizardSmallImageFile=wizard\small_58.png,wizard\small_72.png,wizard\small_87.png,wizard\small_116.png
; bez strony podsumowania
DisableWelcomePage=no
DisableDirPage=no
DisableReadyPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
; ta sama nazwa co w desktop/__main__.py - instalator i deinstalator proszą o zamknięcie programu
AppMutex=StraznikPocztyMutex

[Languages]
Name: "polish"; MessagesFile: "compiler:Languages\Polish.isl"

[Tasks]
Name: "autostart"; Description: "Chroń pocztę od razu po włączeniu komputera (start z Windowsem, w tle) – zalecane"; GroupDescription: "Ochrona:"
Name: "desktopicon"; Description: "Skrót na pulpicie"; GroupDescription: "Skróty:"

[Registry]
; autostart
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "StraznikPoczty"; ValueData: """{app}\{#AppExe}"" --minimized"; Tasks: autostart
; deinstalacja usuwa też autostart włączony w aplikacji
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "StraznikPoczty"; Flags: uninsdeletevalue

[Files]
Source: "..\build\dist\StraznikPoczty\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Uruchom Strażnika Poczty i skonfiguruj ochronę"; Flags: nowait postinstall skipifsilent

[Messages]
polish.WelcomeLabel1=Witaj w Strażniku Poczty
polish.WelcomeLabel2=Strażnik Poczty sprawdza każdy nowy mail i chroni Cię przed phishingiem – fałszywymi wiadomościami „z banku”, „od kuriera” czy „z urzędu”.%n%n• Niebezpieczne maile trafiają do spamu.%n• Podejrzane dostają ostrzeżenie.%n• Program uczy się na Twoich oznaczeniach.%n%nInstalacja zajmie chwilę i nie wymaga uprawnień administratora.
polish.SelectTasksDesc=Wybierz, jak ma działać Strażnik Poczty.
polish.WizardSelectTasks=Ustawienia ochrony
polish.SelectTasksLabel2=Możesz to później zmienić w aplikacji (Ustawienia). Kliknij Dalej, aby rozpocząć instalację.
polish.InstallingLabel=Trwa instalacja Strażnika Poczty. To potrwa kilkanaście sekund.
polish.FinishedHeadingLabel=Gotowe! Strażnik Poczty jest zainstalowany
polish.FinishedLabel=Po uruchomieniu kreator poprowadzi Cię przez trzy krótkie kroki: wybór sposobu oceny maili, dodanie konta pocztowego i włączenie ochrony.%n%nTwoje ustawienia i dane są zapisane w Twoim profilu użytkownika Windows i zostają przy aktualizacji programu.
polish.FinishedLabelNoIcons=Strażnik Poczty jest zainstalowany.%n%nTwoje ustawienia i dane są zapisane w Twoim profilu użytkownika Windows i zostają przy aktualizacji programu.
polish.ClickFinish=Kliknij Zakończ.

[Code]
{ Przed instalacją stara wersja jest zamykana i odinstalowywana, a autostart przywracany. }
const
  UninstKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{7C2E5B8A-3F41-4D6B-9A2E-5F0C1B7D9E34}_is1';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
var
  HadAutostart: Boolean;
  PurgeData: Boolean;

procedure CloseRunningApp();
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#AppExe} /T /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(800);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Uninst, Dummy: String;
  Code, I: Integer;
begin
  Result := '';
  HadAutostart := RegQueryStringValue(HKCU, RunKey, 'StraznikPoczty', Dummy);
  CloseRunningApp();
  if RegQueryStringValue(HKCU, UninstKey, 'UninstallString', Uninst) then
  begin
    Uninst := RemoveQuotes(Uninst);
    if FileExists(Uninst) then
    begin
      Log('Odinstalowywanie poprzedniej wersji: ' + Uninst);
      if not Exec(Uninst, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, Code) then
        Result := 'Nie udało się odinstalować poprzedniej wersji (' + SysErrorMessage(Code) + '). Odinstaluj ją ręcznie w „Aplikacjach” i spróbuj ponownie.'
      else
      begin
        { deinstalator kończy pracę w kopii w TEMP - czekamy, aż zniknie unins000.exe i wpis w rejestrze }
        I := 0;
        while (FileExists(Uninst) or RegKeyExists(HKCU, UninstKey)) and (I < 240) do
        begin
          Sleep(250);
          I := I + 1;
        end;
        if FileExists(Uninst) or RegKeyExists(HKCU, UninstKey) then
          Result := 'Poprzednia wersja nie odinstalowała się w ciągu minuty. Odinstaluj ją ręcznie w „Aplikacjach” i spróbuj ponownie.'
        else
          Log('Poprzednia wersja odinstalowana (' + IntToStr(I * 250) + ' ms)');
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and HadAutostart and not WizardIsTaskSelected('autostart') then
  begin
    RegWriteStringValue(HKCU, RunKey, 'StraznikPoczty', '"' + ExpandConstant('{app}\{#AppExe}') + '" --minimized');
    Log('Przywrócono autostart z poprzedniej instalacji');
  end;
end;

{ Deinstalacja: na życzenie usuwa też dane i hasła (przy aktualizacji deinstalator działa po cichu i nic nie pyta). }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if (CurUninstallStep = usUninstall) and not UninstallSilent then
  begin
    PurgeData := MsgBox('Usunąć także Twoje dane i zapisane hasła?' + #13#10#13#10 +
      'Zostaną usunięte ustawienia, konta pocztowe, historia ocen, Twoje oznaczenia oraz hasła do poczty i klucze AI zapisane w Menedżerze poświadczeń Windows.' + #13#10#13#10 +
      'Wybierz „Nie”, jeśli planujesz ponowną instalację – wszystko zostanie zachowane.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    if PurgeData and FileExists(ExpandConstant('{app}\{#AppExe}')) then
      { hasła usuwa sam program - zna nazwy kont z konfiguracji }
      Exec(ExpandConstant('{app}\{#AppExe}'), '--purge-secrets', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
  if (CurUninstallStep = usPostUninstall) and PurgeData then
  begin
    if DelTree(ExpandConstant('{userappdata}\StraznikPoczty'), True, True, True) then
      Log('Usunięto dane użytkownika')
    else
      Log('Nie udało się usunąć wszystkich danych użytkownika');
  end;
end;
