; NetMedic Windows NSIS Installer
; Installs per-user into %LOCALAPPDATA%\Programs\NetMedic so no UAC elevation
; is required for installation or in-app auto-updates, creates Desktop and
; Start Menu shortcuts, and registers App Paths & Uninstall entries.

Unicode True

!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "67.1.6"
!endif

!define APP_NAME "NetMedic"
!define APP_DISPLAY_NAME "NetMedic 网络代理急救箱"
!define APP_PUBLISHER "NetMedic"
!define APP_EXE "NetMedic.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}"
!define APP_PATHS_KEY "Software\Microsoft\Windows\CurrentVersion\App Paths\${APP_EXE}"
!define SETTINGS_KEY "Software\${APP_NAME}"

Name "${APP_NAME}"
OutFile "..\..\bin\NetMedic-Windows-amd64-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "${SETTINGS_KEY}" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

; Modern UI configuration
!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"

; Installer pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Languages
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "Install"
  ; Extract independently before replacing the installed executable.
  SetOutPath "$INSTDIR"
  ClearErrors
  File /oname=NetMedic.next.exe "..\..\bin\${APP_EXE}"
  IfErrors install_error
  IfFileExists "$INSTDIR\NetMedic.previous.exe" install_error
  IfFileExists "$INSTDIR\${APP_EXE}" 0 replace
  nsExec::ExecToLog 'taskkill /F /IM "${APP_EXE}"'
  Pop $0
  ClearErrors
  Rename "$INSTDIR\${APP_EXE}" "$INSTDIR\NetMedic.previous.exe"
  IfErrors install_error

  replace:
  ClearErrors
  Rename "$INSTDIR\NetMedic.next.exe" "$INSTDIR\${APP_EXE}"
  IfErrors rollback
  Delete "$INSTDIR\NetMedic.previous.exe"
  Goto installed

  rollback:
  Rename "$INSTDIR\NetMedic.previous.exe" "$INSTDIR\${APP_EXE}"
  install_error:
  Delete "$INSTDIR\NetMedic.next.exe"
  SetErrorLevel 1
  Abort "Unable to install NetMedic. If NetMedic.previous.exe exists, it holds the previous installation."
  installed:
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0

  ; Desktop shortcut
  CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  ; Remember install path & register App Paths so other apps can locate NetMedic
  WriteRegStr HKCU "${SETTINGS_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${APP_PATHS_KEY}" "" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKCU "${APP_PATHS_KEY}" "Path" "$INSTDIR"

  ; Register Uninstall entry in Windows Apps & Features
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_DISPLAY_NAME}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'taskkill /F /IM "${APP_EXE}"'

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\${APP_EXE}.old"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  ; Remove shortcuts
  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  ; Remove registry entries
  DeleteRegKey HKCU "${UNINST_KEY}"
  DeleteRegKey HKCU "${APP_PATHS_KEY}"
  DeleteRegKey HKCU "${SETTINGS_KEY}"
SectionEnd
