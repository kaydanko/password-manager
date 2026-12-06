; NSIS installer for Password manager.
;
; Built by build/windows/package.sh, which supplies VERSION, SOURCE_DIR, and
; OUTPUT_FILE on the command line. Not intended to be compiled by hand.
;
; Design choices:
;   - Per-user install under $LOCALAPPDATA, so no administrator prompt and no
;     UAC elevation. A password manager does not need machine-wide install.
;   - The uninstaller never removes the vault. Credentials live in %APPDATA%
;     and are not this installer's to delete.

Unicode true

!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef SOURCE_DIR
  !error "SOURCE_DIR must be defined"
!endif
!ifndef OUTPUT_FILE
  !error "OUTPUT_FILE must be defined"
!endif

!define APP_NAME "Password manager"
!define COMPANY "Syntrope"
!define EXECUTABLE "password-manager.exe"
!define REGISTRY_KEY \
  "Software\Microsoft\Windows\CurrentVersion\Uninstall\PasswordManager"

Name "${APP_NAME}"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\PasswordManager"
InstallDirRegKey HKCU "Software\${COMPANY}\PasswordManager" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${COMPANY}"
VIAddVersionKey "FileDescription" "${APP_NAME} installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright 2026 ${COMPANY}"

!define MUI_ABORTWARNING
!define MUI_ICON "${SOURCE_DIR}\app.ico"
!define MUI_UNICON "${SOURCE_DIR}\app.ico"

!insertmacro MUI_PAGE_LICENSE "${SOURCE_DIR}\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES

!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXECUTABLE}"
!define MUI_FINISHPAGE_RUN_TEXT "Start ${APP_NAME}"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Install"
  SetOutPath "$INSTDIR"

  File "${SOURCE_DIR}\${EXECUTABLE}"
  File "${SOURCE_DIR}\LICENSE"
  File "${SOURCE_DIR}\NOTICE"
  File "${SOURCE_DIR}\README.md"
  File "${SOURCE_DIR}\app.ico"

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" \
    "$INSTDIR\${EXECUTABLE}" "" "$INSTDIR\app.ico"
  CreateShortcut "$DESKTOP\${APP_NAME}.lnk" \
    "$INSTDIR\${EXECUTABLE}" "" "$INSTDIR\app.ico"

  WriteRegStr HKCU "Software\${COMPANY}\PasswordManager" \
    "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${REGISTRY_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${REGISTRY_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${REGISTRY_KEY}" "Publisher" "${COMPANY}"
  WriteRegStr HKCU "${REGISTRY_KEY}" "DisplayIcon" "$INSTDIR\app.ico"
  WriteRegStr HKCU "${REGISTRY_KEY}" "UninstallString" \
    "$INSTDIR\Uninstall.exe"
  WriteRegDWORD HKCU "${REGISTRY_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${REGISTRY_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${REGISTRY_KEY}" "EstimatedSize" "$0"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\${EXECUTABLE}"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\NOTICE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\app.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\${APP_NAME}.lnk"

  DeleteRegKey HKCU "${REGISTRY_KEY}"
  DeleteRegKey HKCU "Software\${COMPANY}\PasswordManager"

  ; The vault under %APPDATA% is deliberately left in place. Uninstalling the
  ; application must never destroy the user's credentials.
SectionEnd
