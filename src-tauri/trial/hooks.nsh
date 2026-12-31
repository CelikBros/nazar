; What the trial installer does beside the template of the bundler. NSIS needs the byte order mark at
; the beginning of this file.
; Deneme kurulumunun, paketleyicinin şablonuna ek olarak yaptıkları.

!define MUI_WELCOMEPAGE_TEXT "$(nazarWelcome)"

; As in tauri.trial.conf.json; scripts/build-trial.mjs compares the two.
!define NAZAR_WINDOW_TITLE "Nazar - Deneme sürümü / Trial version"
!define NAZAR_WINDOW_CLASS "Tauri Window"

; Waits up to ten seconds until nobody uses a program file any more. A running program cannot be
; opened for writing. The file is only opened, never written.
!macro NazarWaitUntilFree file
  !define NAZAR_WAIT_ID ${__COUNTER__}
  StrCpy $R1 0
  nazar_wait_${NAZAR_WAIT_ID}:
    IfFileExists "$INSTDIR\${file}" 0 nazar_free_${NAZAR_WAIT_ID}
    ClearErrors
    FileOpen $R2 "$INSTDIR\${file}" a
    IfErrors 0 nazar_opened_${NAZAR_WAIT_ID}
    IntOp $R1 $R1 + 1
    IntCmp $R1 40 nazar_free_${NAZAR_WAIT_ID}
    Sleep 250
    Goto nazar_wait_${NAZAR_WAIT_ID}
  nazar_opened_${NAZAR_WAIT_ID}:
    FileClose $R2
  nazar_free_${NAZAR_WAIT_ID}:
  ClearErrors
  !undef NAZAR_WAIT_ID
!macroend

; The template would end a running program by force. Closed like this it stops its Agent and the
; engine and writes the end of a scan into the history. Whatever is still running after that is
; left to the template, which asks again.
!macro NazarCloseRunning
  nsis_tauri_utils::FindProcessCurrentUser "${MAINBINARYNAME}.exe"
  Pop $R0
  ${If} $R0 = 0
    IfSilent nazar_close 0
    StrCmp $PassiveMode 1 nazar_close 0
    MessageBox MB_OKCANCEL|MB_ICONINFORMATION "$(nazarIsOpen)" IDOK nazar_close
    Abort "$(nazarStaysOpen)"
    nazar_close:
    StrCpy $R1 0
    nazar_next_window:
      FindWindow $R2 "${NAZAR_WINDOW_CLASS}" "${NAZAR_WINDOW_TITLE}"
      IntCmp $R2 0 nazar_windows_closed
      System::Call 'user32::PostMessage(p R2, i ${WM_CLOSE}, p 0, p 0)'
      Sleep 250
      IntOp $R1 $R1 + 1
      IntCmp $R1 60 nazar_windows_closed
      Goto nazar_next_window
    nazar_windows_closed:
  ${EndIf}
  !insertmacro NazarWaitUntilFree "${MAINBINARYNAME}.exe"
  !insertmacro NazarWaitUntilFree "nazar-agent-sidecar.exe"
  !insertmacro NazarWaitUntilFree "clamav\clamscan.exe"
  !insertmacro NazarWaitUntilFree "clamav\freshclam.exe"
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro NazarCloseRunning
!macroend

; The delete command of NSIS goes through folder links and empties what they point at. Links in the
; data are therefore removed first, as links: what lies behind them is not ours to delete.
; Takes the folder from the stack. NAZAR_LINK_STAYS is 1 when one could not be removed.
Var NAZAR_LINK_STAYS
Function un.NazarRemoveLinks
  Exch $R3
  Push $R4
  Push $R5
  Push $R6
  Push $R7
  System::Call 'kernel32::GetFileAttributesW(w R3)i.R6'
  StrCmp $R6 -1 nazar_links_done
  IntOp $R7 $R6 & 0x400
  IntCmp $R7 0 nazar_links_inside
  IntOp $R7 $R6 & 0x10
  ClearErrors
  IntCmp $R7 0 nazar_link_file
    RMDir "$R3"
    Goto nazar_link_removed
  nazar_link_file:
    Delete "$R3"
  nazar_link_removed:
  IfErrors 0 nazar_links_done
    StrCpy $NAZAR_LINK_STAYS 1
    Goto nazar_links_done
  nazar_links_inside:
  IntOp $R7 $R6 & 0x10
  IntCmp $R7 0 nazar_links_done
  FindFirst $R4 $R5 "$R3\*"
  nazar_links_next:
    StrCmp $R5 "" nazar_links_close
    StrCmp $R5 "." nazar_links_skip
    StrCmp $R5 ".." nazar_links_skip
    Push "$R3\$R5"
    Call un.NazarRemoveLinks
    nazar_links_skip:
    FindNext $R4 $R5
    Goto nazar_links_next
  nazar_links_close:
  FindClose $R4
  nazar_links_done:
  ClearErrors
  Pop $R7
  Pop $R6
  Pop $R5
  Pop $R4
  Pop $R3
FunctionEnd

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro NazarCloseRunning
  StrCpy $NAZAR_LINK_STAYS 0
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    Push "$APPDATA\${BUNDLEID}"
    Call un.NazarRemoveLinks
    Push "$LOCALAPPDATA\${BUNDLEID}"
    Call un.NazarRemoveLinks
    ; Rather too much stays than anything outside is deleted.
    ${If} $NAZAR_LINK_STAYS = 1
      StrCpy $DeleteAppDataCheckboxState 0
    ${EndIf}
  ${EndIf}
!macroend

; The template has deleted the data when the box was ticked. The window's browser part may hold
; its files for a few seconds longer.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $NAZAR_LINK_STAYS = 1
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(nazarDataRemains)" /SD IDOK
  ${EndIf}
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    StrCpy $R1 0
    nazar_data_again:
      IfFileExists "$LOCALAPPDATA\${BUNDLEID}\*.*" 0 nazar_data_gone
      IntOp $R1 $R1 + 1
      IntCmp $R1 20 nazar_data_remains
      Sleep 500
      RMDir /r "$LOCALAPPDATA\${BUNDLEID}"
      Goto nazar_data_again
    nazar_data_remains:
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(nazarDataRemains)" /SD IDOK
    nazar_data_gone:
  ${EndIf}
!macroend
