; AIDR 설치 프로그램 훅 (Tauri NSIS). 파일을 깐 뒤 실행 환경을 확인하고 없는 것만 설치한다.
; 실제 확인·설치는 app\setup\install.ps1이 한다 (따로 실행해서 다시 고칠 수도 있게)

!include "TextFunc.nsh"

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "AIDR 실행 환경 확인 중: VC++ 런타임, Python 3.13, 패키지, 모델 (몇 분 걸릴 수 있음)"
  nsExec::Exec '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\app\setup\install.ps1" -App "$INSTDIR\app"'
  Pop $0
  ; 명령 출력은 한글이 깨지므로, 스크립트가 UTF-16으로 쓴 진행 파일을 읽어 보여 준다
  ClearErrors
  FileOpen $1 "C:\airm\cache\setup_progress.txt" r
  ${IfNot} ${Errors}
    ${Do}
      FileReadUTF16LE $1 $2
      ${If} $2 == ""
        ${Break}
      ${EndIf}
      ${TrimNewLines} "$2" $2
      DetailPrint "$2"
    ${Loop}
    FileClose $1
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "AIDR 실행 환경 준비가 끝나지 않았습니다 (코드 $0).$\r$\n자세한 내용: C:\airm\cache\setup.log$\r$\n인터넷 연결을 확인하고 설치를 다시 실행하세요." /SD IDOK
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; 앱이 켠 폴더 감시가 남아 있으면 파일을 못 지우니 먼저 끈다 (검사 기록·격리함 C:\airm은 지우지 않음)
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /T /IM AIDR.exe'
  Pop $0
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /T /IM aidr-ui.exe'
  Pop $0
  ; 파서 격리 프로필과 폴더 권한을 먼저 되돌린다 (가상 환경을 지우기 전에)
  SetOutPath "$INSTDIR\app"
  nsExec::Exec '"$INSTDIR\app\.venv\Scripts\python.exe" -m aidr.sandbox cleanup'
  Pop $0
  SetOutPath "$TEMP"
  ; 설치 뒤에 만든 가상 환경은 설치 프로그램 목록에 없어서 따로 지운다
  RMDir /r "$INSTDIR\app\.venv"
!macroend
