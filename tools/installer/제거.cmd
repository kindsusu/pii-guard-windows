@echo off
chcp 65001 >nul
rem pii-guard 제거. 더블클릭하면 관리자 권한을 요청한다.
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
set "TARGET=%ProgramFiles%\pii-guard"
if exist "%TARGET%\pii-guard.exe" (
  "%TARGET%\pii-guard.exe" setup --uninstall
) else (
  "%~dp0pii-guard.exe" setup --uninstall
)
if errorlevel 1 (
  echo.
  echo 제거를 멈췄습니다. 위 안내대로 고친 뒤 다시 실행하십시오. 프로그램 폴더는 지우지 않았습니다.
  pause
  exit /b 1
)
rem 이 파일이 지울 폴더 안에 있을 수 있어 한 덩어리로 실행한다
(
  cd /d "%TEMP%"
  if exist "%TARGET%" rmdir /s /q "%TARGET%"
  echo.
  echo 제거 완료. Claude Code와 브라우저를 다시 시작하십시오.
  pause
)
