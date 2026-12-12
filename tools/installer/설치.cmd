@echo off
chcp 65001 >nul
rem pii-guard 설치. 더블클릭하면 관리자 권한을 요청한다.
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
"%~dp0pii-guard.exe" setup
echo.
pause
