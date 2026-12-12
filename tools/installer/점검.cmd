@echo off
chcp 65001 >nul
rem pii-guard 자가 진단. 관리자 권한이 필요 없다.
set "EXE=%ProgramFiles%\pii-guard\pii-guard.exe"
if not exist "%EXE%" set "EXE=%~dp0pii-guard.exe"
"%EXE%" doctor
echo.
pause
