@echo off
chcp 65001 >nul
set "EXE=%ProgramFiles%\pii-guard\pii-guard.exe"
if not exist "%EXE%" set "EXE=%~dp0pii-guard.exe"
start "" "%EXE%" desktop
