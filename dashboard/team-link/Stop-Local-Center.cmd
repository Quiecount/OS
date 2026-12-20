@echo off
powershell.exe -NoProfile -File "%~dp0Stop-Local-Center.ps1"
if errorlevel 1 pause
