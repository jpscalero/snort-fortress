@echo off
setlocal EnableExtensions
title Snort IDS + Snort Fortress - Gestor
cd /d "%~dp0"

fltmc filters >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0snort-manager.ps1" %*
echo.
pause
