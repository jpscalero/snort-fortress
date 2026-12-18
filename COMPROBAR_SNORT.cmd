@echo off
setlocal EnableExtensions
title Snort IDS + Snort Fortress - Comprobacion en 1 clic
cd /d "%~dp0"

fltmc filters >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo ======================================================================
echo    COMPROBACION SNORT IDS - SNORT FORTRESS
echo ======================================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0verify_snort.ps1" %*
echo.
pause
