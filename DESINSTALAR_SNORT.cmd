@echo off
setlocal EnableExtensions
title Snort IDS + Snort Fortress - Desinstalador
cd /d "%~dp0"

fltmc filters >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo ======================================================================
echo    DESINSTALACION DE SNORT IDS - SNORT FORTRESS
echo ======================================================================
echo.
echo Se detendran y eliminaran el servicio SnortIDS, las tareas Snort_* y la
echo carpeta C:\Snort. NO se toca Npcap, AdGuard Home, Tor ni GoodbyeDPI.
echo.
set /p CONFIRM="Para continuar escribe SI: "
if /i not "%CONFIRM%"=="SI" (
  echo Desinstalacion cancelada.
  echo.
  pause
  exit /b
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0revert_snort.ps1" %*
echo.
pause
