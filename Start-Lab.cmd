@echo off
cd /d "%~dp0"
where node.exe >nul 2>nul
if errorlevel 1 (
  echo Node.js 21 atau lebih baru perlu sudah terpasang.
  pause
  exit /b 1
)
node.exe "%~dp0start-lab.mjs"
if errorlevel 1 pause
