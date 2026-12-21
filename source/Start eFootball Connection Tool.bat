@echo off
rem Double-click to launch. Accept the admin prompt for full match analysis and tweaks.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0eFootballNetTool.ps1"
