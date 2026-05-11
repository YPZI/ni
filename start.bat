@echo off
title ComForums - Local Server
echo.
echo  ========================================
echo   ComForums - Starting Local Server...
echo  ========================================
echo.
echo  URL: http://127.0.0.1:5000
echo.

cd /d "%~dp0"
start "" "http://127.0.0.1:5000"
python frontend.py

pause
