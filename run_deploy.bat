@echo off
setlocal
cd /d "%~dp0"

echo [1/4] Installing Python dependencies...
python -m pip install -r requirements.txt
if errorlevel 1 exit /b 1

echo [2/4] Installing Backend and Frontend Node dependencies...
call npm --prefix backend install
if errorlevel 1 exit /b 1
call npm --prefix frontend install
if errorlevel 1 exit /b 1

echo [3/4] Building React frontend...
call npm --prefix frontend run build
if errorlevel 1 exit /b 1

echo [4/4] Starting Express MVC server (serves API + built UI on http://127.0.0.1:5050)...
node backend\src\server.js
endlocal
