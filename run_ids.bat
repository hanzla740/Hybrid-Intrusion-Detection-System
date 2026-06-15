@echo off
cd /d "%~dp0"

echo Starting IDS...

:: Detect python automatically
where python >nul 2>nul
if %errorlevel% neq 0 (
    echo Python not found!
    pause
    exit
)

:: Start flow capture
start "FLOW" cmd /k python flow_live.py

timeout /t 5 >nul

:: Start detection
start "DETECT" cmd /k python detect.py

timeout /t 3 >nul

:: Start dashboard
start "APP" cmd /k python app.py

echo All started successfully
pause