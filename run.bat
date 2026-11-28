@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if %errorlevel%==0 (
    python app.py %*
    goto :end
)

where py >nul 2>nul
if %errorlevel%==0 (
    py -3 app.py %*
    goto :end
)

echo [ERROR] Python 3 was not found in PATH. Please install Python 3.8+ or add it to PATH.
pause

:end
endlocal
