@echo off
echo ============================================
echo   NovoCipher C — Tests
echo ============================================

if not exist build\test_runner.exe (
    echo Build first: run build.bat
    pause
    exit /b 1
)

echo.
echo [Running tests...]
build\test_runner.exe
echo.

echo [Running demo...]
build\demo.exe
echo.

pause
