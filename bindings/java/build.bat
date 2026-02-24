@echo off
echo ============================================
echo   NovoCipher Java — Build ^& Test
echo ============================================

mvn clean compile test -q
if errorlevel 1 (
    echo.
    echo BUILD OR TESTS FAILED
) else (
    echo.
    echo All tests passed!
)
pause
