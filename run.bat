@echo off
echo ============================================
echo   NovoCipher - Setup and Test
echo ============================================
echo.

echo [1/4] Installing dependencies...
pip install -e ".[dev]"
echo.

echo [2/4] Running demo...
python run_demo.py
echo.

echo [3/4] Running unit tests...
pytest src/novocipher/tests/ -v
echo.

echo [4/4] Running statistical tests...
pytest src/novocipher/tests/ -v -m statistical
echo.

echo ============================================
echo   All done!
echo ============================================
pause
