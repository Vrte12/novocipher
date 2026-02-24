@echo off
echo ============================================
echo   NovoCipher - Run All Tests
echo ============================================

cd reference
pip install -e ".[dev]" -q 2>nul
echo.

echo [1/3] Core tests...
pytest tests/test_correctness.py tests/test_edge_cases.py tests/test_padding.py -v
echo.

echo [2/3] Mode tests...
pytest tests/test_modes.py -v
echo.

echo [3/3] Avalanche + Statistical tests...
pytest tests/test_avalanche.py tests/test_statistical.py -v
echo.

echo [4/4] Test vectors...
pytest tests/test_vectors.py -v
echo.

cd ..
echo ============================================
echo   Done!
echo ============================================
pause
