@echo off
echo ============================================
echo   NovoCipher Demo
echo ============================================

cd reference
pip install -e ".[dev]" -q 2>nul
python run_demo.py
cd ..
pause
