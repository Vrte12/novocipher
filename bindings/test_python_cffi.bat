@echo off
echo ============================================
echo   Python-CFFI Binding Tests
echo ============================================

cd python-cffi
pip install cffi pytest -q 2>nul
set PYTHONPATH=.
pytest tests/test_native.py -v
cd ..
pause
