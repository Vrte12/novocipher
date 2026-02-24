@echo off
echo ============================================================
echo   NovoCipher — Run Tools
echo ============================================================

echo.
echo [1] NIST Statistical Tests (200 blocks)...
echo     (Key expansion ~40s, then fast)
cd tools\nist_runner
python run_nist.py --blocks 200
cd ..\..

echo.
echo [2] Timing Side-Channel Test...
cd tools\side_channel
python timing_test.py
cd ..\..

echo.
echo [3] Generate Test Vectors...
cd tools\test_vector_gen
python generate.py
cd ..\..

echo.
echo ============================================================
echo   Tools complete!
echo ============================================================
echo.
echo   For visualization (needs matplotlib):
echo     cd tools\visualizer
echo     python visualize.py avalanche --samples 10
echo     python visualize.py bitdist --samples 100
echo.
pause
