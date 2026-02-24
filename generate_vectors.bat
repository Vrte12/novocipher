@echo off
echo Generating test vectors...
cd tools\test_vector_gen
python generate.py
cd ..\..
echo Done.
pause
