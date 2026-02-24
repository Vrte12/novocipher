@echo off
echo ============================================
echo   NovoCipher C — Build
echo ============================================

if not exist build mkdir build
cd build

:: Явно указываем CMake создать конфигурацию Release
cmake .. -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release
if errorlevel 1 (
    echo.
    echo Trying with default generator...
    cmake .. -DCMAKE_BUILD_TYPE=Release
)

:: Собираем проект
cmake --build . --config Release
if errorlevel 1 (
    echo BUILD FAILED
    cd ..
    pause
    exit /b 1
)

cd ..
echo.
echo Build successful!
echo.
echo Run tests:     build\test_runner.exe
echo Run demo:      build\demo.exe
echo Run benchmark: build\bench.exe
pause