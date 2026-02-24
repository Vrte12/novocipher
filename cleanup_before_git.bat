@echo off
echo ============================================================
echo   Cleanup build artifacts before git commit
echo ============================================================
echo.

:: Rust target directories (can be huge — 500MB+)
echo Cleaning Rust targets...
if exist core-rust\target (
    rmdir /s /q core-rust\target
    echo   Removed core-rust\target\
)
if exist bindings\wasm\target (
    rmdir /s /q bindings\wasm\target
    echo   Removed bindings\wasm\target\
)
if exist tools\cli\target (
    rmdir /s /q tools\cli\target
    echo   Removed tools\cli\target\
)

:: WASM pkg (built artifacts)
if exist bindings\wasm\pkg (
    rmdir /s /q bindings\wasm\pkg
    echo   Removed bindings\wasm\pkg\
)

:: C build directory
echo Cleaning C build...
if exist core-c\build (
    rmdir /s /q core-c\build
    echo   Removed core-c\build\
)

:: Java target
if exist bindings\java\target (
    rmdir /s /q bindings\java\target
    echo   Removed bindings\java\target\
)

:: Python caches
echo Cleaning Python caches...
for /r %%d in (__pycache__) do (
    if exist "%%d" (
        rmdir /s /q "%%d" 2>nul
    )
)
if exist .pytest_cache rmdir /s /q .pytest_cache
if exist src\novocipher.egg-info rmdir /s /q src\novocipher.egg-info

:: Node modules
if exist bindings\nodejs\node_modules (
    rmdir /s /q bindings\nodejs\node_modules
    echo   Removed nodejs\node_modules\
)
if exist bindings\wasm\www\node_modules (
    rmdir /s /q bindings\wasm\www\node_modules
    echo   Removed wasm\www\node_modules\
)

:: Generated binary files
if exist novocipher_output.bin del novocipher_output.bin
if exist tools\nist_runner\novocipher_output.bin del tools\nist_runner\novocipher_output.bin

:: MkDocs site
if exist docs\site (
    rmdir /s /q docs\site
    echo   Removed docs\site\
)

echo.
echo Done! Repository is clean for git.
echo.

:: Show estimated size
echo Estimated repository size:
powershell -Command "'{0:N1} MB' -f ((Get-ChildItem -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1MB)"

echo.
pause