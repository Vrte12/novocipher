@echo off
echo ============================================
echo   NovoCipher Bindings — Build All
echo ============================================

echo.
echo [1] Python-CFFI (requires core-c built)...
echo     Uses ctypes - no build needed!
echo     Test: cd python-cffi ^&^& pytest tests/ -v
echo.

echo [2] WASM (requires wasm-pack + Rust)...
cd wasm
if exist Cargo.toml (
    wasm-pack build --target web
    echo     WASM built in wasm/pkg/
) else (
    echo     Skipping WASM - Cargo.toml not found
)
cd ..
echo.

echo [3] Go...
cd go
if exist go.mod (
    go test -v -count=1 -run TestTV1
) else (
    echo     Skipping Go - go.mod not found
)
cd ..
echo.

echo ============================================
echo   Done!
echo ============================================
pause
