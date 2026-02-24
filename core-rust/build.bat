@echo off
echo ============================================
echo   NovoCipher Rust — Build ^& Test
echo ============================================

echo.
echo [1] Building...
cargo build --release
if errorlevel 1 (
    echo BUILD FAILED
    pause
    exit /b 1
)

echo.
echo [2] Running tests...
cargo test -- --nocapture
if errorlevel 1 (
    echo TESTS FAILED
    pause
    exit /b 1
)

echo.
echo [3] Running benchmark...
cargo run --release --example bench 2>nul || cargo bench --bench throughput
echo.

echo ============================================
echo   Done!
echo ============================================
pause
