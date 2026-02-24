@echo off
echo ============================================
echo   NovoCipher Rust — Benchmark
echo ============================================
cargo run --release --bench throughput
echo.
pause
