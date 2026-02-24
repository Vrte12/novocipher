@echo off
echo ============================================================
echo NovoCipher — Run ALL Tests (all languages)
echo ============================================================
echo.

echo [1/5] Python...
cd reference
pip install -e ".[dev]" -q 2>nul
pytest tests/ -v --tb=short -q
cd ..
echo.

echo [2/5] Rust...
cd core-rust
cargo test -- --nocapture 2>&1 | findstr /C:"test result" /C:"FAIL" /C:"OK:"
cd ..
echo.

echo [3/5] Go...
cd bindings\go
go test -v -run "TestTV" -timeout 300s
cd ..\..
echo.

echo [4/5] Java...
cd bindings\java
mvn test -q 2>&1 | findstr /C:"Tests run" /C:"BUILD"
cd ..\..
echo.

echo [5/5] C...
if exist core-c\build\test_runner.exe (
    core-c\build\test_runner.exe
) else (
    echo C not built. Run core-c\build.bat first.
)
echo.
echo ============================================================
echo All tests complete!
echo ============================================================
pause
