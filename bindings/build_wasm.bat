@echo off
echo ============================================
echo   WASM Build
echo ============================================

cd wasm
wasm-pack build --target web
echo.
echo To test in browser:
echo   cd wasm/www
echo   python -m http.server 8080
echo   Open http://localhost:8080
cd ..
pause
