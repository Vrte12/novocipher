@echo off
echo ============================================
echo   Go Binding Tests
echo ============================================

cd go
go test -v -timeout 300s
cd ..
pause
