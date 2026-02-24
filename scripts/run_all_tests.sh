#!/usr/bin/env bash
set -euo pipefail

echo "============================================"
echo "  NovoCipher — Run All Tests"
echo "============================================"

cd "$(dirname "$0")/.."

echo ""
echo "[1] Python reference tests..."
cd reference
pip install -e ".[dev]" -q
pytest tests/ -v --tb=short
cd ..

echo ""
echo "[2] Statistical tests..."
cd reference
pytest tests/ -v -m statistical --tb=short
cd ..

echo ""
echo "============================================"
echo "  All tests passed!"
echo "============================================"
