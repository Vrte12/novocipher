#!/usr/bin/env bash
set -euo pipefail

echo "============================================"
echo "  NovoCipher — Development Setup"
echo "============================================"

cd "$(dirname "$0")/.."

echo "[1] Setting up Python reference implementation..."
cd reference
python -m venv .venv 2>/dev/null || true
source .venv/bin/activate 2>/dev/null || true
pip install -e ".[dev,analysis,cli,docs]"
cd ..

echo ""
echo "[2] Generating test vectors..."
python tools/test_vector_gen/generate.py

echo ""
echo "============================================"
echo "  Setup complete!"
echo "============================================"
echo ""
echo "Run tests:      cd reference && pytest tests/ -v"
echo "Run benchmarks: python reference/benchmarks/bench_encrypt.py"
echo "Run demo:       python reference/run_demo.py"
