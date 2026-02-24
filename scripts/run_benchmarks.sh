#!/usr/bin/env bash
set -euo pipefail

echo "============================================"
echo "  NovoCipher — Benchmarks"
echo "============================================"

cd "$(dirname "$0")/../reference"
pip install -e ".[dev]" -q

echo ""
echo "[1] Encryption benchmark..."
python benchmarks/bench_encrypt.py

echo ""
echo "[2] Comparison with AES (if pycryptodome installed)..."
python benchmarks/bench_compare.py || echo "Skipped (pycryptodome not available)"

echo ""
echo "Done."
