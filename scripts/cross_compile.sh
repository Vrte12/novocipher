#!/bin/bash
# Cross-compile NovoCipher for multiple platforms
set -e

echo "=== Cross-compilation ==="

cd "$(dirname "$0")/../core-rust"

TARGETS=(
    x86_64-unknown-linux-gnu
    x86_64-apple-darwin
    aarch64-apple-darwin
)

for target in "${TARGETS[@]}"; do
    echo "Building for $target..."
    rustup target add "$target" 2>/dev/null || true
    cargo build --release --target "$target" || echo "  SKIP: $target"
done

echo "Done!"
