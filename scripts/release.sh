#!/bin/bash
set -e
VERSION=${1:?"Usage: release.sh <version>"}
echo "=== Releasing NovoCipher v${VERSION} ==="

# Update version in files
echo "  Updating versions..."
sed -i "s/version = ".*"/version = "${VERSION}"/" core-rust/Cargo.toml
sed -i "s/version = ".*"/version = "${VERSION}"/" reference/pyproject.toml

# Run all tests
echo "  Running tests..."
cd core-rust && cargo test --release && cd ..
cd reference && pytest tests/ -v && cd ..

# Build
echo "  Building..."
cd core-rust && cargo build --release && cd ..

# Tag
echo "  Creating git tag v${VERSION}..."
git add -A
git commit -m "Release v${VERSION}"
git tag "v${VERSION}"

echo "  Done! Push with: git push origin main --tags"
