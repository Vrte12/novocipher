# NovoCipher justfile — use with: https://github.com/casey/just

default:
    @just --list

# Run all tests across all languages
test-all: test-python test-rust test-go test-java

test-python:
    cd reference && pytest tests/ -v

test-rust:
    cd core-rust && cargo test -- --nocapture

test-go:
    cd bindings/go && go test -v -timeout 300s

test-java:
    cd bindings/java && mvn test -q

# Build WASM
wasm:
    cd bindings/wasm && wasm-pack build --target web

# Serve docs locally
docs:
    cd docs && mkdocs serve

# Generate test vectors
vectors:
    cd tools/test_vector_gen && python generate.py
