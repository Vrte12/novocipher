.PHONY: all test bench lint docs clean setup

SHELL := /bin/bash

# ===================== Setup =====================
setup:
	@echo "=== Setting up development environment ==="
	cd reference && pip install -e ".[dev,analysis,cli,docs]"
	cd core-rust && cargo fetch
	@echo "Setup complete."

# ===================== Test =====================
test: test-python test-rust test-go test-java

test-python:
	@echo "=== Python tests ==="
	cd reference && pytest tests/ -v --tb=short

test-c:
	@echo "=== C tests ==="
	cd core-c/build && ctest --output-on-failure

test-rust:
	@echo "=== Rust tests ==="
	cd core-rust && cargo test -- --nocapture

test-go:
	@echo "=== Go tests ==="
	cd bindings/go && go test -v -timeout 300s

test-java:
	@echo "=== Java tests ==="
	cd bindings/java && mvn test -q

test-wasm:
	@echo "=== WASM tests ==="
	cd bindings/wasm && wasm-pack test --node

# ===================== Bench =====================
bench:
	@echo "=== Benchmarks ==="
	cd reference && python benchmarks/bench_encrypt.py
	cd core-rust && cargo bench

# ===================== Lint =====================
lint:
	cd reference && ruff check src/ tests/
	cd core-rust && cargo clippy -- -D warnings

# ===================== Docs =====================
docs:
	cd docs && mkdocs build

docs-serve:
	cd docs && mkdocs serve

# ===================== Clean =====================
clean:
	cd core-rust && cargo clean
	rm -rf reference/dist reference/*.egg-info
	rm -rf core-c/build
	rm -rf bindings/java/target
	rm -rf bindings/wasm/pkg bindings/wasm/target
	cd docs && rm -rf site
