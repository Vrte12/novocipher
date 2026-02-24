# NovoCipher

[![CI](https://github.com/example/novocipher/actions/workflows/ci.yml/badge.svg)](https://github.com/example/novocipher/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)

**A novel block cipher based on quasigroup operations with cellular automata-driven dynamic palette switching.**

> **RESEARCH PROJECT** — Not audited for production use. Do not use for real security until independent cryptanalysis is conducted.

## What Makes It Different

Unlike traditional ciphers (AES, ChaCha20) that use **fixed S-boxes**, NovoCipher uses:

1. **8 key-dependent quasigroups** (Latin squares of order 256) as dynamic substitution tables
2. **A cellular automaton** (16 cells, 8 states) that selects which quasigroup to apply to each byte position
3. The CA evolves each round, so the effective S-box **changes every round**

This fundamentally disrupts classical differential and linear cryptanalysis that rely on fixed algebraic structure.

## Specifications

| Parameter | NC-128 | NC-256 |
|-----------|--------|--------|
| Block size | 128 bits | 128 bits |
| Key size | 128 bits | 256 bits |
| Rounds | 16 | 20 |
| Palette | 8 quasigroups | 8 quasigroups |
| Quasigroup order | 256 | 256 |
| Post-quantum | Grover only | 128-bit PQ |

## Cross-Implementation Test Vectors

All implementations produce **identical output**:

```text
TV1 (zero/zero): 42140ab8f4237832eed6e168c4548315
TV2 (max/max): 2cf9e9e48d37dfb5ebb2a1d41695252d
TV3 (single-bit key): 1f5f21c285e425c00e28a6e7c00218c0
TV4 (incrementing): 3374654fc4f6b6437265b6b8db6d5939
TV5 (random): 68227a1d685183aade436ece9893dd85
```

Verified across: **Python, C, Rust, Go, Java, WASM**

## Quick Start

### Python (reference implementation)
```bash
cd reference
pip install -e ".[dev]"
python run_demo.py
pytest tests/ -v
```

### C (high-performance)
```bash
cd core-c
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build .
./demo        # Demo
./test_runner  # Tests
./bench       # Benchmark
```

### Rust
```bash
cd core-rust
cargo test -- --nocapture
cargo bench
```

### Go
```bash
cd bindings/go
go test -v -timeout 300s
```

### Java
```bash
cd bindings/java
mvn test
```

### WebAssembly (browser)
```bash
cd bindings/wasm
wasm-pack build --target web
cd www && python -m http.server 8080
# Open http://localhost:8080
```

## Project Structure

```text
novocipher/
├── reference/          # Python reference implementation
├── core-c/             # High-performance C implementation
├── core-rust/          # Safe Rust implementation
├── bindings/
│   ├── python-cffi/    # Python -> C FFI wrapper
│   ├── wasm/           # WebAssembly (from Rust)
│   ├── go/             # Pure Go implementation
│   ├── java/           # Pure Java implementation
│   └── nodejs/         # Node.js (via WASM)
├── spec/               # Formal specification & test vectors
├── paper/              # Academic whitepaper (LaTeX)
├── docs/               # MkDocs documentation site
├── tools/              # Utilities (NIST runner, visualizer)
├── examples/           # Usage examples
└── docker/             # Docker build environments
```

## Performance

| Implementation | Throughput | Key Expansion |
|---------------|-----------|---------------|
| Python (ref) | ~95 KB/s | ~43 sec |
| C | ~15 MB/s | ~0.1 sec |
| Rust | ~12 MB/s | ~0.1 sec |
| Go | ~8 MB/s | ~1.1 sec |
| Java | ~10 MB/s | ~0.5 sec |

Measured on typical desktop CPU. C/Rust without SIMD.

## Security

See SECURITY.md for:
- Threat model
- Known limitations
- Vulnerability reporting

## License

Dual-licensed under MIT or Apache 2.0, at your option.

## Contributing

See CONTRIBUTING.md. All contributions must include tests that pass across all implementations.
