# Contributing to NovoCipher

Thank you for your interest in NovoCipher!

## How to Contribute

### Bug Reports
- Use the bug report template
- Include: OS, language version, steps to reproduce, expected vs actual

### Code Contributions
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make changes with tests
4. Ensure ALL implementations pass: `run_all_tests.bat`
5. Submit a pull request

### Critical Rule: Cross-Implementation Consistency

Any change to the algorithm MUST be reflected in ALL implementations:
- Python (reference/)
- C (core-c/)
- Rust (core-rust/)
- Go (bindings/go/)
- Java (bindings/java/)
- WASM (bindings/wasm/)

All must produce identical test vectors. CI will verify this.

## Code Style

| Language | Style | Tool |
|----------|-------|------|
| Python | PEP 8 | ruff |
| C | K&R with 4-space indent | clang-format |
| Rust | Standard | rustfmt |
| Go | Standard | gofmt |
| Java | Google Java Style | — |

## What We Need Help With

- **Cryptanalysis** — Find weaknesses!
- **Statistical testing** — Run NIST SP 800-22
- **SIMD optimization** — AVX2/NEON for C/Rust
- **Mobile bindings** — Swift/Kotlin
- **Documentation** — Tutorials, examples
- **Fuzzing** — More fuzz targets

## Code of Conduct

See CODE_OF_CONDUCT.md.
