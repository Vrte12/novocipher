# Benchmarks

## Throughput

| Implementation | Throughput | Key Expansion |
|---------------|-----------|---------------|
| Python | ~95 KB/s | ~43 sec |
| C | ~15 MB/s | ~0.1 sec |
| Rust | ~12 MB/s | ~0.1 sec |
| Go | ~8 MB/s | ~1.1 sec |
| Java | ~10 MB/s | ~0.5 sec |

## Running Benchmarks

```bash
# Python
cd reference && python benchmarks/bench_encrypt.py

# Rust
cd core-rust && cargo bench

# C
cd core-c/build && ./bench
```
