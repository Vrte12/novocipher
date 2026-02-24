# Key Schedule

The master key is expanded into:

1. **8 quasigroups** — via SHA-256 seeded PRNG + row/column/symbol shuffling
2. **CA initial state** — 16 cells, each in {0..7}
3. **Round keys** — one 128-bit key per round + post-whitening key
4. **Round constants** — one byte per round (E-transformation leader)

Each component uses a domain-separated SHA-256 derivation:

```text
SHA256(key || "NOVOCIPHER_QG_" || i)    for quasigroup i
SHA256(key || "NOVOCIPHER_CA_INIT")     for CA state
SHA256(key || "NOVOCIPHER_RK_" || t)    for round key t
```

## Cost

Key expansion generates 8 full 256x256 Latin squares. This is expensive:

| Implementation | Time |
|---------------|------|
| Python | ~40 seconds |
| C | ~0.1 seconds |
| Rust | ~0.1 seconds |

The cost is amortized: expand once, encrypt many blocks.
