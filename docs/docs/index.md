# NovoCipher

Welcome to the NovoCipher documentation.

NovoCipher is a novel symmetric block cipher that uses quasigroup operations
with cellular automata-driven dynamic palette switching to achieve
strong confusion and diffusion properties.

## Key Features

- **Dynamic S-boxes** — 8 key-dependent quasigroups selected by cellular automaton
- **128/256-bit keys** with 16/20 rounds
- **Multi-language** — Python, C, Rust, Go, Java, WASM
- **Cross-validated** — identical test vectors across all implementations
- **Research-grade** — novel mathematical foundation

!!! warning "Not for production"
    NovoCipher has not been peer-reviewed. Do not use for real security.

## Architecture

```text
Plaintext (128 bits)
    |
    v
+-----------------------------+
|  Round t (x16 or x20)       |
|                             |
|  1. QSub  (quasigroup sub.) | <-- CA selects quasigroup per byte
|  2. ShiftRows               |
|  3. MixColumns (MDS)        |
|  4. KeyAdd (XOR round key)  |
|  5. CA evolves for next     |
+-----------------------------+
    |
    v
Ciphertext (128 bits)
```

Get started with the [Installation Guide](installation.md).
