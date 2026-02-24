# Installation

## Python (reference)
```bash
cd reference
pip install -e ".[dev]"
```

## C
```bash
cd core-c
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build .
```

## Rust
```bash
cd core-rust
cargo build --release
```

## Go
```bash
cd bindings/go
go build ./...
```

## Java
```bash
cd bindings/java
mvn compile
```

## WASM
```bash
cd bindings/wasm
wasm-pack build --target web
```
