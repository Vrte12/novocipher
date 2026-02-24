# Rust API

See `core-rust/src/lib.rs` and run `cargo doc --open`.

```rust
use novocipher::{expand_key, encrypt_block, decrypt_block};

let key = [0u8; 16];
let ek = expand_key(&key);
let ct = encrypt_block(&ek, &[0u8; 16]);
let pt = decrypt_block(&ek, &ct);
```
