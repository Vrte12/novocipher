//! NovoCipher Rust Example: encrypt/decrypt a message.
//!
//! Run: cd core-rust && cargo run --example file_encryption

use novocipher::{expand_key, encrypt_block, decrypt_block};

fn main() {
    println!("NovoCipher Rust Example");
    println!("======================\n");

    let key = [0u8; 16]; // zero key for demo
    let pt = *b"Hello NovoCipher";

    println!("  Key: {}", hex::encode(key));
    println!("  PT:  {}", hex::encode(pt));

    let ek = expand_key(&key);

    let ct = encrypt_block(&ek, &pt);
    println!("  CT:  {}", hex::encode(ct));

    let dec = decrypt_block(&ek, &ct);
    println!("  Dec: {}", hex::encode(dec));

    assert_eq!(pt, dec);
    println!("\n  Roundtrip: OK!");
}
