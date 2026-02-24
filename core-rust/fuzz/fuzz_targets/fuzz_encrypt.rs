#![no_main]
use libfuzzer_sys::fuzz_target;
use novocipher::{expand_key, encrypt_block};

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 { return; }

    let mut key = [0u8; 16];
    let mut pt = [0u8; 16];
    key.copy_from_slice(&data[0..16]);
    pt.copy_from_slice(&data[16..32]);

    let ek = expand_key(&key);
    // Must not panic
    let _ct = encrypt_block(&ek, &pt);
});
