//! WASM tests — run with: wasm-pack test --node

use wasm_bindgen_test::*;

// wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen_test]
fn test_roundtrip() {
    let cipher = novocipher_wasm::NovoCipher::new(&[0u8; 16]).unwrap();
    let pt = vec![0u8; 16];
    let ct = cipher.encrypt_block(&pt).unwrap();
    assert_ne!(ct, pt);
    let recovered = cipher.decrypt_block(&ct).unwrap();
    assert_eq!(recovered, pt);
}

#[wasm_bindgen_test]
fn test_ctr() {
    let cipher = novocipher_wasm::NovoCipher::new(&[0x42u8; 16]).unwrap();
    let nonce = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let msg = b"Hello WASM!".to_vec();
    let ct = cipher.ctr_encrypt(&msg, &nonce).unwrap();
    let recovered = cipher.ctr_decrypt(&ct).unwrap();
    assert_eq!(recovered, msg);
}
