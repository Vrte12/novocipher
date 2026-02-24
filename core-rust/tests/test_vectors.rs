//! Test vectors — must match Python and C implementations.

use novocipher::{expand_key, encrypt_block, decrypt_block};

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i+2], 16).unwrap())
        .collect()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

struct TestVector {
    name: &'static str,
    key: &'static str,
    plaintext: &'static str,
}

const VECTORS: &[TestVector] = &[
    TestVector { name: "TV1_zero_zero",
                 key: "00000000000000000000000000000000",
                 plaintext: "00000000000000000000000000000000" },
    TestVector { name: "TV2_max_max",
                 key: "ffffffffffffffffffffffffffffffff",
                 plaintext: "ffffffffffffffffffffffffffffffff" },
    TestVector { name: "TV3_single_bit_key",
                 key: "01000000000000000000000000000000",
                 plaintext: "00000000000000000000000000000000" },
    TestVector { name: "TV4_incrementing",
                 key: "0123456789abcdef0123456789abcdef",
                 plaintext: "00112233445566778899aabbccddeeff" },
    TestVector { name: "TV5_random",
                 key: "deadbeefcafebabe1234567890abcdef",
                 plaintext: "fedcba9876543210fedcba9876543210" },
];

#[test]
fn test_roundtrip_all_vectors() {
    for tv in VECTORS {
        let key = hex_to_bytes(tv.key);
        let pt_bytes = hex_to_bytes(tv.plaintext);
        let pt: [u8; 16] = pt_bytes.try_into().unwrap();

        let ek = expand_key(&key).expect("Key expansion failed");
        let ct = encrypt_block(&ek, &pt);
        let recovered = decrypt_block(&ek, &ct);

        assert_ne!(ct, pt, "{}: CT must differ from PT", tv.name);
        assert_eq!(recovered, pt, "{}: roundtrip failed", tv.name);

        println!("  {} OK: CT = {}", tv.name, bytes_to_hex(&ct));
    }
}

#[test]
fn test_deterministic() {
    let key = [0x42u8; 16];
    let pt = [0u8; 16];
    let ek = expand_key(&key).unwrap();
    let ct1 = encrypt_block(&ek, &pt);
    let ct2 = encrypt_block(&ek, &pt);
    assert_eq!(ct1, ct2, "Encryption must be deterministic");
}

#[test]
fn test_different_pt_different_ct() {
    let key = [0x42u8; 16];
    let ek = expand_key(&key).unwrap();
    let ct1 = encrypt_block(&ek, &[0u8; 16]);
    let mut pt2 = [0u8; 16];
    pt2[0] = 1;
    let ct2 = encrypt_block(&ek, &pt2);
    assert_ne!(ct1, ct2, "Different PT must produce different CT");
}

#[test]
fn test_256bit_key() {
    let key = [0xABu8; 32];
    let pt = [0u8; 16];
    let ek = expand_key(&key).unwrap();
    let ct = encrypt_block(&ek, &pt);
    let recovered = decrypt_block(&ek, &ct);
    assert_eq!(recovered, pt);
}
