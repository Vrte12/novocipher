//! Property-based tests (manual, without proptest dependency).

use novocipher::{expand_key, encrypt_block, decrypt_block};
use novocipher::modes::{ctr_encrypt, ctr_decrypt};
use novocipher::constants::NONCE_SIZE;

#[test]
fn test_random_roundtrips() {
    // Use a simple LCG for test randomness
    let mut rng_state: u64 = 0xDEADBEEFCAFEBABE;
    let mut next = || -> u8 {
        rng_state = rng_state.wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (rng_state >> 33) as u8
    };

    for _ in 0..20 {
        let key: Vec<u8> = (0..16).map(|_| next()).collect();
        let pt: [u8; 16] = std::array::from_fn(|_| next());

        let ek = expand_key(&key).unwrap();
        let ct = encrypt_block(&ek, &pt);
        let recovered = decrypt_block(&ek, &ct);
        assert_eq!(recovered, pt);
    }
}

#[test]
fn test_ctr_roundtrip() {
    let key = [0x42u8; 16];
    let ek = expand_key(&key).unwrap();
    let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    for len in [0, 1, 15, 16, 17, 31, 32, 100] {
        let pt: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
        let ct = ctr_encrypt(&ek, &pt, &nonce).unwrap();
        let recovered = ctr_decrypt(&ek, &ct).unwrap();
        assert_eq!(recovered, pt, "CTR failed for len={}", len);
    }
}

#[test]
fn test_avalanche() {
    let key = [0x42u8; 16];
    let ek = expand_key(&key).unwrap();

    let pt1 = [0u8; 16];
    let mut pt2 = [0u8; 16];
    pt2[0] = 1;

    let ct1 = encrypt_block(&ek, &pt1);
    let ct2 = encrypt_block(&ek, &pt2);

    let diff: u32 = ct1.iter().zip(ct2.iter())
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();

    let ratio = diff as f64 / 128.0;
    println!("  Avalanche: {}/128 bits ({:.1}%)", diff, ratio * 100.0);
    assert!(ratio >= 0.35 && ratio <= 0.65,
            "Avalanche ratio {} out of range", ratio);
}

#[test]
fn test_quasigroup_validity() {
    let key = [0u8; 16];
    let ek = expand_key(&key).unwrap();
    for (i, ls) in ek.palette.iter().enumerate() {
        assert!(ls.verify(), "Quasigroup {} is not a valid Latin square", i);
    }
}
