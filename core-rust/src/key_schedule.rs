//! Key schedule: expand master key into all round materials.

use crate::constants::*;
use crate::core::{Prng, LatinSquare, generate_latin_square};
use crate::sha256::sha256;
use crate::error::NovoCipherError;

/// All key-derived material needed for encryption/decryption.
pub struct ExpandedKey {
    pub palette: Vec<LatinSquare>,
    pub ca_init: [u8; CA_CELLS],
    pub round_keys: Vec<[u8; BLOCK_SIZE]>,
    pub round_constants: Vec<u8>,
    pub num_rounds: usize,
}

/// Expand master key into round materials.
pub fn expand_key(key: &[u8]) -> Result<ExpandedKey, NovoCipherError> {
    let num_rounds = match key.len() {
        16 => ROUNDS_128,
        32 => ROUNDS_256,
        other => return Err(NovoCipherError::InvalidKeyLength(other)),
    };

    // 1. Generate palette of quasigroups
    let mut palette = Vec::with_capacity(PALETTE_SIZE);
    for i in 0..PALETTE_SIZE {
        let mut seed_input = Vec::with_capacity(key.len() + 15);
        seed_input.extend_from_slice(key);
        seed_input.extend_from_slice(b"NOVOCIPHER_QG_");
        seed_input.push(i as u8);

        let seed_hash = sha256(&seed_input);
        let mut prng = Prng::new(&seed_hash);
        palette.push(generate_latin_square(&mut prng));
    }

    // 2. Generate CA initial state
    let mut ca_input = Vec::with_capacity(key.len() + 18);
    ca_input.extend_from_slice(key);
    ca_input.extend_from_slice(b"NOVOCIPHER_CA_INIT");
    let ca_hash = sha256(&ca_input);
    let mut ca_init = [0u8; CA_CELLS];
    for i in 0..CA_CELLS {
        ca_init[i] = ca_hash[i] % CA_STATES;
    }

    // 3. Generate round keys and constants
    let mut round_keys = Vec::with_capacity(num_rounds + 1);
    let mut round_constants = Vec::with_capacity(num_rounds + 1);

    for t in 0..=num_rounds {
        let mut rk_input = Vec::with_capacity(key.len() + 18);
        rk_input.extend_from_slice(key);
        rk_input.extend_from_slice(b"NOVOCIPHER_RK_");
        rk_input.extend_from_slice(&(t as u32).to_be_bytes());

        let rk_hash = sha256(&rk_input);
        let mut rk = [0u8; BLOCK_SIZE];
        rk.copy_from_slice(&rk_hash[..BLOCK_SIZE]);
        round_keys.push(rk);
        round_constants.push(rk_hash[BLOCK_SIZE]);
    }

    Ok(ExpandedKey {
        palette,
        ca_init,
        round_keys,
        round_constants,
        num_rounds,
    })
}
