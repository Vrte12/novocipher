//! Block encryption.

use crate::constants::*;
use crate::gf256::gf_mul;
use crate::core::ca_step;
use crate::key_schedule::ExpandedKey;

fn qsub(state: &mut [u8; BLOCK_SIZE], ek: &ExpandedKey,
        ca: &[u8; CA_CELLS], rc: u8) {
    let mut prev = rc;
    for i in 0..BLOCK_SIZE {
        let qg = ca[i] as usize;
        state[i] = ek.palette[qg].mul(prev, state[i]);
        prev = state[i];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    // Row 1: left by 1
    let tmp = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = tmp;
    // Row 2: left by 2
    s.swap(2, 10); s.swap(6, 14);
    // Row 3: left by 3 (= right by 1)
    let tmp = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = tmp;
}

fn mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let base = 4 * col;
        let a = [s[base], s[base+1], s[base+2], s[base+3]];
        for row in 0..4 {
            s[base + row] = gf_mul(MDS_MATRIX[row][0], a[0])
                          ^ gf_mul(MDS_MATRIX[row][1], a[1])
                          ^ gf_mul(MDS_MATRIX[row][2], a[2])
                          ^ gf_mul(MDS_MATRIX[row][3], a[3]);
        }
    }
}

fn key_add(state: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 { state[i] ^= rk[i]; }
}

/// Encrypt a single 128-bit block.
pub fn encrypt_block(ek: &ExpandedKey, plaintext: &[u8; 16]) -> [u8; 16] {
    let mut state = *plaintext;
    let mut ca = ek.ca_init;
    let r = ek.num_rounds;

    // Rounds 0 to R-2
    for t in 0..(r - 1) {
        qsub(&mut state, ek, &ca, ek.round_constants[t]);
        shift_rows(&mut state);
        mix_columns(&mut state);
        key_add(&mut state, &ek.round_keys[t]);
        ca_step(&mut ca, ek.round_keys[t][0] & 0x07);
    }

    // Final round (no mix)
    qsub(&mut state, ek, &ca, ek.round_constants[r - 1]);
    key_add(&mut state, &ek.round_keys[r - 1]);

    // Post-whitening
    key_add(&mut state, &ek.round_keys[r]);

    state
}
