//! Block decryption.

use crate::constants::*;
use crate::gf256::{gf_mul, gf_inv};
use crate::core::ca_step;
use crate::key_schedule::ExpandedKey;

// Inverse MDS computed lazily
use std::sync::LazyLock;

fn compute_inv_mds() -> [[u8; 4]; 4] {
    let mut aug = [[0u8; 8]; 4];
    for i in 0..4 {
        for j in 0..4 { aug[i][j] = MDS_MATRIX[i][j]; }
        aug[i][4 + i] = 1;
    }

    for col in 0..4 {
        let mut pivot = col;
        while pivot < 4 && aug[pivot][col] == 0 { pivot += 1; }
        if pivot != col { aug.swap(col, pivot); }

        let inv = gf_inv(aug[col][col]);
        for j in 0..8 { aug[col][j] = gf_mul(aug[col][j], inv); }

        for row in 0..4 {
            if row == col { continue; }
            let factor = aug[row][col];
            if factor == 0 { continue; }
            for j in 0..8 {
                aug[row][j] ^= gf_mul(factor, aug[col][j]);
            }
        }
    }

    let mut result = [[0u8; 4]; 4];
    for i in 0..4 {
        for j in 0..4 { result[i][j] = aug[i][4+j]; }
    }
    result
}

static INV_MDS: LazyLock<[[u8; 4]; 4]> = LazyLock::new(compute_inv_mds);

fn qsub_inv(state: &mut [u8; 16], ek: &ExpandedKey,
            ca: &[u8; CA_CELLS], rc: u8) {
    for i in (1..BLOCK_SIZE).rev() {
        let qg = ca[i] as usize;
        state[i] = ek.palette[qg].div(state[i-1], state[i]);
    }
    let qg = ca[0] as usize;
    state[0] = ek.palette[qg].div(rc, state[0]);
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    // Row 1: right by 1
    let tmp = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = tmp;
    // Row 2: right by 2
    s.swap(2, 10); s.swap(6, 14);
    // Row 3: right by 3 (= left by 1)
    let tmp = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = tmp;
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    let inv_mds = &*INV_MDS;
    for col in 0..4 {
        let base = 4 * col;
        let a = [s[base], s[base+1], s[base+2], s[base+3]];
        for row in 0..4 {
            s[base + row] = gf_mul(inv_mds[row][0], a[0])
                          ^ gf_mul(inv_mds[row][1], a[1])
                          ^ gf_mul(inv_mds[row][2], a[2])
                          ^ gf_mul(inv_mds[row][3], a[3]);
        }
    }
}

fn key_add(state: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 { state[i] ^= rk[i]; }
}

/// Decrypt a single 128-bit block.
pub fn decrypt_block(ek: &ExpandedKey, ciphertext: &[u8; 16]) -> [u8; 16] {
    let r = ek.num_rounds;

    // Precompute CA states
    let mut ca_states: Vec<[u8; CA_CELLS]> = Vec::with_capacity(r);
    let mut ca = ek.ca_init;
    ca_states.push(ca);
    for t in 0..(r - 1) {
        ca_step(&mut ca, ek.round_keys[t][0] & 0x07);
        ca_states.push(ca);
    }

    let mut state = *ciphertext;

    // Undo post-whitening
    key_add(&mut state, &ek.round_keys[r]);

    // Undo final round
    key_add(&mut state, &ek.round_keys[r - 1]);
    qsub_inv(&mut state, ek, &ca_states[r - 1], ek.round_constants[r - 1]);

    // Undo rounds R-2 down to 0
    for t in (0..=(r - 2)).rev() {
        key_add(&mut state, &ek.round_keys[t]);
        inv_mix_columns(&mut state);
        inv_shift_rows(&mut state);
        qsub_inv(&mut state, ek, &ca_states[t], ek.round_constants[t]);
    }

    state
}
