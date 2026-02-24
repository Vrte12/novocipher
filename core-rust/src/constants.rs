//! Algorithm constants.

pub const BLOCK_SIZE: usize = 16;
pub const PALETTE_SIZE: usize = 8;
pub const QG_ORDER: usize = 256;
pub const ROUNDS_128: usize = 16;
pub const ROUNDS_256: usize = 20;
pub const MAX_ROUNDS: usize = 20;
pub const SHUFFLE_STEPS: usize = 10_000;
pub const CA_CELLS: usize = 16;
pub const CA_STATES: u8 = 8;
pub const NONCE_SIZE: usize = 12;

pub const CA_COEFF_L: u16 = 5;
pub const CA_COEFF_C: u16 = 3;
pub const CA_COEFF_R: u16 = 7;

pub const GF_POLY: u8 = 0x1B; // Low byte of 0x11B

pub const MDS_MATRIX: [[u8; 4]; 4] = [
    [2, 3, 1, 7],
    [7, 2, 3, 1],
    [1, 7, 2, 3],
    [3, 1, 7, 2],
];
