//! Core primitives: PRNG, Latin Square, Cellular Automaton.

use crate::constants::*;
use crate::sha256::sha256;

/// Deterministic PRNG based on SHA-256 counter mode.
pub struct Prng {
    seed: [u8; 32],
    counter: u64,
    buffer: [u8; 32],
    pos: usize,
}

impl Prng {
    pub fn new(seed: &[u8]) -> Self {
        Prng {
            seed: sha256(seed),
            counter: 0,
            buffer: [0u8; 32],
            pos: 32, // Force refill on first use
        }
    }

    fn refill(&mut self) {
        let mut input = [0u8; 40];
        input[..32].copy_from_slice(&self.seed);
        input[32..40].copy_from_slice(&self.counter.to_le_bytes());
        self.buffer = sha256(&input);
        self.counter += 1;
        self.pos = 0;
    }

    pub fn next_byte(&mut self) -> u8 {
        if self.pos >= 32 {
            self.refill();
        }
        let val = self.buffer[self.pos];
        self.pos += 1;
        val
    }

    /// Uniform random integer in [0, upper) via rejection sampling.
    pub fn next_int(&mut self, upper: usize) -> usize {
        if upper <= 1 { return 0; }
        let bits_needed = (upper - 1).ilog2() as usize + 1;
        let byte_count = (bits_needed + 7) / 8;
        let mask = (1usize << bits_needed) - 1;
        loop {
            let mut val: usize = 0;
            for _ in 0..byte_count {
                val = (val << 8) | self.next_byte() as usize;
            }
            val &= mask;
            if val < upper {
                return val;
            }
        }
    }
}

/// Latin Square of order 256 — quasigroup Cayley table.
pub struct LatinSquare {
    pub mul_table: Box<[[u8; QG_ORDER]; QG_ORDER]>,
    pub div_table: Box<[[u8; QG_ORDER]; QG_ORDER]>,
}

impl LatinSquare {
    /// Create from multiplication table, computing division table.
    pub fn from_mul_table(mul: Box<[[u8; QG_ORDER]; QG_ORDER]>) -> Self {
        let mut div = Box::new([[0u8; QG_ORDER]; QG_ORDER]);
        for a in 0..QG_ORDER {
            for c in 0..QG_ORDER {
                let b = mul[a][c] as usize;
                div[a][b] = c as u8;
            }
        }
        LatinSquare { mul_table: mul, div_table: div }
    }

    #[inline(always)]
    pub fn mul(&self, a: u8, b: u8) -> u8 {
        self.mul_table[a as usize][b as usize]
    }

    #[inline(always)]
    pub fn div(&self, a: u8, b: u8) -> u8 {
        self.div_table[a as usize][b as usize]
    }

    /// Verify this is a valid Latin square.
    pub fn verify(&self) -> bool {
        for a in 0..QG_ORDER {
            let mut row_seen = [false; QG_ORDER];
            let mut col_seen = [false; QG_ORDER];
            for b in 0..QG_ORDER {
                let rv = self.mul_table[a][b] as usize;
                let cv = self.mul_table[b][a] as usize;
                if row_seen[rv] || col_seen[cv] { return false; }
                row_seen[rv] = true;
                col_seen[cv] = true;
            }
        }
        true
    }
}

/// Generate a pseudo-random Latin Square via row/col swaps + relabeling.
pub fn generate_latin_square(prng: &mut Prng) -> LatinSquare {
    let mut table = Box::new([[0u8; QG_ORDER]; QG_ORDER]);

    // Initialize cyclic: T[a][b] = (a + b) mod 256
    for a in 0..QG_ORDER {
        for b in 0..QG_ORDER {
            table[a][b] = ((a + b) % QG_ORDER) as u8;
        }
    }

    // Shuffle
    for _ in 0..SHUFFLE_STEPS {
        let op = prng.next_int(3);
        match op {
            0 => {
                // Swap two rows
                let r1 = prng.next_int(QG_ORDER);
                let r2 = prng.next_int(QG_ORDER);
                if r1 != r2 {
                    // Swap rows in-place
                    let (left, right) = if r1 < r2 {
                        let (l, r) = table.split_at_mut(r2);
                        (&mut l[r1], &mut r[0])
                    } else {
                        let (l, r) = table.split_at_mut(r1);
                        (&mut r[0], &mut l[r2])
                    };
                    std::mem::swap(left, right);
                }
            }
            1 => {
                // Swap two columns
                let c1 = prng.next_int(QG_ORDER);
                let c2 = prng.next_int(QG_ORDER);
                if c1 != c2 {
                    for row in table.iter_mut() {
                        row.swap(c1, c2);
                    }
                }
            }
            _ => {
                // Relabel two symbols
                let s1 = prng.next_int(QG_ORDER) as u8;
                let s2 = prng.next_int(QG_ORDER) as u8;
                if s1 != s2 {
                    for row in table.iter_mut() {
                        for val in row.iter_mut() {
                            if *val == s1 { *val = s2; }
                            else if *val == s2 { *val = s1; }
                        }
                    }
                }
            }
        }
    }

    LatinSquare::from_mul_table(table)
}

/// One step of cellular automaton evolution.
pub fn ca_step(state: &mut [u8; CA_CELLS], rc: u8) {
    let mut new_state = [0u8; CA_CELLS];
    for i in 0..CA_CELLS {
        let left = state[(i + CA_CELLS - 1) % CA_CELLS] as u16;
        let center = state[i] as u16;
        let right = state[(i + 1) % CA_CELLS] as u16;
        new_state[i] = ((left * CA_COEFF_L + center * CA_COEFF_C
                         + right * CA_COEFF_R + rc as u16)
                        % CA_STATES as u16) as u8;
    }
    *state = new_state;
}
