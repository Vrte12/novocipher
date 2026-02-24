//! GF(2^8) arithmetic with irreducible polynomial x^8+x^4+x^3+x+1.

use crate::constants::GF_POLY;

/// Slow GF(2^8) multiplication (used to build table).
fn gf_mul_slow(mut a: u8, mut b: u8) -> u8 {
    let mut result: u8 = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            result ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= GF_POLY;
        }
        b >>= 1;
    }
    result
}

/// Precomputed 256×256 GF(2^8) multiplication table.
pub struct Gf256Table {
    table: [[u8; 256]; 256],
}

impl Gf256Table {
    /// Build the multiplication table.
    pub fn new() -> Self {
        let mut table = [[0u8; 256]; 256];
        for a in 0..256 {
            for b in 0..256 {
                table[a][b] = gf_mul_slow(a as u8, b as u8);
            }
        }
        Gf256Table { table }
    }

    /// Fast multiply via table lookup.
    #[inline(always)]
    pub fn mul(&self, a: u8, b: u8) -> u8 {
        self.table[a as usize][b as usize]
    }

    /// Multiplicative inverse via Fermat's little theorem: a^254.
    pub fn inv(&self, a: u8) -> u8 {
        if a == 0 {
            return 0;
        }
        let mut result: u8 = 1;
        let mut base = a;
        let mut exp: u32 = 254;
        while exp > 0 {
            if exp & 1 != 0 {
                result = self.mul(result, base);
            }
            base = self.mul(base, base);
            exp >>= 1;
        }
        result
    }
}

impl Default for Gf256Table {
    fn default() -> Self {
        Self::new()
    }
}

// Global GF table — initialized lazily
use std::sync::LazyLock;
pub static GF: LazyLock<Gf256Table> = LazyLock::new(Gf256Table::new);

/// Convenience: multiply using global table.
#[inline(always)]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    GF.mul(a, b)
}

/// Convenience: inverse using global table.
pub fn gf_inv(a: u8) -> u8 {
    GF.inv(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gf_mul_identity() {
        assert_eq!(gf_mul(1, 0x53), 0x53);
        assert_eq!(gf_mul(0x53, 1), 0x53);
    }

    #[test]
    fn test_gf_mul_zero() {
        assert_eq!(gf_mul(0, 0x53), 0);
        assert_eq!(gf_mul(0x53, 0), 0);
    }

    #[test]
    fn test_gf_inv() {
        for a in 1..=255u8 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "inv({}) failed", a);
        }
    }

    #[test]
    fn test_gf_inv_zero() {
        assert_eq!(gf_inv(0), 0);
    }
}
