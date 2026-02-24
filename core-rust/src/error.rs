//! Error types for NovoCipher.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NovoCipherError {
    InvalidKeyLength(usize),
    InvalidBlockSize(usize),
    InvalidNonceLength(usize),
    CtrOverflow,
}

impl fmt::Display for NovoCipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength(len) =>
                write!(f, "Invalid key length: {} (expected 16 or 32)", len),
            Self::InvalidBlockSize(len) =>
                write!(f, "Invalid block size: {} (expected 16)", len),
            Self::InvalidNonceLength(len) =>
                write!(f, "Invalid nonce length: {} (expected 12)", len),
            Self::CtrOverflow =>
                write!(f, "CTR counter overflow"),
        }
    }
}

impl std::error::Error for NovoCipherError {}
