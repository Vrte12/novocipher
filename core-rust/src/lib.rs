//! NovoCipher — A novel block cipher based on quasigroup operations
//! with CA-driven dynamic palette switching.
//!
//! # Quick Start
//! ```
//! use novocipher::{expand_key, encrypt_block, decrypt_block};
//!
//! let key = [0u8; 16];
//! let ek = expand_key(&key).unwrap();
//! let plaintext = [0u8; 16];
//! let ciphertext = encrypt_block(&ek, &plaintext);
//! let recovered = decrypt_block(&ek, &ciphertext);
//! assert_eq!(plaintext, recovered);
//! ```

pub mod constants;
pub mod gf256;
pub mod sha256;
pub mod core;
pub mod key_schedule;
pub mod encrypt;
pub mod decrypt;
pub mod modes;
pub mod error;

// Re-exports
pub use key_schedule::{ExpandedKey, expand_key};
pub use encrypt::encrypt_block;
pub use decrypt::decrypt_block;
pub use modes::{ctr_encrypt, ctr_decrypt};
pub use error::NovoCipherError;
