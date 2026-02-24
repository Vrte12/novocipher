//! Block cipher modes of operation.

use crate::constants::*;
use crate::encrypt::encrypt_block;
use crate::key_schedule::ExpandedKey;
use crate::error::NovoCipherError;

/// CTR mode encrypt/decrypt (symmetric operation).
pub fn ctr_process(
    ek: &ExpandedKey,
    nonce: &[u8; NONCE_SIZE],
    data: &[u8],
) -> Result<Vec<u8>, NovoCipherError> {
    let mut result = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;

    for chunk in data.chunks(BLOCK_SIZE) {
        let mut counter_block = [0u8; BLOCK_SIZE];
        counter_block[..NONCE_SIZE].copy_from_slice(nonce);
        counter_block[12..16].copy_from_slice(&counter.to_be_bytes());

        let keystream = encrypt_block(ek, &counter_block);

        for (i, &byte) in chunk.iter().enumerate() {
            result.push(byte ^ keystream[i]);
        }

        counter = counter.checked_add(1)
            .ok_or(NovoCipherError::CtrOverflow)?;
    }

    Ok(result)
}

/// CTR encrypt: prepends random nonce.
pub fn ctr_encrypt(
    ek: &ExpandedKey,
    plaintext: &[u8],
    nonce: &[u8; NONCE_SIZE],
) -> Result<Vec<u8>, NovoCipherError> {
    let encrypted = ctr_process(ek, nonce, plaintext)?;
    let mut result = Vec::with_capacity(NONCE_SIZE + encrypted.len());
    result.extend_from_slice(nonce);
    result.extend_from_slice(&encrypted);
    Ok(result)
}

/// CTR decrypt: extracts nonce from first 12 bytes.
pub fn ctr_decrypt(
    ek: &ExpandedKey,
    ciphertext: &[u8],
) -> Result<Vec<u8>, NovoCipherError> {
    if ciphertext.len() < NONCE_SIZE {
        return Err(NovoCipherError::InvalidNonceLength(ciphertext.len()));
    }
    let nonce: [u8; NONCE_SIZE] = ciphertext[..NONCE_SIZE].try_into().unwrap();
    let data = &ciphertext[NONCE_SIZE..];
    ctr_process(ek, &nonce, data)
}
