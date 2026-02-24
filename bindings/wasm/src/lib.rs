//! NovoCipher WebAssembly bindings.
//!
//! Provides encrypt/decrypt functionality in the browser.

use wasm_bindgen::prelude::*;
use novocipher::{expand_key as nc_expand_key, encrypt_block as nc_encrypt,
                 decrypt_block as nc_decrypt};
use novocipher::modes::ctr_process;
use novocipher::key_schedule::ExpandedKey;
use novocipher::constants::NONCE_SIZE;

/// NovoCipher instance holding an expanded key.
#[wasm_bindgen]
pub struct NovoCipher {
    ek: ExpandedKey,
}

#[wasm_bindgen]
impl NovoCipher {
    /// Create a new NovoCipher instance with the given key.
    /// Key must be 16 bytes (128-bit) or 32 bytes (256-bit).
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<NovoCipher, JsValue> {
        let ek = nc_expand_key(key)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(NovoCipher { ek })
    }

    /// Encrypt a 16-byte block. Returns 16-byte ciphertext.
    #[wasm_bindgen(js_name = encryptBlock)]
    pub fn encrypt_block(&self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        if plaintext.len() != 16 {
            return Err(JsValue::from_str("Plaintext must be 16 bytes"));
        }
        let pt: [u8; 16] = plaintext.try_into().unwrap();
        let ct = nc_encrypt(&self.ek, &pt);
        Ok(ct.to_vec())
    }

    /// Decrypt a 16-byte block. Returns 16-byte plaintext.
    #[wasm_bindgen(js_name = decryptBlock)]
    pub fn decrypt_block(&self, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
        if ciphertext.len() != 16 {
            return Err(JsValue::from_str("Ciphertext must be 16 bytes"));
        }
        let ct: [u8; 16] = ciphertext.try_into().unwrap();
        let pt = nc_decrypt(&self.ek, &ct);
        Ok(pt.to_vec())
    }

    /// CTR mode encrypt. Nonce must be 12 bytes.
    /// Returns nonce(12) || ciphertext.
    #[wasm_bindgen(js_name = ctrEncrypt)]
    pub fn ctr_encrypt(&self, plaintext: &[u8], nonce: &[u8])
        -> Result<Vec<u8>, JsValue>
    {
        if nonce.len() != NONCE_SIZE {
            return Err(JsValue::from_str("Nonce must be 12 bytes"));
        }
        let n: [u8; NONCE_SIZE] = nonce.try_into().unwrap();
        let encrypted = ctr_process(&self.ek, &n, plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

        let mut result = Vec::with_capacity(NONCE_SIZE + encrypted.len());
        result.extend_from_slice(&n);
        result.extend_from_slice(&encrypted);
        Ok(result)
    }

    /// CTR mode decrypt. First 12 bytes are nonce.
    #[wasm_bindgen(js_name = ctrDecrypt)]
    pub fn ctr_decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
        if ciphertext.len() < NONCE_SIZE {
            return Err(JsValue::from_str("Ciphertext too short"));
        }
        let n: [u8; NONCE_SIZE] = ciphertext[..NONCE_SIZE].try_into().unwrap();
        let data = &ciphertext[NONCE_SIZE..];
        ctr_process(&self.ek, &n, data)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Get version string.
    pub fn version(&self) -> String {
        "0.1.0".to_string()
    }
}
