//! PKCS#7 padding.

use crate::constants::BLOCK_SIZE;

pub fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad_len = BLOCK_SIZE - (data.len() % BLOCK_SIZE);
    let mut result = Vec::with_capacity(data.len() + pad_len);
    result.extend_from_slice(data);
    result.extend(std::iter::repeat(pad_len as u8).take(pad_len));
    result
}

pub fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if data.is_empty() || data.len() % BLOCK_SIZE != 0 {
        return Err("Invalid data length");
    }
    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > BLOCK_SIZE || pad_len > data.len() {
        return Err("Invalid padding value");
    }
    for &b in &data[data.len() - pad_len..] {
        if b != pad_len as u8 {
            return Err("Invalid padding");
        }
    }
    Ok(data[..data.len() - pad_len].to_vec())
}
