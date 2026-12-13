// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! AES-256-GCM helpers for Sui Seal.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use krypto_error::{ensure_len, KryptoError, KryptoResult};

pub const SEAL_AES_KEY_LENGTH: usize = 32;
pub const SEAL_AES_NONCE_LENGTH: usize = 12;

pub fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], data: &[u8], aad: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(key.len(), SEAL_AES_KEY_LENGTH)?;
    ensure_len(nonce.len(), SEAL_AES_NONCE_LENGTH)?;

    let key_ga = aes_gcm::Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(key_ga);
    let nonce_ga = Nonce::from_slice(nonce);

    cipher
        .encrypt(nonce_ga, Payload { msg: data, aad })
        .map_err(|_| KryptoError::General("Encryption failed".to_string()))
}

pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> KryptoResult<Vec<u8>> {
    ensure_len(key.len(), SEAL_AES_KEY_LENGTH)?;
    ensure_len(nonce.len(), SEAL_AES_NONCE_LENGTH)?;

    let key_ga = aes_gcm::Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(key_ga);
    let nonce_ga = Nonce::from_slice(nonce);

    cipher
        .decrypt(
            nonce_ga,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| KryptoError::General("Decryption failed".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip_and_aad_check() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"seal-aad";
        let pt = b"secret payload";

        let ct = aes_gcm_encrypt(&key, &nonce, pt, aad).unwrap();
        assert_eq!(aes_gcm_decrypt(&key, &nonce, &ct, aad).unwrap(), pt);
        assert!(aes_gcm_decrypt(&key, &nonce, &ct, b"wrong-aad").is_err());
    }
}
