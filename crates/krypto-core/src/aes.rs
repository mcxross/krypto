// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! AES-256-GCM authenticated encryption primitives.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use krypto_error::{ensure_len, KryptoError, KryptoResult};

pub const AES_256_GCM_KEY_LENGTH: usize = 32;
pub const AES_256_GCM_NONCE_LENGTH: usize = 12;

pub fn aes_256_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> KryptoResult<Vec<u8>> {
    ensure_len(key.len(), AES_256_GCM_KEY_LENGTH)?;
    ensure_len(nonce.len(), AES_256_GCM_NONCE_LENGTH)?;

    let key_ga = aes_gcm::Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(key_ga);
    let nonce_ga = Nonce::from_slice(nonce);

    cipher
        .encrypt(
            nonce_ga,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KryptoError::General("Encryption failed".to_string()))
}

pub fn aes_256_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> KryptoResult<Vec<u8>> {
    ensure_len(key.len(), AES_256_GCM_KEY_LENGTH)?;
    ensure_len(nonce.len(), AES_256_GCM_NONCE_LENGTH)?;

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
    fn aes_256_gcm_roundtrip_and_aad_check() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"krypto-aad";
        let pt = b"secret payload";

        let ct = aes_256_gcm_encrypt(&key, &nonce, pt, aad).unwrap();
        assert_eq!(aes_256_gcm_decrypt(&key, &nonce, &ct, aad).unwrap(), pt);
        assert!(aes_256_gcm_decrypt(&key, &nonce, &ct, b"wrong-aad").is_err());
        assert!(aes_256_gcm_encrypt(&[0u8; 16], &nonce, pt, aad).is_err());
        assert!(aes_256_gcm_encrypt(&key, &[0u8; 8], pt, aad).is_err());
    }
}
