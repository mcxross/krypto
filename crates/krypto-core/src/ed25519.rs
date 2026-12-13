// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Ed25519 signing and strict ZIP-215 verification via `ed25519-consensus`.

use ed25519_consensus::{Signature, SigningKey, VerificationKey};
use krypto_error::{ensure_len, KryptoError, KryptoResult};
use rand::rngs::OsRng;
use zeroize::Zeroize;

use crate::KeyPairBytes;

pub const ED25519_PRIVATE_KEY_LENGTH: usize = 32;
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
pub const ED25519_SIGNATURE_LENGTH: usize = 64;

/// Generates a fresh Ed25519 keypair from the OS CSPRNG.
pub fn generate_keypair() -> KeyPairBytes {
    let signing_key = SigningKey::new(OsRng);
    let verification_key = signing_key.verification_key();
    let mut secret_bytes = signing_key.to_bytes();
    let result = KeyPairBytes {
        public_key: verification_key.to_bytes().to_vec(),
        private_key: secret_bytes.to_vec(),
    };
    secret_bytes.zeroize();
    result
}

/// Derives the 32-byte Ed25519 public key from a 32-byte private key seed.
pub fn public_key_from_private(mut private_key: Vec<u8>) -> KryptoResult<Vec<u8>> {
    ensure_len(private_key.len(), ED25519_PRIVATE_KEY_LENGTH)?;
    let mut seed = [0u8; ED25519_PRIVATE_KEY_LENGTH];
    seed.copy_from_slice(&private_key);
    private_key.zeroize();

    let signing_key = SigningKey::from(seed);
    seed.zeroize();
    Ok(signing_key.verification_key().to_bytes().to_vec())
}

/// Signs `message` with a 32-byte Ed25519 private key seed.
pub fn sign(mut private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(private_key.len(), ED25519_PRIVATE_KEY_LENGTH)?;
    let mut seed = [0u8; ED25519_PRIVATE_KEY_LENGTH];
    seed.copy_from_slice(&private_key);
    private_key.zeroize();

    let signing_key = SigningKey::from(seed);
    seed.zeroize();
    let sig = signing_key.sign(message);
    Ok(sig.to_bytes().to_vec())
}

/// Verifies an Ed25519 signature using strict ZIP-215 rules.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    ensure_len(public_key.len(), ED25519_PUBLIC_KEY_LENGTH)?;
    ensure_len(signature.len(), ED25519_SIGNATURE_LENGTH)?;

    let pk = VerificationKey::try_from(public_key).map_err(|_| KryptoError::InvalidInput)?;
    let sig = Signature::try_from(signature).map_err(|_| KryptoError::InvalidSignature)?;
    Ok(pk.verify(&sig, message).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_roundtrip_and_rejection() {
        let message = b"krypto-ed25519".to_vec();
        let kp = generate_keypair();
        assert_eq!(kp.public_key.len(), ED25519_PUBLIC_KEY_LENGTH);
        assert_eq!(kp.private_key.len(), ED25519_PRIVATE_KEY_LENGTH);
        assert_eq!(
            public_key_from_private(kp.private_key.clone()).unwrap(),
            kp.public_key
        );

        let sig = sign(kp.private_key, &message).unwrap();
        assert_eq!(sig.len(), ED25519_SIGNATURE_LENGTH);
        assert!(verify(&kp.public_key, &message, &sig).unwrap());
        assert!(!verify(&kp.public_key, b"other", &sig).unwrap());
    }
}
