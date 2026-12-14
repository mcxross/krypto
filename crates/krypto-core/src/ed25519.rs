// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Ed25519 signing and strict ZIP-215 verification via `ed25519-consensus`.

use ed25519_consensus::{batch, Signature, SigningKey, VerificationKey, VerificationKeyBytes};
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

/// Verifies a batch of Ed25519 signatures using strict ZIP-215 randomized batch verification.
pub fn verify_batch(
    public_keys: &[Vec<u8>],
    messages: &[Vec<u8>],
    signatures: &[Vec<u8>],
) -> KryptoResult<bool> {
    if public_keys.is_empty()
        || public_keys.len() != messages.len()
        || public_keys.len() != signatures.len()
    {
        return Err(KryptoError::InvalidInput);
    }

    let mut verifier = batch::Verifier::new();
    for i in 0..public_keys.len() {
        ensure_len(public_keys[i].len(), ED25519_PUBLIC_KEY_LENGTH)?;
        ensure_len(signatures[i].len(), ED25519_SIGNATURE_LENGTH)?;
        let vk = VerificationKeyBytes::try_from(public_keys[i].as_slice())
            .map_err(|_| KryptoError::InvalidInput)?;
        let sig = Signature::try_from(signatures[i].as_slice())
            .map_err(|_| KryptoError::InvalidSignature)?;
        verifier.queue((vk, sig, messages[i].as_slice()));
    }
    Ok(verifier.verify(OsRng).is_ok())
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

        let kp2 = generate_keypair();
        let sig2 = sign(kp2.private_key, b"msg2").unwrap();
        assert!(verify_batch(
            &[kp.public_key.clone(), kp2.public_key.clone()],
            &[message.clone(), b"msg2".to_vec()],
            &[sig.clone(), sig2],
        )
        .unwrap());
        assert!(!verify_batch(
            &[kp.public_key, kp2.public_key],
            &[message, b"tampered".to_vec()],
            &[sig.clone(), sig],
        )
        .unwrap());
        assert!(verify_batch(&[], &[], &[]).is_err());
    }
}
