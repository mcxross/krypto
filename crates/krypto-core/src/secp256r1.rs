// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust secp256r1 (NIST P-256) ECDSA signing, verification, and public-key recovery via `p256`.

use ecdsa::RecoveryId;
use krypto_error::{ensure_len, KryptoError, KryptoResult};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::scalar::IsHigh;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroize;

use crate::KeyPairBytes;

pub const SECP256R1_PRIVATE_KEY_LENGTH: usize = 32;
pub const SECP256R1_PUBLIC_KEY_LENGTH: usize = 33;
pub const SECP256R1_UNCOMPRESSED_PUBLIC_KEY_LENGTH: usize = 65;
pub const SECP256R1_SIGNATURE_LENGTH: usize = 64;
pub const SECP256R1_RECOVERABLE_SIGNATURE_LENGTH: usize = 65;

fn signing_key_from_bytes(mut private_key: Vec<u8>) -> KryptoResult<SigningKey> {
    ensure_len(private_key.len(), SECP256R1_PRIVATE_KEY_LENGTH)?;
    let key = SigningKey::from_slice(&private_key).map_err(|_| KryptoError::InvalidInput);
    private_key.zeroize();
    key
}

fn sign_digest_recoverable_pair(
    private_key: Vec<u8>,
    digest: &[u8],
) -> KryptoResult<(Signature, RecoveryId)> {
    let sk = signing_key_from_bytes(private_key)?;
    let (mut sig, mut rec_id) = sk
        .sign_prehash_recoverable(digest)
        .map_err(|_| KryptoError::InvalidInput)?;
    if let Some(normalized) = sig.normalize_s() {
        sig = normalized;
        rec_id = RecoveryId::new(!rec_id.is_y_odd(), rec_id.is_x_reduced());
    }
    Ok((sig, rec_id))
}

fn sign_digest(private_key: Vec<u8>, digest: &[u8]) -> KryptoResult<Vec<u8>> {
    let (sig, _) = sign_digest_recoverable_pair(private_key, digest)?;
    Ok(sig.to_bytes().to_vec())
}

fn sign_digest_recoverable(private_key: Vec<u8>, digest: &[u8]) -> KryptoResult<Vec<u8>> {
    let (sig, rec_id) = sign_digest_recoverable_pair(private_key, digest)?;
    let mut out = Vec::with_capacity(SECP256R1_RECOVERABLE_SIGNATURE_LENGTH);
    out.extend_from_slice(&sig.to_bytes());
    out.push(rec_id.to_byte());
    Ok(out)
}

fn verify_digest(public_key: &[u8], digest: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    ensure_len(signature.len(), SECP256R1_SIGNATURE_LENGTH)?;
    let normalized = normalize_public_key(public_key, true)?;
    let point = PublicKey::from_sec1_bytes(&normalized).map_err(|_| KryptoError::InvalidInput)?;
    let vk = VerifyingKey::from(point);
    let sig = Signature::from_slice(signature).map_err(|_| KryptoError::InvalidSignature)?;
    if bool::from(sig.s().is_high()) {
        return Ok(false);
    }
    Ok(vk.verify_prehash(digest, &sig).is_ok())
}

/// Generates a fresh secp256r1 keypair (33-byte compressed public key, 32-byte private key).
pub fn generate_keypair() -> KeyPairBytes {
    let sk = SigningKey::random(&mut OsRng);
    let vk = VerifyingKey::from(&sk);
    let mut secret_bytes = sk.to_bytes();
    let result = KeyPairBytes {
        public_key: vk.to_encoded_point(true).as_bytes().to_vec(),
        private_key: secret_bytes.to_vec(),
    };
    secret_bytes.zeroize();
    result
}

/// Returns the 33-byte compressed public key for a 32-byte secp256r1 private key.
pub fn public_key_from_private(private_key: Vec<u8>) -> KryptoResult<Vec<u8>> {
    let sk = signing_key_from_bytes(private_key)?;
    Ok(VerifyingKey::from(&sk)
        .to_encoded_point(true)
        .as_bytes()
        .to_vec())
}

/// Validates and converts a compressed (33B) or uncompressed (65B) SEC1 P-256 public key.
pub fn normalize_public_key(public_key: &[u8], compressed: bool) -> KryptoResult<Vec<u8>> {
    if public_key.len() != SECP256R1_PUBLIC_KEY_LENGTH
        && public_key.len() != SECP256R1_UNCOMPRESSED_PUBLIC_KEY_LENGTH
    {
        return Err(KryptoError::InputLengthWrong(
            SECP256R1_PUBLIC_KEY_LENGTH as u64,
        ));
    }
    let pk = PublicKey::from_sec1_bytes(public_key).map_err(|_| KryptoError::InvalidInput)?;
    Ok(pk.to_encoded_point(compressed).as_bytes().to_vec())
}

/// Signs `SHA-256(message)` with RFC 6979 deterministic nonce and low-S normalization.
pub fn sign(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha256::digest(message);
    sign_digest(private_key, &digest)
}

/// Verifies a secp256r1 signature over `SHA-256(message)`, accepting compressed or uncompressed SEC1 keys.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    let digest = Sha256::digest(message);
    verify_digest(public_key, &digest, signature)
}

/// Signs `SHA3-256(message)` (Aptos P-256 convention).
pub fn sign_sha3_256(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha3_256::digest(message);
    sign_digest(private_key, &digest)
}

/// Verifies a secp256r1 signature over `SHA3-256(message)`.
pub fn verify_sha3_256(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    let digest = Sha3_256::digest(message);
    verify_digest(public_key, &digest, signature)
}

/// Signs `SHA-256(message)` returning 65 bytes (`r || s || recovery_id`).
pub fn sign_recoverable(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha256::digest(message);
    sign_digest_recoverable(private_key, &digest)
}

/// Recovers the 33-byte compressed secp256r1 public key from a `SHA-256` recoverable signature.
pub fn recover_public_key(message: &[u8], signature: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(signature.len(), SECP256R1_RECOVERABLE_SIGNATURE_LENGTH)?;
    let rec_byte = signature[SECP256R1_SIGNATURE_LENGTH];
    if rec_byte > 3 {
        return Err(KryptoError::InvalidInput);
    }
    let rec_id = RecoveryId::from_byte(rec_byte).ok_or(KryptoError::InvalidInput)?;
    let sig = Signature::from_slice(&signature[..SECP256R1_SIGNATURE_LENGTH])
        .map_err(|_| KryptoError::InvalidSignature)?;
    let digest = Sha256::digest(message);
    let vk = VerifyingKey::recover_from_prehash(&digest, &sig, rec_id)
        .map_err(|_| KryptoError::InvalidSignature)?;
    Ok(vk.to_encoded_point(true).as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secp256r1_sign_verify_recover_and_normalize() {
        let kp = generate_keypair();
        assert_eq!(kp.public_key.len(), SECP256R1_PUBLIC_KEY_LENGTH);
        assert_eq!(kp.private_key.len(), SECP256R1_PRIVATE_KEY_LENGTH);

        let msg = b"krypto-secp256r1";
        let sig = sign(kp.private_key.clone(), msg).unwrap();
        assert_eq!(sig.len(), SECP256R1_SIGNATURE_LENGTH);
        assert!(verify(&kp.public_key, msg, &sig).unwrap());

        let sig_sha3 = sign_sha3_256(kp.private_key.clone(), msg).unwrap();
        assert!(verify_sha3_256(&kp.public_key, msg, &sig_sha3).unwrap());
        assert!(!verify(&kp.public_key, msg, &sig_sha3).unwrap());

        let uncompressed = normalize_public_key(&kp.public_key, false).unwrap();
        assert_eq!(uncompressed.len(), SECP256R1_UNCOMPRESSED_PUBLIC_KEY_LENGTH);
        assert_eq!(
            normalize_public_key(&uncompressed, true).unwrap(),
            kp.public_key
        );

        let rec = sign_recoverable(kp.private_key, msg).unwrap();
        assert_eq!(recover_public_key(msg, &rec).unwrap(), kp.public_key);

        for i in 0..16u8 {
            let k = generate_keypair();
            let m = [i; 32];
            let s = sign(k.private_key.clone(), &m).unwrap();
            assert!(verify(&k.public_key, &m, &s).unwrap());
            let r = sign_recoverable(k.private_key, &m).unwrap();
            assert_eq!(recover_public_key(&m, &r).unwrap(), k.public_key);
        }
    }
}
