// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust secp256k1 ECDSA signing, verification, and public-key recovery via `k256`.

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;
use k256::PublicKey;
use krypto_error::{ensure_len, KryptoError, KryptoResult};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use sha3::{Keccak256, Sha3_256};
use zeroize::Zeroize;

use crate::KeyPairBytes;

pub const SECP256K1_PRIVATE_KEY_LENGTH: usize = 32;
pub const SECP256K1_PUBLIC_KEY_LENGTH: usize = 33;
pub const SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LENGTH: usize = 65;
pub const SECP256K1_SIGNATURE_LENGTH: usize = 64;
pub const SECP256K1_RECOVERABLE_SIGNATURE_LENGTH: usize = 65;

fn signing_key_from_bytes(mut private_key: Vec<u8>) -> KryptoResult<SigningKey> {
    ensure_len(private_key.len(), SECP256K1_PRIVATE_KEY_LENGTH)?;
    let key = SigningKey::from_slice(&private_key).map_err(|_| KryptoError::InvalidInput);
    private_key.zeroize();
    key
}

fn sign_digest(private_key: Vec<u8>, digest: &[u8]) -> KryptoResult<Vec<u8>> {
    let sk = signing_key_from_bytes(private_key)?;
    let (sig, _) = sk
        .sign_prehash_recoverable(digest)
        .map_err(|_| KryptoError::InvalidInput)?;
    Ok(sig.to_bytes().to_vec())
}

fn sign_digest_recoverable(private_key: Vec<u8>, digest: &[u8]) -> KryptoResult<Vec<u8>> {
    let sk = signing_key_from_bytes(private_key)?;
    let (sig, rec_id) = sk
        .sign_prehash_recoverable(digest)
        .map_err(|_| KryptoError::InvalidInput)?;
    let mut out = Vec::with_capacity(SECP256K1_RECOVERABLE_SIGNATURE_LENGTH);
    out.extend_from_slice(&sig.to_bytes());
    out.push(rec_id.to_byte());
    Ok(out)
}

fn verify_digest(
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
    allow_uncompressed: bool,
) -> KryptoResult<bool> {
    if !allow_uncompressed {
        ensure_len(public_key.len(), SECP256K1_PUBLIC_KEY_LENGTH)?;
    }
    ensure_len(signature.len(), SECP256K1_SIGNATURE_LENGTH)?;

    let point = PublicKey::from_sec1_bytes(public_key).map_err(|_| KryptoError::InvalidInput)?;
    let vk = VerifyingKey::from(point);
    let sig = Signature::from_slice(signature).map_err(|_| KryptoError::InvalidSignature)?;
    if bool::from(sig.s().is_high()) {
        return Ok(false);
    }
    Ok(vk.verify_prehash(digest, &sig).is_ok())
}

fn recover_from_digest(digest: &[u8], signature: &[u8], compressed: bool) -> KryptoResult<Vec<u8>> {
    ensure_len(signature.len(), SECP256K1_RECOVERABLE_SIGNATURE_LENGTH)?;
    let rec_byte = signature[SECP256K1_SIGNATURE_LENGTH];
    if rec_byte > 3 {
        return Err(KryptoError::InvalidInput);
    }
    let rec_id = RecoveryId::from_byte(rec_byte).ok_or(KryptoError::InvalidInput)?;
    let sig = Signature::from_slice(&signature[..SECP256K1_SIGNATURE_LENGTH])
        .map_err(|_| KryptoError::InvalidSignature)?;
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, rec_id)
        .map_err(|_| KryptoError::InvalidSignature)?;
    Ok(vk.to_encoded_point(compressed).as_bytes().to_vec())
}

/// Generates a fresh secp256k1 keypair (33-byte compressed public key, 32-byte private key).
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

/// Returns the 33-byte compressed public key for a 32-byte secp256k1 private key.
pub fn public_key_from_private(private_key: Vec<u8>) -> KryptoResult<Vec<u8>> {
    let sk = signing_key_from_bytes(private_key)?;
    Ok(VerifyingKey::from(&sk)
        .to_encoded_point(true)
        .as_bytes()
        .to_vec())
}

/// Returns the 65-byte uncompressed SEC1 public key for a 32-byte secp256k1 private key.
pub fn public_key_uncompressed(private_key: Vec<u8>) -> KryptoResult<Vec<u8>> {
    let sk = signing_key_from_bytes(private_key)?;
    Ok(VerifyingKey::from(&sk)
        .to_encoded_point(false)
        .as_bytes()
        .to_vec())
}

/// Signs `SHA-256(message)` with RFC 6979 deterministic nonce and low-S normalization.
pub fn sign(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha256::digest(message);
    sign_digest(private_key, &digest)
}

/// Verifies a secp256k1 signature over `SHA-256(message)` with a 33-byte compressed key.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    let digest = Sha256::digest(message);
    verify_digest(public_key, &digest, signature, false)
}

/// Signs `SHA3-256(message)` (Aptos convention).
pub fn sign_sha3_256(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha3_256::digest(message);
    sign_digest(private_key, &digest)
}

/// Verifies a secp256k1 signature over `SHA3-256(message)`, accepting compressed or uncompressed SEC1 keys.
pub fn verify_sha3_256(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    let digest = Sha3_256::digest(message);
    verify_digest(public_key, &digest, signature, true)
}

/// Signs `SHA-256(message)` returning 65 bytes (`r || s || recovery_id`).
pub fn sign_recoverable(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha256::digest(message);
    sign_digest_recoverable(private_key, &digest)
}

/// Recovers the 33-byte compressed secp256k1 public key from a `SHA-256` recoverable signature.
pub fn recover_public_key(message: &[u8], signature: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Sha256::digest(message);
    recover_from_digest(&digest, signature, true)
}

/// Signs `Keccak-256(message)` (EIP-191 / EIP-712) returning 65 bytes (`r || s || recovery_id`).
pub fn sign_recoverable_keccak256(private_key: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Keccak256::digest(message);
    sign_digest_recoverable(private_key, &digest)
}

/// Recovers the 65-byte uncompressed SEC1 public key from a `Keccak-256` recoverable signature.
pub fn recover_public_key_keccak256(message: &[u8], signature: &[u8]) -> KryptoResult<Vec<u8>> {
    let digest = Keccak256::digest(message);
    recover_from_digest(&digest, signature, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak256;

    #[test]
    fn secp256k1_sha3_256_matches_known_vector() {
        let private_key = vec![0x11; 32];
        let message = b"flare";
        let public_key = public_key_uncompressed(private_key.clone()).unwrap();
        assert_eq!(
            hex::encode(&public_key),
            "044f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa385b6b1b8ead809ca67454d9683fcf2ba03456d6fe2c4abe2b07f0fbdbb2f1c1"
        );
        let signature = sign_sha3_256(private_key.clone(), message).unwrap();
        assert_eq!(
            hex::encode(&signature),
            "5fd8d67ff016b9980faaa40885b7db827aa6ad123437ba0f96cc825f9187af532da425f48045a7dfb612cc8a8cf7e96a9701d176a680614730e6deb9464040fa"
        );
        assert!(verify_sha3_256(&public_key, message, &signature).unwrap());
        let compressed = public_key_from_private(private_key).unwrap();
        assert!(verify_sha3_256(&compressed, message, &signature).unwrap());
        assert!(!verify_sha3_256(&public_key, b"other", &signature).unwrap());
    }

    #[test]
    fn secp256k1_keccak256_recoverable_matches_eip712_vector() {
        let private_key = keccak256(b"cow");
        let message = hex::decode("1901f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090fc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e").unwrap();
        let signature = sign_recoverable_keccak256(private_key.clone(), &message).unwrap();
        assert_eq!(
            hex::encode(&signature),
            "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b9156201"
        );
        let recovered = recover_public_key_keccak256(&message, &signature).unwrap();
        assert_eq!(
            recovered,
            public_key_uncompressed(private_key.clone()).unwrap()
        );
        assert_eq!(
            hex::encode(&keccak256(&recovered[1..])[12..]),
            "cd2a3d9f938e13cd947ec05abc7fe734df8dd826"
        );
        assert_ne!(
            recover_public_key_keccak256(b"other", &signature).ok(),
            Some(recovered)
        );
        assert_ne!(sign_recoverable(private_key, &message).unwrap(), signature);
    }

    #[test]
    fn secp256k1_recoverable_roundtrip_and_malformed_rejection() {
        let kp = generate_keypair();
        let msg = b"krypto-secp256k1";
        let sig = sign(kp.private_key.clone(), msg).unwrap();
        assert!(verify(&kp.public_key, msg, &sig).unwrap());

        let rec_sig = sign_recoverable(kp.private_key, msg).unwrap();
        assert_eq!(recover_public_key(msg, &rec_sig).unwrap(), kp.public_key);

        assert!(sign_recoverable_keccak256(vec![0x11; 31], msg).is_err());
        assert!(sign_recoverable_keccak256(vec![0x00; 32], msg).is_err());
        let mut bad = rec_sig;
        bad[64] = 4;
        assert!(recover_public_key_keccak256(msg, &bad).is_err());
    }
}
