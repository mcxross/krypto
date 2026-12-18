// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_core::{aes, ed25519, hash, kdf, mnemonic, random, secp256k1, secp256r1};
use krypto_error::KryptoError;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoCoreError {
    #[error("Invalid input")]
    InvalidInput,
    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Input too short: expected at least {0}")]
    InputTooShort(u64),
    #[error("Input too long: expected at most {0}")]
    InputTooLong(u64),
    #[error("Input length wrong: expected {0}")]
    InputLengthWrong(u64),
    #[error("General error: {0}")]
    General(String),
}

impl From<KryptoError> for KryptoCoreError {
    fn from(err: KryptoError) -> Self {
        match err {
            KryptoError::InvalidInput => Self::InvalidInput,
            KryptoError::InvalidSignature => Self::InvalidSignature,
            KryptoError::InputTooShort(n) => Self::InputTooShort(n),
            KryptoError::InputTooLong(n) => Self::InputTooLong(n),
            KryptoError::InputLengthWrong(n) => Self::InputLengthWrong(n),
            KryptoError::General(msg) => Self::General(msg),
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum SignatureScheme {
    Ed25519,
    Secp256k1,
    Secp256r1,
    MlDsa65,
}

impl From<SignatureScheme> for mnemonic::SignatureScheme {
    fn from(value: SignatureScheme) -> Self {
        match value {
            SignatureScheme::Ed25519 => Self::Ed25519,
            SignatureScheme::Secp256k1 => Self::Secp256k1,
            SignatureScheme::Secp256r1 => Self::Secp256r1,
            SignatureScheme::MlDsa65 => Self::MlDsa65,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl From<krypto_core::KeyPairBytes> for KeyPairBytes {
    fn from(value: krypto_core::KeyPairBytes) -> Self {
        Self {
            public_key: value.public_key,
            private_key: value.private_key,
        }
    }
}

// --- Ed25519 ---

#[uniffi::export]
pub fn ed25519_generate_keypair() -> KeyPairBytes {
    ed25519::generate_keypair().into()
}

#[uniffi::export]
pub fn ed25519_public_key_from_private(private_key: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(ed25519::public_key_from_private(private_key)?)
}

#[uniffi::export]
pub fn ed25519_sign(private_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(ed25519::sign(private_key, &message)?)
}

#[uniffi::export]
pub fn ed25519_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoCoreError> {
    Ok(ed25519::verify(&public_key, &message, &signature)?)
}

#[uniffi::export]
pub fn ed25519_verify_batch(
    public_keys: Vec<Vec<u8>>,
    messages: Vec<Vec<u8>>,
    signatures: Vec<Vec<u8>>,
) -> Result<bool, KryptoCoreError> {
    Ok(ed25519::verify_batch(&public_keys, &messages, &signatures)?)
}

// --- Secp256k1 ---

#[uniffi::export]
pub fn secp256k1_generate_keypair() -> KeyPairBytes {
    secp256k1::generate_keypair().into()
}

#[uniffi::export]
pub fn secp256k1_public_key_from_private(private_key: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::public_key_from_private(private_key)?)
}

#[uniffi::export]
pub fn secp256k1_public_key_uncompressed(private_key: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::public_key_uncompressed(private_key)?)
}

#[uniffi::export]
pub fn secp256k1_sign(private_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::sign(private_key, &message)?)
}

#[uniffi::export]
pub fn secp256k1_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoCoreError> {
    Ok(secp256k1::verify(&public_key, &message, &signature)?)
}

#[uniffi::export]
pub fn secp256k1_sign_sha3_256(
    private_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::sign_sha3_256(private_key, &message)?)
}

#[uniffi::export]
pub fn secp256k1_verify_sha3_256(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoCoreError> {
    Ok(secp256k1::verify_sha3_256(
        &public_key,
        &message,
        &signature,
    )?)
}

#[uniffi::export]
pub fn secp256k1_sign_recoverable(
    private_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::sign_recoverable(private_key, &message)?)
}

#[uniffi::export]
pub fn secp256k1_recover_public_key(
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::recover_public_key(&message, &signature)?)
}

#[uniffi::export]
pub fn secp256k1_sign_recoverable_keccak256(
    private_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::sign_recoverable_keccak256(
        private_key,
        &message,
    )?)
}

#[uniffi::export]
pub fn secp256k1_recover_public_key_keccak256(
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256k1::recover_public_key_keccak256(
        &message, &signature,
    )?)
}

// --- Secp256r1 ---

#[uniffi::export]
pub fn secp256r1_generate_keypair() -> KeyPairBytes {
    secp256r1::generate_keypair().into()
}

#[uniffi::export]
pub fn secp256r1_public_key_from_private(private_key: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256r1::public_key_from_private(private_key)?)
}

#[uniffi::export]
pub fn secp256r1_normalize_public_key(
    public_key: Vec<u8>,
    compressed: bool,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256r1::normalize_public_key(&public_key, compressed)?)
}

#[uniffi::export]
pub fn secp256r1_sign(private_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256r1::sign(private_key, &message)?)
}

#[uniffi::export]
pub fn secp256r1_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoCoreError> {
    Ok(secp256r1::verify(&public_key, &message, &signature)?)
}

#[uniffi::export]
pub fn secp256r1_sign_sha3_256(
    private_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256r1::sign_sha3_256(private_key, &message)?)
}

#[uniffi::export]
pub fn secp256r1_verify_sha3_256(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoCoreError> {
    Ok(secp256r1::verify_sha3_256(
        &public_key,
        &message,
        &signature,
    )?)
}

#[uniffi::export]
pub fn secp256r1_sign_recoverable(
    private_key: Vec<u8>,
    message: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256r1::sign_recoverable(private_key, &message)?)
}

#[uniffi::export]
pub fn secp256r1_recover_public_key(
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(secp256r1::recover_public_key(&message, &signature)?)
}

// --- Hashes & KDF ---

#[uniffi::export]
pub fn sha256(message: Vec<u8>) -> Vec<u8> {
    hash::sha256(&message)
}

#[uniffi::export]
pub fn sha512(message: Vec<u8>) -> Vec<u8> {
    hash::sha512(&message)
}

#[uniffi::export]
pub fn sha3_256(message: Vec<u8>) -> Vec<u8> {
    hash::sha3_256(&message)
}

#[uniffi::export]
pub fn sha3_512(message: Vec<u8>) -> Vec<u8> {
    hash::sha3_512(&message)
}

#[uniffi::export]
pub fn keccak256(message: Vec<u8>) -> Vec<u8> {
    hash::keccak256(&message)
}

#[uniffi::export]
pub fn blake2b256(message: Vec<u8>) -> Vec<u8> {
    hash::blake2b256(&message)
}

#[uniffi::export]
pub fn hmac_sha3_256_digest(key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(kdf::hmac_sha3_256_digest(&key, &message)?)
}

#[uniffi::export]
pub fn hkdf_sha3_256_expand(
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    output_length: u32,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(kdf::hkdf_sha3_256_expand(
        &ikm,
        &salt,
        &info,
        output_length as usize,
    )?)
}

// --- Symmetric AEAD (AES-256-GCM) ---

#[uniffi::export]
pub fn aes_256_gcm_encrypt(
    key: Vec<u8>,
    nonce: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(aes::aes_256_gcm_encrypt(&key, &nonce, &plaintext, &aad)?)
}

#[uniffi::export]
pub fn aes_256_gcm_decrypt(
    key: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(aes::aes_256_gcm_decrypt(&key, &nonce, &ciphertext, &aad)?)
}

// --- Random ---

#[uniffi::export]
pub fn secure_random_bytes(length: u32) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(random::secure_random_bytes(length)?)
}

// --- BIP-39 / SLIP-0010 / BIP-32 ---

#[uniffi::export]
pub fn mnemonic_generate(word_count: u32) -> Result<String, KryptoCoreError> {
    Ok(mnemonic::generate(word_count)?)
}

#[uniffi::export]
pub fn mnemonic_validate(phrase: String) -> bool {
    mnemonic::validate(&phrase)
}

#[uniffi::export]
pub fn mnemonic_to_seed(phrase: String, passphrase: String) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(mnemonic::to_seed(&phrase, &passphrase)?)
}

#[uniffi::export]
pub fn mnemonic_derive_private_key(
    phrase: String,
    passphrase: String,
    scheme: SignatureScheme,
    path: String,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(mnemonic::derive_private_key(
        &phrase,
        &passphrase,
        scheme.into(),
        &path,
    )?)
}

#[uniffi::export]
pub fn mnemonic_derive_public_key(
    phrase: String,
    passphrase: String,
    scheme: SignatureScheme,
    path: String,
) -> Result<Vec<u8>, KryptoCoreError> {
    Ok(mnemonic::derive_public_key(
        &phrase,
        &passphrase,
        scheme.into(),
        &path,
    )?)
}

#[uniffi::export]
pub fn mnemonic_derive_keypair(
    phrase: String,
    passphrase: String,
    scheme: SignatureScheme,
    path: String,
) -> Result<KeyPairBytes, KryptoCoreError> {
    Ok(mnemonic::derive_keypair(&phrase, &passphrase, scheme.into(), &path)?.into())
}
