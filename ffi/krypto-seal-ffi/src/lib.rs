// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_error::KryptoError;
use krypto_seal::{aes, elgamal, ibe};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoSealError {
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

impl From<KryptoError> for KryptoSealError {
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

#[derive(Debug, Clone, uniffi::Record)]
pub struct IBEEncryptionResult {
    pub nonce: Vec<u8>,
    pub encrypted_shares: Vec<Vec<u8>>,
    pub encrypted_randomness: Vec<u8>,
}

impl From<ibe::IBEEncryptionResult> for IBEEncryptionResult {
    fn from(value: ibe::IBEEncryptionResult) -> Self {
        Self {
            nonce: value.nonce,
            encrypted_shares: value.encrypted_shares,
            encrypted_randomness: value.encrypted_randomness,
        }
    }
}

#[uniffi::export]
pub fn seal_derive_key(
    purpose: u8,
    base_key: Vec<u8>,
    encrypted_shares: Vec<Vec<u8>>,
    threshold: u32,
    key_servers: Vec<String>,
) -> Result<Vec<u8>, KryptoSealError> {
    Ok(ibe::derive_key(
        purpose,
        &base_key,
        &encrypted_shares,
        threshold,
        &key_servers,
    )?)
}

#[uniffi::export]
pub fn seal_verify_pop(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoSealError> {
    Ok(ibe::verify_pop(&public_key, &message, &signature)?)
}

#[uniffi::export]
pub fn seal_ibe_encrypt(
    public_keys: Vec<Vec<u8>>,
    id: Vec<u8>,
    shares: Vec<Vec<u8>>,
    indices: Vec<u32>,
    base_key: Vec<u8>,
    threshold: u32,
    object_ids: Vec<String>,
) -> Result<IBEEncryptionResult, KryptoSealError> {
    Ok(ibe::ibe_encrypt(
        &public_keys,
        &id,
        &shares,
        &indices,
        &base_key,
        threshold,
        &object_ids,
    )?
    .into())
}

#[uniffi::export]
pub fn seal_ibe_decrypt(
    nonce: Vec<u8>,
    sk: Vec<u8>,
    ciphertext: Vec<u8>,
    id: Vec<u8>,
    object_id: String,
    index: u32,
) -> Result<Vec<u8>, KryptoSealError> {
    Ok(ibe::ibe_decrypt(
        &nonce,
        &sk,
        &ciphertext,
        &id,
        &object_id,
        index,
    )?)
}

#[uniffi::export]
pub fn seal_verify_user_secret_key(
    sk: Vec<u8>,
    id: Vec<u8>,
    pk: Vec<u8>,
) -> Result<bool, KryptoSealError> {
    Ok(ibe::verify_user_secret_key(&sk, &id, &pk)?)
}

#[uniffi::export]
pub fn seal_derive_pk(scalar_bytes: Vec<u8>) -> Result<Vec<u8>, KryptoSealError> {
    Ok(ibe::derive_pk(&scalar_bytes)?)
}

#[uniffi::export]
pub fn seal_derive_pk_g1(scalar_bytes: Vec<u8>) -> Result<Vec<u8>, KryptoSealError> {
    Ok(elgamal::derive_pk_g1(&scalar_bytes)?)
}

#[uniffi::export]
pub fn seal_elgamal_decrypt(
    secret_key: Vec<u8>,
    c0: Vec<u8>,
    c1: Vec<u8>,
) -> Result<Vec<u8>, KryptoSealError> {
    Ok(elgamal::elgamal_decrypt(&secret_key, &c0, &c1)?)
}

#[uniffi::export]
pub fn seal_extract_usk(master_sk_bytes: Vec<u8>, id: Vec<u8>) -> Result<Vec<u8>, KryptoSealError> {
    Ok(ibe::extract_usk(&master_sk_bytes, &id)?)
}

#[uniffi::export]
pub fn seal_aes_gcm_encrypt(
    key: Vec<u8>,
    nonce: Vec<u8>,
    data: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>, KryptoSealError> {
    Ok(aes::aes_gcm_encrypt(&key, &nonce, &data, &aad)?)
}

#[uniffi::export]
pub fn seal_aes_gcm_decrypt(
    key: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>, KryptoSealError> {
    Ok(aes::aes_gcm_decrypt(&key, &nonce, &ciphertext, &aad)?)
}
