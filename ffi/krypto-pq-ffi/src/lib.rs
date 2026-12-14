// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_error::KryptoError;
use krypto_pq::mldsa65;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoPqError {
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

impl From<KryptoError> for KryptoPqError {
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
pub struct MlDsa65KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl From<krypto_core::KeyPairBytes> for MlDsa65KeyPairBytes {
    fn from(value: krypto_core::KeyPairBytes) -> Self {
        Self {
            public_key: value.public_key,
            private_key: value.private_key,
        }
    }
}

/// Stateful ML-DSA-65 signer that caches the expanded 4,032-byte signing key in memory.
#[derive(uniffi::Object)]
pub struct MlDsa65Signer {
    inner: mldsa65::MlDsa65Signer,
}

#[uniffi::export]
impl MlDsa65Signer {
    #[uniffi::constructor]
    pub fn from_seed(seed: Vec<u8>) -> Result<Self, KryptoPqError> {
        Ok(Self {
            inner: mldsa65::MlDsa65Signer::from_seed(&seed)?,
        })
    }

    #[uniffi::constructor]
    pub fn from_mnemonic(
        phrase: String,
        passphrase: String,
        path: Option<String>,
    ) -> Result<Self, KryptoPqError> {
        Ok(Self {
            inner: mldsa65::MlDsa65Signer::from_mnemonic(&phrase, &passphrase, path.as_deref())?,
        })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key()
    }

    pub fn seed(&self) -> Vec<u8> {
        self.inner.seed().to_vec()
    }

    pub fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, KryptoPqError> {
        Ok(self.inner.sign(&message)?)
    }
}

#[uniffi::export]
pub fn mldsa65_generate_keypair() -> MlDsa65KeyPairBytes {
    mldsa65::generate_keypair().into()
}

#[uniffi::export]
pub fn mldsa65_public_key_from_seed(seed: Vec<u8>) -> Result<Vec<u8>, KryptoPqError> {
    Ok(mldsa65::public_key_from_seed(seed)?)
}

#[uniffi::export]
pub fn mldsa65_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, KryptoPqError> {
    Ok(mldsa65::sign(seed, &message)?)
}

#[uniffi::export]
pub fn mldsa65_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, KryptoPqError> {
    Ok(mldsa65::verify(&public_key, &message, &signature)?)
}

#[uniffi::export]
pub fn mldsa65_verify_batch(
    public_keys: Vec<Vec<u8>>,
    messages: Vec<Vec<u8>>,
    signatures: Vec<Vec<u8>>,
) -> Result<bool, KryptoPqError> {
    Ok(mldsa65::verify_batch(&public_keys, &messages, &signatures)?)
}

#[uniffi::export]
pub fn mldsa65_derive_keypair_from_seed(
    seed: Vec<u8>,
    path: Option<String>,
) -> Result<MlDsa65KeyPairBytes, KryptoPqError> {
    Ok(mldsa65::derive_keypair_from_seed(&seed, path.as_deref())?.into())
}

#[uniffi::export]
pub fn mldsa65_derive_keypair(
    phrase: String,
    passphrase: String,
    path: Option<String>,
) -> Result<MlDsa65KeyPairBytes, KryptoPqError> {
    Ok(mldsa65::derive_keypair_from_mnemonic(&phrase, &passphrase, path.as_deref())?.into())
}

#[uniffi::export]
pub fn mldsa65_sui_address_bytes(public_key: Vec<u8>) -> Result<Vec<u8>, KryptoPqError> {
    Ok(mldsa65::sui_address_bytes(&public_key)?)
}
