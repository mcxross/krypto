// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_error::KryptoError;
use krypto_ibe::{elgamal, ibe, profiles};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoIbeError {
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

impl From<KryptoError> for KryptoIbeError {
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

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum IbePreset {
    SuiSeal,
}

impl From<IbePreset> for profiles::IbePreset {
    fn from(value: IbePreset) -> Self {
        match value {
            IbePreset::SuiSeal => Self::SuiSeal,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IbeConfig {
    pub bls_sig_dst: Vec<u8>,
    pub id_dst: Vec<u8>,
    pub pop_dst: Vec<u8>,
    pub kdf_dst: Vec<u8>,
    pub derive_key_dst: Vec<u8>,
    pub object_id_len: Option<u32>,
}

impl From<profiles::IbeConfig> for IbeConfig {
    fn from(value: profiles::IbeConfig) -> Self {
        Self {
            bls_sig_dst: value.bls_sig_dst,
            id_dst: value.id_dst,
            pop_dst: value.pop_dst,
            kdf_dst: value.kdf_dst,
            derive_key_dst: value.derive_key_dst,
            object_id_len: value.object_id_len,
        }
    }
}

impl From<IbeConfig> for profiles::IbeConfig {
    fn from(value: IbeConfig) -> Self {
        Self {
            bls_sig_dst: value.bls_sig_dst,
            id_dst: value.id_dst,
            pop_dst: value.pop_dst,
            kdf_dst: value.kdf_dst,
            derive_key_dst: value.derive_key_dst,
            object_id_len: value.object_id_len,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IbeEncryptionResult {
    pub nonce: Vec<u8>,
    pub encrypted_shares: Vec<Vec<u8>>,
    pub encrypted_randomness: Vec<u8>,
}

impl From<ibe::IbeEncryptionResult> for IbeEncryptionResult {
    fn from(value: ibe::IbeEncryptionResult) -> Self {
        Self {
            nonce: value.nonce,
            encrypted_shares: value.encrypted_shares,
            encrypted_randomness: value.encrypted_randomness,
        }
    }
}

/// Reusable BLS12-381 Boneh-Franklin IBE scheme bound to a preset or custom DST profile.
#[derive(uniffi::Object)]
pub struct IbeScheme {
    inner: ibe::IbeScheme,
}

#[uniffi::export]
impl IbeScheme {
    #[uniffi::constructor]
    pub fn from_preset(preset: IbePreset) -> Self {
        Self {
            inner: ibe::IbeScheme::from_preset(preset.into()),
        }
    }

    #[uniffi::constructor]
    pub fn from_config(config: IbeConfig) -> Result<Self, KryptoIbeError> {
        Ok(Self {
            inner: ibe::IbeScheme::from_config(config.into())?,
        })
    }

    pub fn config(&self) -> IbeConfig {
        self.inner.config().into()
    }

    pub fn derive_key(
        &self,
        purpose: u8,
        base_key: Vec<u8>,
        encrypted_shares: Vec<Vec<u8>>,
        threshold: u32,
        key_servers: Vec<String>,
    ) -> Result<Vec<u8>, KryptoIbeError> {
        Ok(self.inner.derive_key(
            purpose,
            &base_key,
            &encrypted_shares,
            threshold,
            &key_servers,
        )?)
    }

    pub fn verify_pop(
        &self,
        public_key: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, KryptoIbeError> {
        Ok(self.inner.verify_pop(&public_key, &message, &signature)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        &self,
        public_keys: Vec<Vec<u8>>,
        id: Vec<u8>,
        shares: Vec<Vec<u8>>,
        indices: Vec<u32>,
        base_key: Vec<u8>,
        threshold: u32,
        object_ids: Vec<String>,
    ) -> Result<IbeEncryptionResult, KryptoIbeError> {
        Ok(self
            .inner
            .encrypt(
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

    pub fn decrypt(
        &self,
        nonce: Vec<u8>,
        sk: Vec<u8>,
        ciphertext: Vec<u8>,
        id: Vec<u8>,
        object_id: String,
        index: u32,
    ) -> Result<Vec<u8>, KryptoIbeError> {
        Ok(self
            .inner
            .decrypt(&nonce, &sk, &ciphertext, &id, &object_id, index)?)
    }

    pub fn verify_user_secret_key(
        &self,
        sk: Vec<u8>,
        id: Vec<u8>,
        pk: Vec<u8>,
    ) -> Result<bool, KryptoIbeError> {
        Ok(self.inner.verify_user_secret_key(&sk, &id, &pk)?)
    }

    pub fn extract_user_secret_key(
        &self,
        master_sk_bytes: Vec<u8>,
        id: Vec<u8>,
    ) -> Result<Vec<u8>, KryptoIbeError> {
        Ok(self.inner.extract_user_secret_key(&master_sk_bytes, &id)?)
    }
}

#[uniffi::export]
pub fn ibe_preset_config(preset: IbePreset) -> IbeConfig {
    profiles::IbePreset::from(preset).config().into()
}

#[uniffi::export]
pub fn bls12381_derive_public_key_g2(scalar_bytes: Vec<u8>) -> Result<Vec<u8>, KryptoIbeError> {
    Ok(elgamal::derive_pk_g2(&scalar_bytes)?)
}

#[uniffi::export]
pub fn bls12381_derive_public_key_g1(scalar_bytes: Vec<u8>) -> Result<Vec<u8>, KryptoIbeError> {
    Ok(elgamal::derive_pk_g1(&scalar_bytes)?)
}

#[uniffi::export]
pub fn bls12381_elgamal_decrypt(
    secret_key: Vec<u8>,
    c0: Vec<u8>,
    c1: Vec<u8>,
) -> Result<Vec<u8>, KryptoIbeError> {
    Ok(elgamal::elgamal_decrypt(&secret_key, &c0, &c1)?)
}
