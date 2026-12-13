// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_confidential::batch_encryption;
use krypto_confidential::confidential::{self, dlog, elgamal, keys};
use krypto_error::KryptoError;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoConfidentialError {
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

impl From<KryptoError> for KryptoConfidentialError {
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

// --- Batch Encryption ---

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum BatchEncryptionPreset {
    Aptos,
}

impl From<BatchEncryptionPreset> for batch_encryption::BatchEncryptionPreset {
    fn from(value: BatchEncryptionPreset) -> Self {
        match value {
            BatchEncryptionPreset::Aptos => Self::Aptos,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct BatchEncryptionConfig {
    pub hkdf_salt: Vec<u8>,
    pub id_hash_dst: Vec<u8>,
    pub hash_g2_element_dst: Vec<u8>,
}

impl From<batch_encryption::BatchEncryptionConfig> for BatchEncryptionConfig {
    fn from(v: batch_encryption::BatchEncryptionConfig) -> Self {
        Self {
            hkdf_salt: v.hkdf_salt,
            id_hash_dst: v.id_hash_dst,
            hash_g2_element_dst: v.hash_g2_element_dst,
        }
    }
}

impl From<BatchEncryptionConfig> for batch_encryption::BatchEncryptionConfig {
    fn from(v: BatchEncryptionConfig) -> Self {
        Self {
            hkdf_salt: v.hkdf_salt,
            id_hash_dst: v.id_hash_dst,
            hash_g2_element_dst: v.hash_g2_element_dst,
        }
    }
}

/// Reusable pairing-based threshold batch encryptor with precomputed hash-to-field/curve state.
#[derive(uniffi::Object)]
pub struct BatchEncryptor {
    inner: batch_encryption::BatchEncryptor,
}

#[uniffi::export]
impl BatchEncryptor {
    #[uniffi::constructor]
    pub fn from_preset(preset: BatchEncryptionPreset) -> Self {
        Self {
            inner: batch_encryption::BatchEncryptor::from_preset(preset.into()),
        }
    }

    #[uniffi::constructor]
    pub fn from_config(config: BatchEncryptionConfig) -> Result<Self, KryptoConfidentialError> {
        Ok(Self {
            inner: batch_encryption::BatchEncryptor::from_config(config.into())?,
        })
    }

    pub fn config(&self) -> BatchEncryptionConfig {
        self.inner.config().into()
    }

    pub fn encrypt(
        &self,
        encryption_key_bcs: Vec<u8>,
        plaintext_bcs: Vec<u8>,
        associated_data_bcs: Vec<u8>,
    ) -> Result<Vec<u8>, KryptoConfidentialError> {
        Ok(self.inner.encrypt(
            &encryption_key_bcs,
            &plaintext_bcs,
            &associated_data_bcs,
        )?)
    }
}

#[uniffi::export]
pub fn batch_encryption_preset_config(preset: BatchEncryptionPreset) -> BatchEncryptionConfig {
    batch_encryption::BatchEncryptionPreset::from(preset)
        .config()
        .into()
}

// --- Confidential Assets ---

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum ConfidentialAssetPreset {
    Aptos,
}

impl From<ConfidentialAssetPreset> for confidential::ConfidentialAssetPreset {
    fn from(value: ConfidentialAssetPreset) -> Self {
        match value {
            ConfidentialAssetPreset::Aptos => Self::Aptos,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialAssetConfig {
    pub blinding_base_point: Vec<u8>,
    pub range_proof_domain: Vec<u8>,
    pub range_bit_width: u8,
    pub framework_address: Vec<u8>,
    pub registration_protocol: String,
    pub registration_type: String,
    pub key_rotation_protocol: String,
    pub key_rotation_type: String,
    pub withdraw_protocol: String,
    pub withdraw_type: String,
    pub transfer_protocol: String,
    pub transfer_type: String,
}

impl From<confidential::ConfidentialAssetConfig> for ConfidentialAssetConfig {
    fn from(v: confidential::ConfidentialAssetConfig) -> Self {
        Self {
            blinding_base_point: v.blinding_base_point,
            range_proof_domain: v.range_proof_domain,
            range_bit_width: v.range_bit_width,
            framework_address: v.framework_address,
            registration_protocol: v.registration_protocol,
            registration_type: v.registration_type,
            key_rotation_protocol: v.key_rotation_protocol,
            key_rotation_type: v.key_rotation_type,
            withdraw_protocol: v.withdraw_protocol,
            withdraw_type: v.withdraw_type,
            transfer_protocol: v.transfer_protocol,
            transfer_type: v.transfer_type,
        }
    }
}

impl From<ConfidentialAssetConfig> for confidential::ConfidentialAssetConfig {
    fn from(v: ConfidentialAssetConfig) -> Self {
        Self {
            blinding_base_point: v.blinding_base_point,
            range_proof_domain: v.range_proof_domain,
            range_bit_width: v.range_bit_width,
            framework_address: v.framework_address,
            registration_protocol: v.registration_protocol,
            registration_type: v.registration_type,
            key_rotation_protocol: v.key_rotation_protocol,
            key_rotation_type: v.key_rotation_type,
            withdraw_protocol: v.withdraw_protocol,
            withdraw_type: v.withdraw_type,
            transfer_protocol: v.transfer_protocol,
            transfer_type: v.transfer_type,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TwistedEd25519KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl From<confidential::TwistedEd25519KeyPairBytes> for TwistedEd25519KeyPairBytes {
    fn from(v: confidential::TwistedEd25519KeyPairBytes) -> Self {
        Self {
            public_key: v.public_key,
            private_key: v.private_key,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct TwistedElGamalCiphertextBytes {
    pub commitment: Vec<u8>,
    pub handle: Vec<u8>,
    pub randomness: Vec<u8>,
}

impl From<confidential::TwistedElGamalCiphertextBytes> for TwistedElGamalCiphertextBytes {
    fn from(v: confidential::TwistedElGamalCiphertextBytes) -> Self {
        Self {
            commitment: v.commitment,
            handle: v.handle,
            randomness: v.randomness,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialRangeProofBytes {
    pub proof: Vec<u8>,
    pub commitments: Vec<Vec<u8>>,
}

impl From<confidential::ConfidentialRangeProofBytes> for ConfidentialRangeProofBytes {
    fn from(v: confidential::ConfidentialRangeProofBytes) -> Self {
        Self {
            proof: v.proof,
            commitments: v.commitments,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialSigmaProofBytes {
    pub commitment: Vec<Vec<u8>>,
    pub response: Vec<Vec<u8>>,
}

impl From<confidential::ConfidentialSigmaProofBytes> for ConfidentialSigmaProofBytes {
    fn from(v: confidential::ConfidentialSigmaProofBytes) -> Self {
        Self {
            commitment: v.commitment,
            response: v.response,
        }
    }
}

impl From<ConfidentialSigmaProofBytes> for confidential::ConfidentialSigmaProofBytes {
    fn from(v: ConfidentialSigmaProofBytes) -> Self {
        Self {
            commitment: v.commitment,
            response: v.response,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialKeyRotationProofBytes {
    pub new_public_key: Vec<u8>,
    pub new_handles: Vec<Vec<u8>>,
    pub proof: ConfidentialSigmaProofBytes,
}

impl From<confidential::ConfidentialKeyRotationProofBytes> for ConfidentialKeyRotationProofBytes {
    fn from(v: confidential::ConfidentialKeyRotationProofBytes) -> Self {
        Self {
            new_public_key: v.new_public_key,
            new_handles: v.new_handles,
            proof: v.proof.into(),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialWithdrawProofInputBytes {
    pub private_key: Vec<u8>,
    pub sender_address: Vec<u8>,
    pub token_address: Vec<u8>,
    pub chain_id: u8,
    pub amount: u64,
    pub old_commitments: Vec<Vec<u8>>,
    pub old_handles: Vec<Vec<u8>>,
    pub new_commitments: Vec<Vec<u8>>,
    pub new_handles: Vec<Vec<u8>>,
    pub new_amount_chunks: Vec<u64>,
    pub new_randomness: Vec<Vec<u8>>,
    pub auditor_public_key: Option<Vec<u8>>,
    pub new_auditor_handles: Vec<Vec<u8>>,
}

impl From<ConfidentialWithdrawProofInputBytes>
    for confidential::ConfidentialWithdrawProofInputBytes
{
    fn from(v: ConfidentialWithdrawProofInputBytes) -> Self {
        Self {
            private_key: v.private_key,
            sender_address: v.sender_address,
            token_address: v.token_address,
            chain_id: v.chain_id,
            amount: v.amount,
            old_commitments: v.old_commitments,
            old_handles: v.old_handles,
            new_commitments: v.new_commitments,
            new_handles: v.new_handles,
            new_amount_chunks: v.new_amount_chunks,
            new_randomness: v.new_randomness,
            auditor_public_key: v.auditor_public_key,
            new_auditor_handles: v.new_auditor_handles,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialWithdrawStatementBytes {
    pub sender_address: Vec<u8>,
    pub token_address: Vec<u8>,
    pub chain_id: u8,
    pub amount: u64,
    pub public_key: Vec<u8>,
    pub old_commitments: Vec<Vec<u8>>,
    pub old_handles: Vec<Vec<u8>>,
    pub new_commitments: Vec<Vec<u8>>,
    pub new_handles: Vec<Vec<u8>>,
    pub auditor_public_key: Option<Vec<u8>>,
    pub new_auditor_handles: Vec<Vec<u8>>,
}

impl From<ConfidentialWithdrawStatementBytes>
    for confidential::ConfidentialWithdrawStatementBytes
{
    fn from(v: ConfidentialWithdrawStatementBytes) -> Self {
        Self {
            sender_address: v.sender_address,
            token_address: v.token_address,
            chain_id: v.chain_id,
            amount: v.amount,
            public_key: v.public_key,
            old_commitments: v.old_commitments,
            old_handles: v.old_handles,
            new_commitments: v.new_commitments,
            new_handles: v.new_handles,
            auditor_public_key: v.auditor_public_key,
            new_auditor_handles: v.new_auditor_handles,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialTransferProofInputBytes {
    pub private_key: Vec<u8>,
    pub sender_address: Vec<u8>,
    pub recipient_address: Vec<u8>,
    pub token_address: Vec<u8>,
    pub chain_id: u8,
    pub recipient_public_key: Vec<u8>,
    pub old_commitments: Vec<Vec<u8>>,
    pub old_handles: Vec<Vec<u8>>,
    pub new_commitments: Vec<Vec<u8>>,
    pub new_handles: Vec<Vec<u8>>,
    pub new_amount_chunks: Vec<u64>,
    pub new_randomness: Vec<Vec<u8>>,
    pub transfer_commitments: Vec<Vec<u8>>,
    pub transfer_sender_handles: Vec<Vec<u8>>,
    pub transfer_recipient_handles: Vec<Vec<u8>>,
    pub transfer_amount_chunks: Vec<u64>,
    pub transfer_randomness: Vec<Vec<u8>>,
    pub has_effective_auditor: bool,
    pub auditor_public_keys: Vec<Vec<u8>>,
    pub effective_new_balance_handles: Vec<Vec<u8>>,
    pub auditor_transfer_handles: Vec<Vec<u8>>,
}

impl From<ConfidentialTransferProofInputBytes>
    for confidential::ConfidentialTransferProofInputBytes
{
    fn from(v: ConfidentialTransferProofInputBytes) -> Self {
        Self {
            private_key: v.private_key,
            sender_address: v.sender_address,
            recipient_address: v.recipient_address,
            token_address: v.token_address,
            chain_id: v.chain_id,
            recipient_public_key: v.recipient_public_key,
            old_commitments: v.old_commitments,
            old_handles: v.old_handles,
            new_commitments: v.new_commitments,
            new_handles: v.new_handles,
            new_amount_chunks: v.new_amount_chunks,
            new_randomness: v.new_randomness,
            transfer_commitments: v.transfer_commitments,
            transfer_sender_handles: v.transfer_sender_handles,
            transfer_recipient_handles: v.transfer_recipient_handles,
            transfer_amount_chunks: v.transfer_amount_chunks,
            transfer_randomness: v.transfer_randomness,
            has_effective_auditor: v.has_effective_auditor,
            auditor_public_keys: v.auditor_public_keys,
            effective_new_balance_handles: v.effective_new_balance_handles,
            auditor_transfer_handles: v.auditor_transfer_handles,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConfidentialTransferStatementBytes {
    pub sender_address: Vec<u8>,
    pub recipient_address: Vec<u8>,
    pub token_address: Vec<u8>,
    pub chain_id: u8,
    pub sender_public_key: Vec<u8>,
    pub recipient_public_key: Vec<u8>,
    pub old_commitments: Vec<Vec<u8>>,
    pub old_handles: Vec<Vec<u8>>,
    pub new_commitments: Vec<Vec<u8>>,
    pub new_handles: Vec<Vec<u8>>,
    pub transfer_commitments: Vec<Vec<u8>>,
    pub transfer_sender_handles: Vec<Vec<u8>>,
    pub transfer_recipient_handles: Vec<Vec<u8>>,
    pub has_effective_auditor: bool,
    pub auditor_public_keys: Vec<Vec<u8>>,
    pub effective_new_balance_handles: Vec<Vec<u8>>,
    pub auditor_transfer_handles: Vec<Vec<u8>>,
}

impl From<ConfidentialTransferStatementBytes>
    for confidential::ConfidentialTransferStatementBytes
{
    fn from(v: ConfidentialTransferStatementBytes) -> Self {
        Self {
            sender_address: v.sender_address,
            recipient_address: v.recipient_address,
            token_address: v.token_address,
            chain_id: v.chain_id,
            sender_public_key: v.sender_public_key,
            recipient_public_key: v.recipient_public_key,
            old_commitments: v.old_commitments,
            old_handles: v.old_handles,
            new_commitments: v.new_commitments,
            new_handles: v.new_handles,
            transfer_commitments: v.transfer_commitments,
            transfer_sender_handles: v.transfer_sender_handles,
            transfer_recipient_handles: v.transfer_recipient_handles,
            has_effective_auditor: v.has_effective_auditor,
            auditor_public_keys: v.auditor_public_keys,
            effective_new_balance_handles: v.effective_new_balance_handles,
            auditor_transfer_handles: v.auditor_transfer_handles,
        }
    }
}

/// Reusable Confidential Assets scheme bound to a preset or custom domain-separation profile.
#[derive(uniffi::Object)]
pub struct ConfidentialAssetScheme {
    inner: confidential::ConfidentialAssetScheme,
}

#[uniffi::export]
impl ConfidentialAssetScheme {
    #[uniffi::constructor]
    pub fn from_preset(preset: ConfidentialAssetPreset) -> Self {
        Self {
            inner: confidential::ConfidentialAssetScheme::from_preset(preset.into()),
        }
    }

    #[uniffi::constructor]
    pub fn from_config(config: ConfidentialAssetConfig) -> Result<Self, KryptoConfidentialError> {
        Ok(Self {
            inner: confidential::ConfidentialAssetScheme::from_config(config.into())?,
        })
    }

    pub fn config(&self) -> ConfidentialAssetConfig {
        self.inner.config().into()
    }

    pub fn generate_keypair(&self) -> TwistedEd25519KeyPairBytes {
        self.inner.generate_keypair().into()
    }

    pub fn public_key_from_private(
        &self,
        private_key: Vec<u8>,
    ) -> Result<Vec<u8>, KryptoConfidentialError> {
        Ok(self.inner.public_key_from_private(private_key)?)
    }

    pub fn encrypt(
        &self,
        public_key: Vec<u8>,
        amount: u64,
        randomness: Option<Vec<u8>>,
    ) -> Result<TwistedElGamalCiphertextBytes, KryptoConfidentialError> {
        Ok(self
            .inner
            .encrypt(&public_key, amount, randomness.as_deref())?
            .into())
    }

    pub fn decrypt(
        &self,
        private_key: Vec<u8>,
        commitment: Vec<u8>,
        handle: Vec<u8>,
        bit_width: u8,
    ) -> Result<u64, KryptoConfidentialError> {
        Ok(self
            .inner
            .decrypt(private_key, &commitment, &handle, bit_width)?)
    }

    pub fn range_prove(
        &self,
        values: Vec<u64>,
        blindings: Vec<Vec<u8>>,
    ) -> Result<ConfidentialRangeProofBytes, KryptoConfidentialError> {
        Ok(self.inner.range_prove(&values, blindings)?.into())
    }

    pub fn range_verify(
        &self,
        proof: Vec<u8>,
        commitments: Vec<Vec<u8>>,
    ) -> Result<bool, KryptoConfidentialError> {
        Ok(self.inner.range_verify(&proof, &commitments)?)
    }

    pub fn registration_prove(
        &self,
        private_key: Vec<u8>,
        sender_address: Vec<u8>,
        token_address: Vec<u8>,
        chain_id: u8,
    ) -> Result<ConfidentialSigmaProofBytes, KryptoConfidentialError> {
        Ok(self
            .inner
            .registration_prove(private_key, &sender_address, &token_address, chain_id)?
            .into())
    }

    pub fn registration_verify(
        &self,
        public_key: Vec<u8>,
        sender_address: Vec<u8>,
        token_address: Vec<u8>,
        chain_id: u8,
        proof: ConfidentialSigmaProofBytes,
    ) -> Result<bool, KryptoConfidentialError> {
        Ok(self.inner.registration_verify(
            &public_key,
            &sender_address,
            &token_address,
            chain_id,
            &proof.into(),
        )?)
    }

    pub fn key_rotation_prove(
        &self,
        current_private_key: Vec<u8>,
        new_private_key: Vec<u8>,
        old_handles: Vec<Vec<u8>>,
        sender_address: Vec<u8>,
        token_address: Vec<u8>,
        chain_id: u8,
    ) -> Result<ConfidentialKeyRotationProofBytes, KryptoConfidentialError> {
        Ok(self
            .inner
            .key_rotation_prove(
                current_private_key,
                new_private_key,
                old_handles,
                &sender_address,
                &token_address,
                chain_id,
            )?
            .into())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn key_rotation_verify(
        &self,
        old_public_key: Vec<u8>,
        new_public_key: Vec<u8>,
        old_handles: Vec<Vec<u8>>,
        new_handles: Vec<Vec<u8>>,
        sender_address: Vec<u8>,
        token_address: Vec<u8>,
        chain_id: u8,
        proof: ConfidentialSigmaProofBytes,
    ) -> Result<bool, KryptoConfidentialError> {
        Ok(self.inner.key_rotation_verify(
            old_public_key,
            new_public_key,
            old_handles,
            new_handles,
            &sender_address,
            &token_address,
            chain_id,
            &proof.into(),
        )?)
    }

    pub fn withdraw_prove(
        &self,
        input: ConfidentialWithdrawProofInputBytes,
    ) -> Result<ConfidentialSigmaProofBytes, KryptoConfidentialError> {
        Ok(self.inner.withdraw_prove(input.into())?.into())
    }

    pub fn withdraw_verify(
        &self,
        input: ConfidentialWithdrawStatementBytes,
        proof: ConfidentialSigmaProofBytes,
    ) -> Result<bool, KryptoConfidentialError> {
        Ok(self.inner.withdraw_verify(input.into(), &proof.into())?)
    }

    pub fn transfer_prove(
        &self,
        input: ConfidentialTransferProofInputBytes,
    ) -> Result<ConfidentialSigmaProofBytes, KryptoConfidentialError> {
        Ok(self.inner.transfer_prove(input.into())?.into())
    }

    pub fn transfer_verify(
        &self,
        input: ConfidentialTransferStatementBytes,
        proof: ConfidentialSigmaProofBytes,
    ) -> Result<bool, KryptoConfidentialError> {
        Ok(self.inner.transfer_verify(input.into(), &proof.into())?)
    }
}

#[uniffi::export]
pub fn confidential_asset_preset_config(
    preset: ConfidentialAssetPreset,
) -> ConfidentialAssetConfig {
    confidential::ConfidentialAssetPreset::from(preset)
        .config()
        .into()
}

#[uniffi::export]
pub fn twisted_ed25519_private_key_from_signature(
    signature: Vec<u8>,
) -> Result<Vec<u8>, KryptoConfidentialError> {
    Ok(keys::private_key_from_signature(signature)?)
}

#[uniffi::export]
pub fn twisted_elgamal_encrypt_zero_randomness(amount: u64) -> TwistedElGamalCiphertextBytes {
    elgamal::encrypt_zero_randomness(amount).into()
}

#[uniffi::export]
pub fn twisted_elgamal_combine(
    left_commitment: Vec<u8>,
    left_handle: Vec<u8>,
    right_commitment: Vec<u8>,
    right_handle: Vec<u8>,
    subtract: bool,
) -> Result<TwistedElGamalCiphertextBytes, KryptoConfidentialError> {
    Ok(elgamal::combine(
        &left_commitment,
        &left_handle,
        &right_commitment,
        &right_handle,
        subtract,
    )?
    .into())
}

#[uniffi::export]
pub fn ristretto_solve_bounded_discrete_log(
    compressed_point: Vec<u8>,
    bit_width: u8,
) -> Result<u64, KryptoConfidentialError> {
    Ok(dlog::solve_bounded_discrete_log(
        &compressed_point,
        bit_width,
    )?)
}
