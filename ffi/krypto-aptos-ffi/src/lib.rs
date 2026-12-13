// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_aptos::batch_encryption;
use krypto_aptos::confidential::{self, dlog, elgamal, keys, range_proof, sigma};
use krypto_error::KryptoError;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoAptosError {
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

impl From<KryptoError> for KryptoAptosError {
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
pub struct AptosConfidentialRangeProofBytes {
    pub proof: Vec<u8>,
    pub commitments: Vec<Vec<u8>>,
}

impl From<confidential::AptosConfidentialRangeProofBytes> for AptosConfidentialRangeProofBytes {
    fn from(v: confidential::AptosConfidentialRangeProofBytes) -> Self {
        Self {
            proof: v.proof,
            commitments: v.commitments,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AptosConfidentialSigmaProofBytes {
    pub commitment: Vec<Vec<u8>>,
    pub response: Vec<Vec<u8>>,
}

impl From<confidential::AptosConfidentialSigmaProofBytes> for AptosConfidentialSigmaProofBytes {
    fn from(v: confidential::AptosConfidentialSigmaProofBytes) -> Self {
        Self {
            commitment: v.commitment,
            response: v.response,
        }
    }
}

impl From<AptosConfidentialSigmaProofBytes> for confidential::AptosConfidentialSigmaProofBytes {
    fn from(v: AptosConfidentialSigmaProofBytes) -> Self {
        Self {
            commitment: v.commitment,
            response: v.response,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AptosConfidentialKeyRotationProofBytes {
    pub new_public_key: Vec<u8>,
    pub new_handles: Vec<Vec<u8>>,
    pub proof: AptosConfidentialSigmaProofBytes,
}

impl From<confidential::AptosConfidentialKeyRotationProofBytes>
    for AptosConfidentialKeyRotationProofBytes
{
    fn from(v: confidential::AptosConfidentialKeyRotationProofBytes) -> Self {
        Self {
            new_public_key: v.new_public_key,
            new_handles: v.new_handles,
            proof: v.proof.into(),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AptosConfidentialWithdrawProofInputBytes {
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

impl From<AptosConfidentialWithdrawProofInputBytes>
    for confidential::AptosConfidentialWithdrawProofInputBytes
{
    fn from(v: AptosConfidentialWithdrawProofInputBytes) -> Self {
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
pub struct AptosConfidentialWithdrawStatementBytes {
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

impl From<AptosConfidentialWithdrawStatementBytes>
    for confidential::AptosConfidentialWithdrawStatementBytes
{
    fn from(v: AptosConfidentialWithdrawStatementBytes) -> Self {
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
pub struct AptosConfidentialTransferProofInputBytes {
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

impl From<AptosConfidentialTransferProofInputBytes>
    for confidential::AptosConfidentialTransferProofInputBytes
{
    fn from(v: AptosConfidentialTransferProofInputBytes) -> Self {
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
pub struct AptosConfidentialTransferStatementBytes {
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

impl From<AptosConfidentialTransferStatementBytes>
    for confidential::AptosConfidentialTransferStatementBytes
{
    fn from(v: AptosConfidentialTransferStatementBytes) -> Self {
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

#[uniffi::export]
pub fn aptos_batch_encrypt(
    encryption_key_bcs: Vec<u8>,
    plaintext_bcs: Vec<u8>,
    associated_data_bcs: Vec<u8>,
) -> Result<Vec<u8>, KryptoAptosError> {
    Ok(batch_encryption::encrypt(
        &encryption_key_bcs,
        &plaintext_bcs,
        &associated_data_bcs,
    )?)
}

#[uniffi::export]
pub fn twisted_ed25519_generate_keypair() -> TwistedEd25519KeyPairBytes {
    keys::generate_keypair().into()
}

#[uniffi::export]
pub fn twisted_ed25519_public_key_from_private(
    private_key: Vec<u8>,
) -> Result<Vec<u8>, KryptoAptosError> {
    Ok(keys::public_key_from_private(private_key)?)
}

#[uniffi::export]
pub fn twisted_ed25519_private_key_from_signature(
    signature: Vec<u8>,
) -> Result<Vec<u8>, KryptoAptosError> {
    Ok(keys::private_key_from_signature(signature)?)
}

#[uniffi::export]
pub fn twisted_elgamal_encrypt(
    public_key: Vec<u8>,
    amount: u64,
    randomness: Option<Vec<u8>>,
) -> Result<TwistedElGamalCiphertextBytes, KryptoAptosError> {
    Ok(elgamal::encrypt(&public_key, amount, randomness.as_deref())?.into())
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
) -> Result<TwistedElGamalCiphertextBytes, KryptoAptosError> {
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
) -> Result<u64, KryptoAptosError> {
    Ok(dlog::solve_bounded_discrete_log(
        &compressed_point,
        bit_width,
    )?)
}

#[uniffi::export]
pub fn twisted_elgamal_decrypt(
    private_key: Vec<u8>,
    commitment: Vec<u8>,
    handle: Vec<u8>,
    bit_width: u8,
) -> Result<u64, KryptoAptosError> {
    Ok(elgamal::decrypt(
        private_key,
        &commitment,
        &handle,
        bit_width,
    )?)
}

#[uniffi::export]
pub fn aptos_confidential_range_prove(
    values: Vec<u64>,
    blindings: Vec<Vec<u8>>,
) -> Result<AptosConfidentialRangeProofBytes, KryptoAptosError> {
    Ok(range_proof::prove(&values, blindings)?.into())
}

#[uniffi::export]
pub fn aptos_confidential_range_verify(
    proof: Vec<u8>,
    commitments: Vec<Vec<u8>>,
) -> Result<bool, KryptoAptosError> {
    Ok(range_proof::verify(&proof, &commitments)?)
}

#[uniffi::export]
pub fn aptos_confidential_registration_prove(
    private_key: Vec<u8>,
    sender_address: Vec<u8>,
    token_address: Vec<u8>,
    chain_id: u8,
) -> Result<AptosConfidentialSigmaProofBytes, KryptoAptosError> {
    Ok(sigma::registration::prove(private_key, &sender_address, &token_address, chain_id)?.into())
}

#[uniffi::export]
pub fn aptos_confidential_registration_verify(
    public_key: Vec<u8>,
    sender_address: Vec<u8>,
    token_address: Vec<u8>,
    chain_id: u8,
    proof: AptosConfidentialSigmaProofBytes,
) -> Result<bool, KryptoAptosError> {
    Ok(sigma::registration::verify(
        &public_key,
        &sender_address,
        &token_address,
        chain_id,
        &proof.into(),
    )?)
}

#[uniffi::export]
pub fn aptos_confidential_key_rotation_prove(
    current_private_key: Vec<u8>,
    new_private_key: Vec<u8>,
    old_handles: Vec<Vec<u8>>,
    sender_address: Vec<u8>,
    token_address: Vec<u8>,
    chain_id: u8,
) -> Result<AptosConfidentialKeyRotationProofBytes, KryptoAptosError> {
    Ok(sigma::key_rotation::prove(
        current_private_key,
        new_private_key,
        old_handles,
        &sender_address,
        &token_address,
        chain_id,
    )?
    .into())
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn aptos_confidential_key_rotation_verify(
    old_public_key: Vec<u8>,
    new_public_key: Vec<u8>,
    old_handles: Vec<Vec<u8>>,
    new_handles: Vec<Vec<u8>>,
    sender_address: Vec<u8>,
    token_address: Vec<u8>,
    chain_id: u8,
    proof: AptosConfidentialSigmaProofBytes,
) -> Result<bool, KryptoAptosError> {
    Ok(sigma::key_rotation::verify(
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

#[uniffi::export]
pub fn aptos_confidential_withdraw_prove(
    input: AptosConfidentialWithdrawProofInputBytes,
) -> Result<AptosConfidentialSigmaProofBytes, KryptoAptosError> {
    Ok(sigma::withdraw::prove(input.into())?.into())
}

#[uniffi::export]
pub fn aptos_confidential_withdraw_verify(
    input: AptosConfidentialWithdrawStatementBytes,
    proof: AptosConfidentialSigmaProofBytes,
) -> Result<bool, KryptoAptosError> {
    Ok(sigma::withdraw::verify(input.into(), &proof.into())?)
}

#[uniffi::export]
pub fn aptos_confidential_transfer_prove(
    input: AptosConfidentialTransferProofInputBytes,
) -> Result<AptosConfidentialSigmaProofBytes, KryptoAptosError> {
    Ok(sigma::transfer::prove(input.into())?.into())
}

#[uniffi::export]
pub fn aptos_confidential_transfer_verify(
    input: AptosConfidentialTransferStatementBytes,
    proof: AptosConfidentialSigmaProofBytes,
) -> Result<bool, KryptoAptosError> {
    Ok(sigma::transfer::verify(input.into(), &proof.into())?)
}
