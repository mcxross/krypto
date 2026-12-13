// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Confidential Assets primitives (Twisted Ed25519/ElGamal, BSGS DLog, Bulletproofs, Sigma proofs).

pub mod dlog;
pub mod elgamal;
pub mod keys;
pub mod profiles;
pub mod range_proof;
pub mod sigma;

use std::sync::{Arc, OnceLock};

use bulletproofs::BulletproofGens;
use curve25519_dalek_ng::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use krypto_error::{KryptoError, KryptoResult};

pub use profiles::{ConfidentialAssetConfig, ConfidentialAssetPreset};
use profiles::ResolvedConfidentialProfile;

pub const POINT_BYTES: usize = 32;
pub const SCALAR_BYTES: usize = 32;
pub const WIDE_SCALAR_BYTES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwistedEd25519KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwistedElGamalCiphertextBytes {
    pub commitment: Vec<u8>,
    pub handle: Vec<u8>,
    pub randomness: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialRangeProofBytes {
    pub proof: Vec<u8>,
    pub commitments: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialSigmaProofBytes {
    pub commitment: Vec<Vec<u8>>,
    pub response: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialKeyRotationProofBytes {
    pub new_public_key: Vec<u8>,
    pub new_handles: Vec<Vec<u8>>,
    pub proof: ConfidentialSigmaProofBytes,
}

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

/// Reusable Confidential Assets scheme bound to a preset or custom domain-separation profile.
#[derive(Clone)]
pub struct ConfidentialAssetScheme {
    profile: Arc<ResolvedConfidentialProfile>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ConfidentialAssetScheme>();
};

impl ConfidentialAssetScheme {
    /// Creates a `ConfidentialAssetScheme` from a built-in preset (cached lock-free in memory).
    pub fn from_preset(preset: ConfidentialAssetPreset) -> Self {
        Self {
            profile: preset.resolve(),
        }
    }

    /// Creates a `ConfidentialAssetScheme` from a validated custom configuration.
    pub fn from_config(config: ConfidentialAssetConfig) -> KryptoResult<Self> {
        Ok(Self {
            profile: ResolvedConfidentialProfile::from_config(config)?,
        })
    }

    /// Returns the resolved configuration used by this handle.
    pub fn config(&self) -> ConfidentialAssetConfig {
        self.profile.config.clone()
    }

    pub fn generate_keypair(&self) -> TwistedEd25519KeyPairBytes {
        keys::generate_keypair(&self.profile.blinding_base_point)
    }

    pub fn public_key_from_private(&self, private_key: Vec<u8>) -> KryptoResult<Vec<u8>> {
        keys::public_key_from_private(private_key, &self.profile.blinding_base_point)
    }

    pub fn encrypt(
        &self,
        public_key: &[u8],
        amount: u64,
        randomness: Option<&[u8]>,
    ) -> KryptoResult<TwistedElGamalCiphertextBytes> {
        elgamal::encrypt(
            public_key,
            amount,
            randomness,
            &self.profile.blinding_base_point,
        )
    }

    pub fn decrypt(
        &self,
        private_key: Vec<u8>,
        commitment: &[u8],
        handle: &[u8],
        bit_width: u8,
    ) -> KryptoResult<u64> {
        elgamal::decrypt(private_key, commitment, handle, bit_width)
    }

    pub fn range_prove(
        &self,
        values: &[u64],
        blindings: Vec<Vec<u8>>,
    ) -> KryptoResult<ConfidentialRangeProofBytes> {
        range_proof::prove(&self.profile, values, blindings)
    }

    pub fn range_verify(
        &self,
        proof: &[u8],
        commitments: &[Vec<u8>],
    ) -> KryptoResult<bool> {
        range_proof::verify(&self.profile, proof, commitments)
    }

    pub fn registration_prove(
        &self,
        private_key: Vec<u8>,
        sender_address: &[u8],
        token_address: &[u8],
        chain_id: u8,
    ) -> KryptoResult<ConfidentialSigmaProofBytes> {
        sigma::registration::prove(
            &self.profile,
            private_key,
            sender_address,
            token_address,
            chain_id,
        )
    }

    pub fn registration_verify(
        &self,
        public_key: &[u8],
        sender_address: &[u8],
        token_address: &[u8],
        chain_id: u8,
        proof: &ConfidentialSigmaProofBytes,
    ) -> KryptoResult<bool> {
        sigma::registration::verify(
            &self.profile,
            public_key,
            sender_address,
            token_address,
            chain_id,
            proof,
        )
    }

    pub fn key_rotation_prove(
        &self,
        current_private_key: Vec<u8>,
        new_private_key: Vec<u8>,
        old_handles: Vec<Vec<u8>>,
        sender_address: &[u8],
        token_address: &[u8],
        chain_id: u8,
    ) -> KryptoResult<ConfidentialKeyRotationProofBytes> {
        sigma::key_rotation::prove(
            &self.profile,
            current_private_key,
            new_private_key,
            old_handles,
            sender_address,
            token_address,
            chain_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn key_rotation_verify(
        &self,
        old_public_key: Vec<u8>,
        new_public_key: Vec<u8>,
        old_handles: Vec<Vec<u8>>,
        new_handles: Vec<Vec<u8>>,
        sender_address: &[u8],
        token_address: &[u8],
        chain_id: u8,
        proof: &ConfidentialSigmaProofBytes,
    ) -> KryptoResult<bool> {
        sigma::key_rotation::verify(
            &self.profile,
            old_public_key,
            new_public_key,
            old_handles,
            new_handles,
            sender_address,
            token_address,
            chain_id,
            proof,
        )
    }

    pub fn withdraw_prove(
        &self,
        input: ConfidentialWithdrawProofInputBytes,
    ) -> KryptoResult<ConfidentialSigmaProofBytes> {
        sigma::withdraw::prove(&self.profile, input)
    }

    pub fn withdraw_verify(
        &self,
        input: ConfidentialWithdrawStatementBytes,
        proof: &ConfidentialSigmaProofBytes,
    ) -> KryptoResult<bool> {
        sigma::withdraw::verify(&self.profile, input, proof)
    }

    pub fn transfer_prove(
        &self,
        input: ConfidentialTransferProofInputBytes,
    ) -> KryptoResult<ConfidentialSigmaProofBytes> {
        sigma::transfer::prove(&self.profile, input)
    }

    pub fn transfer_verify(
        &self,
        input: ConfidentialTransferStatementBytes,
        proof: &ConfidentialSigmaProofBytes,
    ) -> KryptoResult<bool> {
        sigma::transfer::verify(&self.profile, input, proof)
    }
}

pub(crate) fn fixed<const N: usize>(bytes: &[u8]) -> KryptoResult<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| KryptoError::InputLengthWrong(N as u64))
}

pub(crate) fn point(bytes: &[u8]) -> KryptoResult<RistrettoPoint> {
    if bytes.len() != POINT_BYTES {
        return Err(KryptoError::InputLengthWrong(POINT_BYTES as u64));
    }
    CompressedRistretto::from_slice(bytes)
        .decompress()
        .ok_or(KryptoError::InvalidInput)
}

pub(crate) fn canonical_scalar(bytes: &[u8]) -> KryptoResult<Scalar> {
    Scalar::from_canonical_bytes(fixed::<SCALAR_BYTES>(bytes)?).ok_or(KryptoError::InvalidInput)
}

pub(crate) fn nonzero_canonical_scalar(bytes: &[u8]) -> KryptoResult<Scalar> {
    let scalar = canonical_scalar(bytes)?;
    if scalar == Scalar::zero() {
        return Err(KryptoError::InvalidInput);
    }
    Ok(scalar)
}

pub(crate) fn bulletproof_generators() -> &'static BulletproofGens {
    static GENERATORS: OnceLock<BulletproofGens> = OnceLock::new();
    GENERATORS.get_or_init(|| BulletproofGens::new(64, 16))
}

pub(crate) fn valid_batch_size(size: usize) -> bool {
    matches!(size, 1 | 2 | 4 | 8 | 16)
}

pub(crate) fn chunk_powers(count: usize, bit_width: u8) -> Vec<Scalar> {
    let base = match bit_width {
        8 => Scalar::from(1u64 << 8),
        16 => Scalar::from(1u64 << 16),
        32 => Scalar::from(1u64 << 32),
        64 => {
            let half = Scalar::from(1u64 << 32);
            half * half
        }
        _ => unreachable!("validated range_bit_width"),
    };
    let mut value = Scalar::one();
    (0..count)
        .map(|_| {
            let current = value;
            value *= base;
            current
        })
        .collect()
}
