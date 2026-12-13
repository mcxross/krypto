// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Aptos Confidential Assets primitives (Twisted Ed25519/ElGamal, BSGS DLog, Bulletproofs, Sigma proofs).

pub mod dlog;
pub mod elgamal;
pub mod keys;
pub mod range_proof;
pub mod sigma;

use std::sync::OnceLock;

use bulletproofs::{BulletproofGens, PedersenGens};
use curve25519_dalek_ng::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use krypto_error::{KryptoError, KryptoResult};

pub const POINT_BYTES: usize = 32;
pub const SCALAR_BYTES: usize = 32;
pub const WIDE_SCALAR_BYTES: usize = 64;
pub const APTOS_RANGE_BITS: usize = 16;
pub const APTOS_RANGE_DOMAIN: &[u8] = b"AptosConfidentialAsset/BulletproofRangeProof";
pub const APTOS_FRAMEWORK_ADDRESS: [u8; 32] = {
    let mut address = [0; 32];
    address[31] = 1;
    address
};
const HASH_BASE_POINT_HEX: &str =
    "8c9240b456a9e6dc65c377a1048d745f94a08cdb7f44cbcd7b46f34048871134";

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
pub struct AptosConfidentialRangeProofBytes {
    pub proof: Vec<u8>,
    pub commitments: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptosConfidentialSigmaProofBytes {
    pub commitment: Vec<Vec<u8>>,
    pub response: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptosConfidentialKeyRotationProofBytes {
    pub new_public_key: Vec<u8>,
    pub new_handles: Vec<Vec<u8>>,
    pub proof: AptosConfidentialSigmaProofBytes,
}

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

pub(crate) fn hash_base_point() -> RistrettoPoint {
    static HASH_BASE_POINT: OnceLock<RistrettoPoint> = OnceLock::new();
    *HASH_BASE_POINT.get_or_init(|| {
        let bytes = hex::decode(HASH_BASE_POINT_HEX).expect("valid Aptos hash-base hex");
        point(&bytes).expect("valid Aptos hash-base point")
    })
}

pub(crate) fn bulletproof_generators() -> &'static BulletproofGens {
    static GENERATORS: OnceLock<BulletproofGens> = OnceLock::new();
    GENERATORS.get_or_init(|| BulletproofGens::new(64, 16))
}

pub(crate) fn pedersen_generators() -> PedersenGens {
    PedersenGens {
        B: RISTRETTO_BASEPOINT_POINT,
        B_blinding: hash_base_point(),
    }
}

pub(crate) fn valid_batch_size(size: usize) -> bool {
    matches!(size, 1 | 2 | 4 | 8 | 16)
}

pub(crate) fn chunk_powers(count: usize) -> Vec<Scalar> {
    let base = Scalar::from(1u64 << 16);
    let mut value = Scalar::one();
    (0..count)
        .map(|_| {
            let current = value;
            value *= base;
            current
        })
        .collect()
}
