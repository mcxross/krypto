// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Batch Bulletproof range proofs parameterized by a resolved confidential-asset profile.

use bulletproofs::RangeProof;
use curve25519_dalek_ng::ristretto::CompressedRistretto;
use krypto_error::{KryptoError, KryptoResult};
use zeroize::Zeroize;

use super::{
    bulletproof_generators, canonical_scalar, point, profiles::ResolvedConfidentialProfile,
    valid_batch_size, ConfidentialRangeProofBytes,
};

pub(crate) fn prove(
    profile: &ResolvedConfidentialProfile,
    values: &[u64],
    mut blindings: Vec<Vec<u8>>,
) -> KryptoResult<ConfidentialRangeProofBytes> {
    let result = (|| {
        if values.len() != blindings.len() || !valid_batch_size(values.len()) {
            return Err(KryptoError::InvalidInput);
        }
        if values.iter().any(|value| !profile.value_in_range(*value)) {
            return Err(KryptoError::InvalidInput);
        }
        let blindings = blindings
            .iter()
            .map(|bytes| canonical_scalar(bytes))
            .collect::<KryptoResult<Vec<_>>>()?;
        let mut transcript = profile.range_transcript();
        let (proof, commitments) = RangeProof::prove_multiple(
            bulletproof_generators(),
            &profile.pedersen_gens,
            &mut transcript,
            values,
            &blindings,
            profile.range_bit_width as usize,
        )
        .map_err(|_| KryptoError::General("Bulletproof generation failed".to_string()))?;
        Ok(ConfidentialRangeProofBytes {
            proof: proof.to_bytes(),
            commitments: commitments
                .iter()
                .map(|commitment| commitment.as_bytes().to_vec())
                .collect(),
        })
    })();
    blindings.iter_mut().for_each(Zeroize::zeroize);
    result
}

pub(crate) fn verify(
    profile: &ResolvedConfidentialProfile,
    proof: &[u8],
    commitments: &[Vec<u8>],
) -> KryptoResult<bool> {
    if !valid_batch_size(commitments.len()) {
        return Err(KryptoError::InvalidInput);
    }
    let commitments = commitments
        .iter()
        .map(|bytes| {
            point(bytes)?;
            Ok(CompressedRistretto::from_slice(bytes))
        })
        .collect::<KryptoResult<Vec<_>>>()?;
    let proof = RangeProof::from_bytes(proof).map_err(|_| KryptoError::InvalidInput)?;
    let mut transcript = profile.range_transcript();
    Ok(proof
        .verify_multiple(
            bulletproof_generators(),
            &profile.pedersen_gens,
            &mut transcript,
            &commitments,
            profile.range_bit_width as usize,
        )
        .is_ok())
}
