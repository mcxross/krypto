// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Batch Bulletproof range proofs for Aptos Confidential Assets.

use bulletproofs::RangeProof;
use curve25519_dalek_ng::ristretto::CompressedRistretto;
use krypto_error::{KryptoError, KryptoResult};
use merlin::Transcript;
use zeroize::Zeroize;

use super::{
    bulletproof_generators, canonical_scalar, pedersen_generators, point, valid_batch_size,
    AptosConfidentialRangeProofBytes, APTOS_RANGE_BITS, APTOS_RANGE_DOMAIN,
};

pub fn prove(
    values: &[u64],
    mut blindings: Vec<Vec<u8>>,
) -> KryptoResult<AptosConfidentialRangeProofBytes> {
    let result = (|| {
        if values.len() != blindings.len() || !valid_batch_size(values.len()) {
            return Err(KryptoError::InvalidInput);
        }
        if values.iter().any(|value| *value >= (1u64 << APTOS_RANGE_BITS)) {
            return Err(KryptoError::InvalidInput);
        }
        let blindings = blindings
            .iter()
            .map(|bytes| canonical_scalar(bytes))
            .collect::<KryptoResult<Vec<_>>>()?;
        let mut transcript = Transcript::new(APTOS_RANGE_DOMAIN);
        let (proof, commitments) = RangeProof::prove_multiple(
            bulletproof_generators(),
            &pedersen_generators(),
            &mut transcript,
            values,
            &blindings,
            APTOS_RANGE_BITS,
        )
        .map_err(|_| KryptoError::General("Bulletproof generation failed".to_string()))?;
        Ok(AptosConfidentialRangeProofBytes {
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

pub fn verify(proof: &[u8], commitments: &[Vec<u8>]) -> KryptoResult<bool> {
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
    let mut transcript = Transcript::new(APTOS_RANGE_DOMAIN);
    Ok(proof
        .verify_multiple(
            bulletproof_generators(),
            &pedersen_generators(),
            &mut transcript,
            &commitments,
            APTOS_RANGE_BITS,
        )
        .is_ok())
}
