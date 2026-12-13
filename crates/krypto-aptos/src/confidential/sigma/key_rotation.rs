// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Aptos confidential-asset encryption-key rotation sigma protocol.

use curve25519_dalek_ng::{ristretto::RistrettoPoint, scalar::Scalar};
use krypto_error::{KryptoError, KryptoResult};
use zeroize::Zeroize;

use super::{bcs_session, sigma_prove, sigma_verify, statement, SigmaStatement};
use crate::confidential::{
    hash_base_point, nonzero_canonical_scalar, point, AptosConfidentialKeyRotationProofBytes,
    AptosConfidentialSigmaProofBytes,
};

const KEY_ROTATION_PROTOCOL: &str = "AptosConfidentialAsset/KeyRotationV1";
const KEY_ROTATION_TYPE: &str = "0x1::sigma_protocol_key_rotation::KeyRotation";

fn key_rotation_psi(stmt: &SigmaStatement, witness: &[Scalar]) -> Vec<RistrettoPoint> {
    let chunk_count = (stmt.points.len() - 3) / 2;
    let mut output = vec![
        stmt.points[1] * witness[0],
        stmt.points[1] * witness[1],
        stmt.points[2] * witness[2],
    ];
    for old_handle in &stmt.points[3..3 + chunk_count] {
        output.push(old_handle * witness[1]);
    }
    output
}

fn key_rotation_transform(stmt: &SigmaStatement) -> Vec<RistrettoPoint> {
    let chunk_count = (stmt.points.len() - 3) / 2;
    let mut output = vec![stmt.points[0], stmt.points[2], stmt.points[1]];
    output.extend_from_slice(&stmt.points[3 + chunk_count..]);
    output
}

pub fn prove(
    mut current_private_key: Vec<u8>,
    mut new_private_key: Vec<u8>,
    old_handles: Vec<Vec<u8>>,
    sender_address: &[u8],
    token_address: &[u8],
    chain_id: u8,
) -> KryptoResult<AptosConfidentialKeyRotationProofBytes> {
    let result = (|| {
        if old_handles.is_empty() {
            return Err(KryptoError::InvalidInput);
        }
        let current_private = nonzero_canonical_scalar(&current_private_key)?;
        let new_private = nonzero_canonical_scalar(&new_private_key)?;
        let delta = current_private * new_private.invert();
        let delta_inverse = delta.invert();
        let current_public = hash_base_point() * current_private.invert();
        let new_public = current_public * delta;
        let old_points = old_handles
            .iter()
            .map(|value| point(value))
            .collect::<KryptoResult<Vec<_>>>()?;
        let new_points = old_points
            .iter()
            .map(|value| value * delta)
            .collect::<Vec<_>>();
        let mut compressed = vec![
            hash_base_point().compress().to_bytes().to_vec(),
            current_public.compress().to_bytes().to_vec(),
            new_public.compress().to_bytes().to_vec(),
        ];
        compressed.extend(old_handles);
        let new_handles = new_points
            .iter()
            .map(|value| value.compress().to_bytes().to_vec())
            .collect::<Vec<_>>();
        compressed.extend(new_handles.clone());
        let stmt = statement(compressed, vec![])?;
        let session = bcs_session(
            &[sender_address, token_address],
            &[new_handles.len() as u64],
            &[],
        )?;
        let proof = sigma_prove(
            chain_id,
            KEY_ROTATION_PROTOCOL,
            &session,
            KEY_ROTATION_TYPE,
            &stmt,
            &[current_private, delta, delta_inverse],
            key_rotation_psi,
        )?;
        Ok(AptosConfidentialKeyRotationProofBytes {
            new_public_key: new_public.compress().to_bytes().to_vec(),
            new_handles,
            proof,
        })
    })();
    current_private_key.zeroize();
    new_private_key.zeroize();
    result
}

#[allow(clippy::too_many_arguments)]
pub fn verify(
    old_public_key: Vec<u8>,
    new_public_key: Vec<u8>,
    old_handles: Vec<Vec<u8>>,
    new_handles: Vec<Vec<u8>>,
    sender_address: &[u8],
    token_address: &[u8],
    chain_id: u8,
    proof: &AptosConfidentialSigmaProofBytes,
) -> KryptoResult<bool> {
    if old_handles.is_empty() || old_handles.len() != new_handles.len() {
        return Ok(false);
    }
    let mut compressed = vec![
        hash_base_point().compress().to_bytes().to_vec(),
        old_public_key,
        new_public_key,
    ];
    compressed.extend(old_handles);
    compressed.extend(new_handles);
    let stmt = statement(compressed, vec![])?;
    let session = bcs_session(
        &[sender_address, token_address],
        &[((stmt.points.len() - 3) / 2) as u64],
        &[],
    )?;
    sigma_verify(
        chain_id,
        KEY_ROTATION_PROTOCOL,
        &session,
        KEY_ROTATION_TYPE,
        &stmt,
        proof,
        key_rotation_psi,
        key_rotation_transform,
    )
}
