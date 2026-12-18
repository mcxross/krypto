// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Confidential-asset withdrawal/normalization sigma protocol.

use curve25519_dalek_ng::{
    constants::RISTRETTO_BASEPOINT_POINT, ristretto::RistrettoPoint, scalar::Scalar,
    traits::Identity,
};
use krypto_error::{KryptoError, KryptoResult};
use zeroize::Zeroize;

use super::{bcs_session, sigma_prove, sigma_verify, statement, SigmaStatement};
use crate::confidential::{
    canonical_scalar, chunk_powers, nonzero_canonical_scalar,
    profiles::ResolvedConfidentialProfile, ConfidentialSigmaProofBytes,
    ConfidentialWithdrawProofInputBytes, ConfidentialWithdrawStatementBytes,
};

fn withdraw_psi(
    stmt: &SigmaStatement,
    witness: &[Scalar],
    chunk_count: usize,
    has_auditor: bool,
    bit_width: u8,
) -> Vec<RistrettoPoint> {
    let private = witness[0];
    let amounts = &witness[1..1 + chunk_count];
    let randomness = &witness[1 + chunk_count..1 + 2 * chunk_count];
    let base = stmt.points[0];
    let hash_base = stmt.points[1];
    let public = stmt.points[2];
    let old_handles_start = 3 + chunk_count;
    let mut output = vec![public * private];
    for index in 0..chunk_count {
        output.push(base * amounts[index] + hash_base * randomness[index]);
    }
    for random in randomness {
        output.push(public * random);
    }
    if has_auditor {
        let auditor_public = stmt.points[3 + 4 * chunk_count];
        for random in randomness {
            output.push(auditor_public * random);
        }
    }
    let powers = chunk_powers(chunk_count, bit_width);
    let mut balance = RistrettoPoint::identity();
    for index in 0..chunk_count {
        balance += stmt.points[old_handles_start + index] * (private * powers[index]);
        balance += base * (amounts[index] * powers[index]);
    }
    output.push(balance);
    output
}

fn withdraw_transform(
    stmt: &SigmaStatement,
    chunk_count: usize,
    has_auditor: bool,
    amount: u64,
    bit_width: u8,
) -> Vec<RistrettoPoint> {
    let new_commitments_start = 3 + 2 * chunk_count;
    let new_handles_start = 3 + 3 * chunk_count;
    let mut output = vec![stmt.points[1]];
    output.extend_from_slice(
        &stmt.points[new_commitments_start..new_commitments_start + chunk_count],
    );
    output.extend_from_slice(&stmt.points[new_handles_start..new_handles_start + chunk_count]);
    if has_auditor {
        let auditor_handles_start = 3 + 4 * chunk_count + 1;
        output.extend_from_slice(
            &stmt.points[auditor_handles_start..auditor_handles_start + chunk_count],
        );
    }
    let powers = chunk_powers(chunk_count, bit_width);
    let mut target = RistrettoPoint::identity();
    for (point, power) in stmt.points[3..3 + chunk_count]
        .iter()
        .zip(&powers[..chunk_count])
    {
        target += point * power;
    }
    target -= stmt.points[0] * Scalar::from(amount);
    output.push(target);
    output
}

#[allow(clippy::too_many_arguments)]
fn withdraw_statement(
    profile: &ResolvedConfidentialProfile,
    public_key: Vec<u8>,
    old_commitments: Vec<Vec<u8>>,
    old_handles: Vec<Vec<u8>>,
    new_commitments: Vec<Vec<u8>>,
    new_handles: Vec<Vec<u8>>,
    auditor_public_key: Option<Vec<u8>>,
    new_auditor_handles: Vec<Vec<u8>>,
    amount: u64,
) -> KryptoResult<(SigmaStatement, usize, bool)> {
    let chunk_count = old_commitments.len();
    if chunk_count == 0
        || old_handles.len() != chunk_count
        || new_commitments.len() != chunk_count
        || new_handles.len() != chunk_count
    {
        return Err(KryptoError::InvalidInput);
    }
    let has_auditor = auditor_public_key.is_some();
    if (has_auditor && new_auditor_handles.len() != chunk_count)
        || (!has_auditor && !new_auditor_handles.is_empty())
    {
        return Err(KryptoError::InvalidInput);
    }
    let mut compressed = vec![
        RISTRETTO_BASEPOINT_POINT.compress().to_bytes().to_vec(),
        profile.blinding_base_compressed.to_vec(),
        public_key,
    ];
    compressed.extend(old_commitments);
    compressed.extend(old_handles);
    compressed.extend(new_commitments);
    compressed.extend(new_handles);
    if let Some(auditor_public_key) = auditor_public_key {
        compressed.push(auditor_public_key);
        compressed.extend(new_auditor_handles);
    }
    Ok((
        statement(compressed, vec![Scalar::from(amount).to_bytes().to_vec()])?,
        chunk_count,
        has_auditor,
    ))
}

pub(crate) fn prove(
    profile: &ResolvedConfidentialProfile,
    mut input: ConfidentialWithdrawProofInputBytes,
) -> KryptoResult<ConfidentialSigmaProofBytes> {
    let result = (|| {
        let private = nonzero_canonical_scalar(&input.private_key)?;
        let public_key = (profile.blinding_base_point * private.invert())
            .compress()
            .to_bytes()
            .to_vec();
        let (stmt, chunk_count, has_auditor) = withdraw_statement(
            profile,
            public_key,
            input.old_commitments,
            input.old_handles,
            input.new_commitments,
            input.new_handles,
            input.auditor_public_key,
            input.new_auditor_handles,
            input.amount,
        )?;
        if input.new_amount_chunks.len() != chunk_count
            || input.new_randomness.len() != chunk_count
            || input
                .new_amount_chunks
                .iter()
                .any(|value| !profile.value_in_range(*value))
        {
            return Err(KryptoError::InvalidInput);
        }
        let mut witness = Vec::with_capacity(1 + 2 * chunk_count);
        witness.push(private);
        witness.extend(
            input
                .new_amount_chunks
                .iter()
                .map(|value| Scalar::from(*value)),
        );
        witness.extend(
            input
                .new_randomness
                .iter()
                .map(|value| canonical_scalar(value))
                .collect::<KryptoResult<Vec<_>>>()?,
        );
        let session = bcs_session(
            &[&input.sender_address, &input.token_address],
            &[chunk_count as u64],
            &[has_auditor],
        )?;
        sigma_prove(
            &profile.framework_address,
            input.chain_id,
            &profile.config.withdraw_protocol,
            &session,
            &profile.config.withdraw_type,
            &stmt,
            &witness,
            |s, w| withdraw_psi(s, w, chunk_count, has_auditor, profile.range_bit_width),
        )
    })();
    input.private_key.zeroize();
    input.new_randomness.iter_mut().for_each(Zeroize::zeroize);
    input.new_amount_chunks.zeroize();
    result
}

pub(crate) fn verify(
    profile: &ResolvedConfidentialProfile,
    input: ConfidentialWithdrawStatementBytes,
    proof: &ConfidentialSigmaProofBytes,
) -> KryptoResult<bool> {
    let (stmt, chunk_count, has_auditor) = withdraw_statement(
        profile,
        input.public_key,
        input.old_commitments,
        input.old_handles,
        input.new_commitments,
        input.new_handles,
        input.auditor_public_key,
        input.new_auditor_handles,
        input.amount,
    )?;
    let session = bcs_session(
        &[&input.sender_address, &input.token_address],
        &[chunk_count as u64],
        &[has_auditor],
    )?;
    sigma_verify(
        &profile.framework_address,
        input.chain_id,
        &profile.config.withdraw_protocol,
        &session,
        &profile.config.withdraw_type,
        &stmt,
        proof,
        |s, w| withdraw_psi(s, w, chunk_count, has_auditor, profile.range_bit_width),
        |s| {
            withdraw_transform(
                s,
                chunk_count,
                has_auditor,
                input.amount,
                profile.range_bit_width,
            )
        },
    )
}
