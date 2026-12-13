// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Confidential-asset transfer sigma protocol (all auditor modes).

use curve25519_dalek_ng::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::RistrettoPoint,
    scalar::Scalar,
    traits::Identity,
};
use krypto_error::{KryptoError, KryptoResult};
use zeroize::Zeroize;

use super::{sigma_prove, sigma_verify, statement, SigmaStatement};
use crate::confidential::{
    canonical_scalar, chunk_powers, nonzero_canonical_scalar,
    profiles::ResolvedConfidentialProfile, ConfidentialSigmaProofBytes,
    ConfidentialTransferProofInputBytes, ConfidentialTransferStatementBytes,
};

fn transfer_session(
    sender: &[u8],
    recipient: &[u8],
    token: &[u8],
    available_chunks: usize,
    transfer_chunks: usize,
    has_effective_auditor: bool,
    voluntary_auditors: usize,
) -> KryptoResult<Vec<u8>> {
    for address in [sender, recipient, token] {
        if address.len() != 32 {
            return Err(KryptoError::InputLengthWrong(32));
        }
    }
    let mut output = Vec::new();
    output.extend_from_slice(sender);
    output.extend_from_slice(recipient);
    output.extend_from_slice(token);
    output.extend_from_slice(&(available_chunks as u64).to_le_bytes());
    output.extend_from_slice(&(transfer_chunks as u64).to_le_bytes());
    output.push(u8::from(has_effective_auditor));
    output.extend_from_slice(&(voluntary_auditors as u64).to_le_bytes());
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
fn transfer_psi(
    stmt: &SigmaStatement,
    witness: &[Scalar],
    available_chunks: usize,
    transfer_chunks: usize,
    has_effective_auditor: bool,
    voluntary_auditors: usize,
    bit_width: u8,
) -> Vec<RistrettoPoint> {
    let private = witness[0];
    let new_amounts = &witness[1..1 + available_chunks];
    let new_randomness = &witness[1 + available_chunks..1 + 2 * available_chunks];
    let transfer_amounts =
        &witness[1 + 2 * available_chunks..1 + 2 * available_chunks + transfer_chunks];
    let transfer_randomness = &witness[1 + 2 * available_chunks + transfer_chunks
        ..1 + 2 * available_chunks + 2 * transfer_chunks];
    let base = stmt.points[0];
    let hash_base = stmt.points[1];
    let sender_public = stmt.points[2];
    let recipient_public = stmt.points[3];
    let old_handles_start = 4 + available_chunks;
    let effective_start = 4 + 4 * available_chunks + 3 * transfer_chunks;
    let voluntary_start = effective_start
        + if has_effective_auditor {
            1 + available_chunks + transfer_chunks
        } else {
            0
        };

    let mut output = vec![sender_public * private];
    for index in 0..available_chunks {
        output.push(base * new_amounts[index] + hash_base * new_randomness[index]);
    }
    for random in new_randomness {
        output.push(sender_public * random);
    }
    if has_effective_auditor {
        let effective_public = stmt.points[effective_start];
        for random in new_randomness {
            output.push(effective_public * random);
        }
    }

    let available_powers = chunk_powers(available_chunks, bit_width);
    let transfer_powers = chunk_powers(transfer_chunks, bit_width);
    let mut balance = RistrettoPoint::identity();
    for index in 0..available_chunks {
        balance += stmt.points[old_handles_start + index] * (private * available_powers[index]);
        balance += base * (new_amounts[index] * available_powers[index]);
    }
    for index in 0..transfer_chunks {
        balance += base * (transfer_amounts[index] * transfer_powers[index]);
    }
    output.push(balance);

    for index in 0..transfer_chunks {
        output.push(base * transfer_amounts[index] + hash_base * transfer_randomness[index]);
    }
    for random in transfer_randomness {
        output.push(sender_public * random);
    }
    for random in transfer_randomness {
        output.push(recipient_public * random);
    }
    if has_effective_auditor {
        let effective_public = stmt.points[effective_start];
        for random in transfer_randomness {
            output.push(effective_public * random);
        }
    }
    for auditor in 0..voluntary_auditors {
        let public = stmt.points[voluntary_start + auditor * (1 + transfer_chunks)];
        for random in transfer_randomness {
            output.push(public * random);
        }
    }
    output
}

fn transfer_transform(
    stmt: &SigmaStatement,
    available_chunks: usize,
    transfer_chunks: usize,
    has_effective_auditor: bool,
    voluntary_auditors: usize,
    bit_width: u8,
) -> Vec<RistrettoPoint> {
    let new_commitments_start = 4 + 2 * available_chunks;
    let new_handles_start = 4 + 3 * available_chunks;
    let transfer_commitments_start = 4 + 4 * available_chunks;
    let sender_handles_start = transfer_commitments_start + transfer_chunks;
    let recipient_handles_start = sender_handles_start + transfer_chunks;
    let effective_start = recipient_handles_start + transfer_chunks;
    let voluntary_start = effective_start
        + if has_effective_auditor {
            1 + available_chunks + transfer_chunks
        } else {
            0
        };
    let mut output = vec![stmt.points[1]];
    output.extend_from_slice(
        &stmt.points[new_commitments_start..new_commitments_start + available_chunks],
    );
    output
        .extend_from_slice(&stmt.points[new_handles_start..new_handles_start + available_chunks]);
    if has_effective_auditor {
        output.extend_from_slice(
            &stmt.points[effective_start + 1..effective_start + 1 + available_chunks],
        );
    }
    let powers = chunk_powers(available_chunks, bit_width);
    let mut balance = RistrettoPoint::identity();
    for (point, power) in stmt.points[4..4 + available_chunks]
        .iter()
        .zip(&powers[..available_chunks])
    {
        balance += point * power;
    }
    output.push(balance);
    output.extend_from_slice(
        &stmt.points[transfer_commitments_start..transfer_commitments_start + transfer_chunks],
    );
    output.extend_from_slice(
        &stmt.points[sender_handles_start..sender_handles_start + transfer_chunks],
    );
    output.extend_from_slice(
        &stmt.points[recipient_handles_start..recipient_handles_start + transfer_chunks],
    );
    if has_effective_auditor {
        let handles_start = effective_start + 1 + available_chunks;
        output.extend_from_slice(&stmt.points[handles_start..handles_start + transfer_chunks]);
    }
    for auditor in 0..voluntary_auditors {
        let handles_start = voluntary_start + auditor * (1 + transfer_chunks) + 1;
        output.extend_from_slice(&stmt.points[handles_start..handles_start + transfer_chunks]);
    }
    output
}

#[allow(clippy::too_many_arguments)]
fn transfer_statement(
    profile: &ResolvedConfidentialProfile,
    sender_public_key: Vec<u8>,
    recipient_public_key: Vec<u8>,
    old_commitments: Vec<Vec<u8>>,
    old_handles: Vec<Vec<u8>>,
    new_commitments: Vec<Vec<u8>>,
    new_handles: Vec<Vec<u8>>,
    transfer_commitments: Vec<Vec<u8>>,
    transfer_sender_handles: Vec<Vec<u8>>,
    transfer_recipient_handles: Vec<Vec<u8>>,
    has_effective_auditor: bool,
    auditor_public_keys: Vec<Vec<u8>>,
    effective_new_balance_handles: Vec<Vec<u8>>,
    auditor_transfer_handles: Vec<Vec<u8>>,
) -> KryptoResult<(SigmaStatement, usize, usize, usize)> {
    let available_chunks = old_commitments.len();
    let transfer_chunks = transfer_commitments.len();
    if available_chunks == 0
        || transfer_chunks == 0
        || old_handles.len() != available_chunks
        || new_commitments.len() != available_chunks
        || new_handles.len() != available_chunks
        || transfer_sender_handles.len() != transfer_chunks
        || transfer_recipient_handles.len() != transfer_chunks
        || (has_effective_auditor && auditor_public_keys.is_empty())
        || (has_effective_auditor && effective_new_balance_handles.len() != available_chunks)
        || (!has_effective_auditor && !effective_new_balance_handles.is_empty())
        || auditor_transfer_handles.len() != auditor_public_keys.len() * transfer_chunks
    {
        return Err(KryptoError::InvalidInput);
    }
    let voluntary_auditors = auditor_public_keys.len() - usize::from(has_effective_auditor);
    let mut compressed = vec![
        RISTRETTO_BASEPOINT_POINT.compress().to_bytes().to_vec(),
        profile.blinding_base_compressed.to_vec(),
        sender_public_key,
        recipient_public_key,
    ];
    compressed.extend(old_commitments);
    compressed.extend(old_handles);
    compressed.extend(new_commitments);
    compressed.extend(new_handles);
    compressed.extend(transfer_commitments);
    compressed.extend(transfer_sender_handles);
    compressed.extend(transfer_recipient_handles);
    if has_effective_auditor {
        let effective = auditor_public_keys.len() - 1;
        compressed.push(auditor_public_keys[effective].clone());
        compressed.extend(effective_new_balance_handles);
        compressed.extend_from_slice(
            &auditor_transfer_handles
                [effective * transfer_chunks..(effective + 1) * transfer_chunks],
        );
    }
    for auditor in 0..voluntary_auditors {
        compressed.push(auditor_public_keys[auditor].clone());
        compressed.extend_from_slice(
            &auditor_transfer_handles[auditor * transfer_chunks..(auditor + 1) * transfer_chunks],
        );
    }
    Ok((
        statement(compressed, vec![])?,
        available_chunks,
        transfer_chunks,
        voluntary_auditors,
    ))
}

pub(crate) fn prove(
    profile: &ResolvedConfidentialProfile,
    mut input: ConfidentialTransferProofInputBytes,
) -> KryptoResult<ConfidentialSigmaProofBytes> {
    let result = (|| {
        let private = nonzero_canonical_scalar(&input.private_key)?;
        let sender_public = (profile.blinding_base_point * private.invert())
            .compress()
            .to_bytes()
            .to_vec();
        let (stmt, available_chunks, transfer_chunks, voluntary_auditors) = transfer_statement(
            profile,
            sender_public,
            input.recipient_public_key,
            input.old_commitments,
            input.old_handles,
            input.new_commitments,
            input.new_handles,
            input.transfer_commitments,
            input.transfer_sender_handles,
            input.transfer_recipient_handles,
            input.has_effective_auditor,
            input.auditor_public_keys,
            input.effective_new_balance_handles,
            input.auditor_transfer_handles,
        )?;
        if input.new_amount_chunks.len() != available_chunks
            || input.new_randomness.len() != available_chunks
            || input.transfer_amount_chunks.len() != transfer_chunks
            || input.transfer_randomness.len() != transfer_chunks
            || input
                .new_amount_chunks
                .iter()
                .chain(&input.transfer_amount_chunks)
                .any(|value| !profile.value_in_range(*value))
        {
            return Err(KryptoError::InvalidInput);
        }
        let mut witness = Vec::with_capacity(1 + 2 * available_chunks + 2 * transfer_chunks);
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
        witness.extend(
            input
                .transfer_amount_chunks
                .iter()
                .map(|value| Scalar::from(*value)),
        );
        witness.extend(
            input
                .transfer_randomness
                .iter()
                .map(|value| canonical_scalar(value))
                .collect::<KryptoResult<Vec<_>>>()?,
        );
        let session = transfer_session(
            &input.sender_address,
            &input.recipient_address,
            &input.token_address,
            available_chunks,
            transfer_chunks,
            input.has_effective_auditor,
            voluntary_auditors,
        )?;
        sigma_prove(
            &profile.framework_address,
            input.chain_id,
            &profile.config.transfer_protocol,
            &session,
            &profile.config.transfer_type,
            &stmt,
            &witness,
            |s, w| {
                transfer_psi(
                    s,
                    w,
                    available_chunks,
                    transfer_chunks,
                    input.has_effective_auditor,
                    voluntary_auditors,
                    profile.range_bit_width,
                )
            },
        )
    })();
    input.private_key.zeroize();
    input.new_randomness.iter_mut().for_each(Zeroize::zeroize);
    input
        .transfer_randomness
        .iter_mut()
        .for_each(Zeroize::zeroize);
    input.new_amount_chunks.zeroize();
    input.transfer_amount_chunks.zeroize();
    result
}

pub(crate) fn verify(
    profile: &ResolvedConfidentialProfile,
    input: ConfidentialTransferStatementBytes,
    proof: &ConfidentialSigmaProofBytes,
) -> KryptoResult<bool> {
    let (stmt, available_chunks, transfer_chunks, voluntary_auditors) = transfer_statement(
        profile,
        input.sender_public_key,
        input.recipient_public_key,
        input.old_commitments,
        input.old_handles,
        input.new_commitments,
        input.new_handles,
        input.transfer_commitments,
        input.transfer_sender_handles,
        input.transfer_recipient_handles,
        input.has_effective_auditor,
        input.auditor_public_keys,
        input.effective_new_balance_handles,
        input.auditor_transfer_handles,
    )?;
    let session = transfer_session(
        &input.sender_address,
        &input.recipient_address,
        &input.token_address,
        available_chunks,
        transfer_chunks,
        input.has_effective_auditor,
        voluntary_auditors,
    )?;
    sigma_verify(
        &profile.framework_address,
        input.chain_id,
        &profile.config.transfer_protocol,
        &session,
        &profile.config.transfer_type,
        &stmt,
        proof,
        |s, w| {
            transfer_psi(
                s,
                w,
                available_chunks,
                transfer_chunks,
                input.has_effective_auditor,
                voluntary_auditors,
                profile.range_bit_width,
            )
        },
        |s| {
            transfer_transform(
                s,
                available_chunks,
                transfer_chunks,
                input.has_effective_auditor,
                voluntary_auditors,
                profile.range_bit_width,
            )
        },
    )
}
