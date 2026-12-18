// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Confidential Assets Sigma protocols (BCS Fiat-Shamir transcripts + prove/verify helpers).

pub mod key_rotation;
pub mod registration;
pub mod transfer;
pub mod withdraw;

use curve25519_dalek_ng::{ristretto::RistrettoPoint, scalar::Scalar};
use krypto_error::{KryptoError, KryptoResult};
use rand::thread_rng;
use sha2::{Digest, Sha512};

use super::{canonical_scalar, fixed, point, ConfidentialSigmaProofBytes};

#[derive(Clone)]
pub(crate) struct SigmaStatement {
    pub(crate) points: Vec<RistrettoPoint>,
    pub(crate) compressed_points: Vec<Vec<u8>>,
    pub(crate) scalars: Vec<Vec<u8>>,
}

pub(crate) fn statement(
    compressed_points: Vec<Vec<u8>>,
    scalars: Vec<Vec<u8>>,
) -> KryptoResult<SigmaStatement> {
    let points = compressed_points
        .iter()
        .map(|value| point(value))
        .collect::<KryptoResult<Vec<_>>>()?;
    for scalar in &scalars {
        canonical_scalar(scalar)?;
    }
    Ok(SigmaStatement {
        points,
        compressed_points,
        scalars,
    })
}

fn uleb128(mut value: usize, output: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            return;
        }
    }
}

fn bcs_bytes(bytes: &[u8], output: &mut Vec<u8>) {
    uleb128(bytes.len(), output);
    output.extend_from_slice(bytes);
}

fn bcs_byte_vectors(values: &[Vec<u8>], output: &mut Vec<u8>) {
    uleb128(values.len(), output);
    for value in values {
        bcs_bytes(value, output);
    }
}

fn bcs_domain_separator(
    framework_address: &[u8; 32],
    chain_id: u8,
    protocol_id: &[u8],
    session_id: &[u8],
    output: &mut Vec<u8>,
) {
    uleb128(0, output); // DomainSeparator::V1
    output.extend_from_slice(framework_address);
    output.push(chain_id);
    bcs_bytes(protocol_id, output);
    bcs_bytes(session_id, output);
}

pub(crate) fn bcs_session(
    addresses: &[&[u8]],
    u64s: &[u64],
    bools: &[bool],
) -> KryptoResult<Vec<u8>> {
    let mut output = Vec::new();
    for address in addresses {
        if address.len() != 32 {
            return Err(KryptoError::InputLengthWrong(32));
        }
        output.extend_from_slice(address);
    }
    for value in u64s {
        output.extend_from_slice(&value.to_le_bytes());
    }
    for value in bools {
        output.push(u8::from(*value));
    }
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sigma_challenge(
    framework_address: &[u8; 32],
    chain_id: u8,
    protocol_id: &str,
    session_id: &[u8],
    type_name: &str,
    stmt: &SigmaStatement,
    commitment: &[Vec<u8>],
    witness_count: usize,
) -> KryptoResult<Scalar> {
    if commitment.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    let mut inputs = Vec::new();
    bcs_domain_separator(
        framework_address,
        chain_id,
        protocol_id.as_bytes(),
        session_id,
        &mut inputs,
    );
    bcs_bytes(type_name.as_bytes(), &mut inputs);
    inputs.extend_from_slice(&(witness_count as u64).to_le_bytes());
    bcs_byte_vectors(&stmt.compressed_points, &mut inputs);
    bcs_byte_vectors(&stmt.scalars, &mut inputs);
    bcs_byte_vectors(commitment, &mut inputs);

    let seed = Sha512::digest(&inputs);
    let mut challenge_input = Vec::with_capacity(seed.len() + 1);
    challenge_input.extend_from_slice(&seed);
    challenge_input.push(0);
    let hash = Sha512::digest(&challenge_input);
    Ok(Scalar::from_bytes_mod_order_wide(&fixed::<64>(&hash)?))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sigma_prove<F>(
    framework_address: &[u8; 32],
    chain_id: u8,
    protocol_id: &str,
    session_id: &[u8],
    type_name: &str,
    stmt: &SigmaStatement,
    witness: &[Scalar],
    psi: F,
) -> KryptoResult<ConfidentialSigmaProofBytes>
where
    F: Fn(&SigmaStatement, &[Scalar]) -> Vec<RistrettoPoint>,
{
    if witness.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    let alpha = (0..witness.len())
        .map(|_| Scalar::random(&mut thread_rng()))
        .collect::<Vec<_>>();
    let commitment = psi(stmt, &alpha)
        .into_iter()
        .map(|value| value.compress().to_bytes().to_vec())
        .collect::<Vec<_>>();
    let challenge = sigma_challenge(
        framework_address,
        chain_id,
        protocol_id,
        session_id,
        type_name,
        stmt,
        &commitment,
        witness.len(),
    )?;
    let response = alpha
        .iter()
        .zip(witness)
        .map(|(a, w)| (a + challenge * w).to_bytes().to_vec())
        .collect();
    Ok(ConfidentialSigmaProofBytes {
        commitment,
        response,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sigma_verify<F, T>(
    framework_address: &[u8; 32],
    chain_id: u8,
    protocol_id: &str,
    session_id: &[u8],
    type_name: &str,
    stmt: &SigmaStatement,
    proof: &ConfidentialSigmaProofBytes,
    psi: F,
    transform: T,
) -> KryptoResult<bool>
where
    F: Fn(&SigmaStatement, &[Scalar]) -> Vec<RistrettoPoint>,
    T: Fn(&SigmaStatement) -> Vec<RistrettoPoint>,
{
    if proof.commitment.is_empty() || proof.response.is_empty() {
        return Ok(false);
    }
    let commitment = proof
        .commitment
        .iter()
        .map(|value| point(value))
        .collect::<KryptoResult<Vec<_>>>()?;
    let response = proof
        .response
        .iter()
        .map(|value| canonical_scalar(value))
        .collect::<KryptoResult<Vec<_>>>()?;
    let challenge = sigma_challenge(
        framework_address,
        chain_id,
        protocol_id,
        session_id,
        type_name,
        stmt,
        &proof.commitment,
        response.len(),
    )?;
    let left = psi(stmt, &response);
    let targets = transform(stmt);
    if left.len() != commitment.len() || targets.len() != commitment.len() {
        return Ok(false);
    }
    Ok(left
        .iter()
        .zip(commitment.iter().zip(targets))
        .all(|(l, (c, t))| *l == c + t * challenge))
}

#[cfg(test)]
mod tests {
    use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
    use curve25519_dalek_ng::{
        constants::RISTRETTO_BASEPOINT_POINT,
        ristretto::{CompressedRistretto, RistrettoPoint},
        scalar::Scalar,
        traits::Identity,
    };
    use merlin::Transcript;

    use super::*;
    use crate::confidential::elgamal::{combine, encrypt_zero_randomness};
    use crate::confidential::profiles::{
        ConfidentialAssetConfig, ConfidentialAssetPreset, APTOS_FRAMEWORK_ADDRESS,
        APTOS_REGISTRATION_PROTOCOL, APTOS_REGISTRATION_TYPE,
    };
    use crate::confidential::{
        point, ConfidentialAssetScheme, ConfidentialTransferProofInputBytes,
        ConfidentialTransferStatementBytes, ConfidentialWithdrawProofInputBytes,
        ConfidentialWithdrawStatementBytes,
    };

    fn address(last: u8) -> Vec<u8> {
        let mut value = vec![0; 32];
        value[31] = last;
        value
    }

    fn random_scalars(count: usize) -> Vec<Scalar> {
        (0..count)
            .map(|_| Scalar::random(&mut thread_rng()))
            .collect()
    }

    fn commitments(
        blinding_base: &RistrettoPoint,
        values: &[u64],
        randomness: &[Scalar],
    ) -> Vec<Vec<u8>> {
        values
            .iter()
            .zip(randomness)
            .map(|(value, random)| {
                (RISTRETTO_BASEPOINT_POINT * Scalar::from(*value) + *blinding_base * random)
                    .compress()
                    .to_bytes()
                    .to_vec()
            })
            .collect()
    }

    fn handles(public_key: &[u8], randomness: &[Scalar]) -> Vec<Vec<u8>> {
        let public = point(public_key).unwrap();
        randomness
            .iter()
            .map(|random| (public * random).compress().to_bytes().to_vec())
            .collect()
    }

    fn custom_profile_config() -> ConfidentialAssetConfig {
        let uniform: [u8; 64] = Sha512::digest(b"CustomChain/BlindingBase").into();
        let custom_base = RistrettoPoint::from_uniform_bytes(&uniform)
            .compress()
            .to_bytes()
            .to_vec();
        ConfidentialAssetConfig {
            blinding_base_point: custom_base,
            range_proof_domain: b"CustomChain/BulletproofRangeProof".to_vec(),
            range_bit_width: 32,
            framework_address: address(0x42),
            registration_protocol: "CustomChain/RegistrationV1".to_string(),
            registration_type: "0x42::sigma::Registration".to_string(),
            key_rotation_protocol: "CustomChain/KeyRotationV1".to_string(),
            key_rotation_type: "0x42::sigma::KeyRotation".to_string(),
            withdraw_protocol: "CustomChain/WithdrawV1".to_string(),
            withdraw_type: "0x42::sigma::Withdrawal".to_string(),
            transfer_protocol: "CustomChain/TransferV1".to_string(),
            transfer_type: "0x42::sigma::Transfer".to_string(),
        }
    }

    #[test]
    fn aptos_registration_fiat_shamir_matches_official_sdk_vector() {
        let aptos = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let sender = address(7);
        let token = address(9);
        let session = bcs_session(&[&sender, &token], &[], &[]).unwrap();
        let stmt = statement(
            vec![
                aptos.config().blinding_base_point,
                RISTRETTO_BASEPOINT_POINT.compress().to_bytes().to_vec(),
            ],
            vec![],
        )
        .unwrap();
        let commitment = vec![(RISTRETTO_BASEPOINT_POINT * Scalar::from(2u64))
            .compress()
            .to_bytes()
            .to_vec()];

        let challenge = sigma_challenge(
            &APTOS_FRAMEWORK_ADDRESS,
            2,
            APTOS_REGISTRATION_PROTOCOL,
            &session,
            APTOS_REGISTRATION_TYPE,
            &stmt,
            &commitment,
            1,
        )
        .unwrap();

        assert_eq!(
            challenge.to_bytes(),
            [
                0x41, 0x9b, 0xf7, 0x28, 0x73, 0xc4, 0xc5, 0x90, 0xa2, 0xfb, 0xd0, 0x08, 0x68, 0xc1,
                0x7a, 0xa4, 0xbc, 0xed, 0xa1, 0x11, 0xd0, 0xff, 0xfa, 0x3f, 0xac, 0x71, 0x59, 0x43,
                0xdb, 0x96, 0x3b, 0x0f,
            ],
        );
    }

    #[test]
    fn twisted_elgamal_round_trip_and_homomorphism() {
        let scheme = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let pair = scheme.generate_keypair();
        assert_eq!(
            scheme
                .public_key_from_private(pair.private_key.clone())
                .unwrap(),
            pair.public_key
        );

        let encrypted = scheme.encrypt(&pair.public_key, 12_345, None).unwrap();
        assert_eq!(
            scheme
                .decrypt(
                    pair.private_key.clone(),
                    &encrypted.commitment,
                    &encrypted.handle,
                    16,
                )
                .unwrap(),
            12_345,
        );

        let delta = encrypt_zero_randomness(55);
        let combined = combine(
            &encrypted.commitment,
            &encrypted.handle,
            &delta.commitment,
            &delta.handle,
            false,
        )
        .unwrap();
        assert_eq!(
            scheme
                .decrypt(pair.private_key, &combined.commitment, &combined.handle, 16)
                .unwrap(),
            12_400,
        );
    }

    #[test]
    fn aptos_range_proof_round_trip() {
        let scheme = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let values = vec![1, 2, 65_535, 0];
        let blindings = (0..values.len())
            .map(|_| Scalar::random(&mut thread_rng()).to_bytes().to_vec())
            .collect();
        let range = scheme.range_prove(&values, blindings).unwrap();
        assert!(scheme
            .range_verify(&range.proof, &range.commitments)
            .unwrap());

        let mut invalid = range.proof;
        let middle = invalid.len() / 2;
        invalid[middle] ^= 1;
        assert!(!scheme
            .range_verify(
                &invalid,
                &[
                    encrypt_zero_randomness(1).commitment,
                    encrypt_zero_randomness(2).commitment,
                    encrypt_zero_randomness(65_535).commitment,
                    encrypt_zero_randomness(0).commitment,
                ],
            )
            .unwrap_or(false));
    }

    #[test]
    fn custom_range_proof_matches_direct_merlin_and_supports_32_bits() {
        let aptos = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let cfg = custom_profile_config();
        let custom = ConfidentialAssetScheme::from_config(cfg.clone()).unwrap();

        let values = vec![100_000u64, 1_000_000u64];
        let blindings = (0..values.len())
            .map(|_| Scalar::random(&mut thread_rng()).to_bytes().to_vec())
            .collect();
        let range = custom.range_prove(&values, blindings).unwrap();
        assert!(custom
            .range_verify(&range.proof, &range.commitments)
            .unwrap());
        // Cross-domain rejection: Aptos expects 16 bits + Aptos Merlin domain + Aptos blinding base.
        assert!(!aptos
            .range_verify(&range.proof, &range.commitments)
            .unwrap());

        // Wire compatibility check: direct `merlin::Transcript::new(b"CustomChain/BulletproofRangeProof")`
        let proof = RangeProof::from_bytes(&range.proof).unwrap();
        let commitments = range
            .commitments
            .iter()
            .map(|b| CompressedRistretto::from_slice(b))
            .collect::<Vec<_>>();
        let mut transcript = Transcript::new(b"CustomChain/BulletproofRangeProof");
        let gens = BulletproofGens::new(64, 16);
        let pc_gens = PedersenGens {
            B: RISTRETTO_BASEPOINT_POINT,
            B_blinding: point(&cfg.blinding_base_point).unwrap(),
        };
        assert!(proof
            .verify_multiple(&gens, &pc_gens, &mut transcript, &commitments, 32)
            .is_ok());
    }

    #[test]
    fn registration_and_key_rotation_round_trip_for_aptos_and_custom_profiles() {
        let aptos = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let custom = ConfidentialAssetScheme::from_config(custom_profile_config()).unwrap();

        for scheme in [&aptos, &custom] {
            let current = scheme.generate_keypair();
            let next = scheme.generate_keypair();
            let sender = address(7);
            let token = address(9);

            let reg = scheme
                .registration_prove(current.private_key.clone(), &sender, &token, 2)
                .unwrap();
            assert!(scheme
                .registration_verify(&current.public_key, &sender, &token, 2, &reg)
                .unwrap());
            assert!(!scheme
                .registration_verify(&current.public_key, &sender, &address(10), 2, &reg)
                .unwrap());

            let old_randomness = random_scalars(8);
            let old_handles = handles(&current.public_key, &old_randomness);
            let rotation = scheme
                .key_rotation_prove(
                    current.private_key,
                    next.private_key,
                    old_handles.clone(),
                    &sender,
                    &token,
                    2,
                )
                .unwrap();
            assert_eq!(rotation.new_public_key, next.public_key);
            assert!(scheme
                .key_rotation_verify(
                    current.public_key,
                    rotation.new_public_key,
                    old_handles,
                    rotation.new_handles,
                    &sender,
                    &token,
                    2,
                    &rotation.proof,
                )
                .unwrap());
        }

        // Cross-domain rejection between Aptos and custom registration.
        let kp = aptos.generate_keypair();
        let sender = address(7);
        let token = address(9);
        let reg_aptos = aptos
            .registration_prove(kp.private_key, &sender, &token, 2)
            .unwrap();
        assert!(!custom
            .registration_verify(&kp.public_key, &sender, &token, 2, &reg_aptos)
            .unwrap());
    }

    #[test]
    fn withdraw_sigma_round_trip_for_aptos_and_custom_profiles() {
        let aptos = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let custom = ConfidentialAssetScheme::from_config(custom_profile_config()).unwrap();

        for (scheme, new_val) in [(&aptos, 99u64), (&custom, 100_000u64)] {
            let blinding_base = point(&scheme.config().blinding_base_point).unwrap();
            let sender_pair = scheme.generate_keypair();
            let auditor_pair = scheme.generate_keypair();
            let sender = address(11);
            let token = address(12);
            let old_values = vec![new_val + 1, 1];
            let new_values = vec![new_val, 1];
            let old_randomness = random_scalars(2);
            let new_randomness = random_scalars(2);
            let old_commitments = commitments(&blinding_base, &old_values, &old_randomness);
            let old_handles = handles(&sender_pair.public_key, &old_randomness);
            let new_commitments = commitments(&blinding_base, &new_values, &new_randomness);
            let new_handles = handles(&sender_pair.public_key, &new_randomness);
            let auditor_handles = handles(&auditor_pair.public_key, &new_randomness);

            let proof = scheme
                .withdraw_prove(ConfidentialWithdrawProofInputBytes {
                    private_key: sender_pair.private_key,
                    sender_address: sender.clone(),
                    token_address: token.clone(),
                    chain_id: 2,
                    amount: 1,
                    old_commitments: old_commitments.clone(),
                    old_handles: old_handles.clone(),
                    new_commitments: new_commitments.clone(),
                    new_handles: new_handles.clone(),
                    new_amount_chunks: new_values,
                    new_randomness: new_randomness
                        .iter()
                        .map(|value| value.to_bytes().to_vec())
                        .collect(),
                    auditor_public_key: Some(auditor_pair.public_key.clone()),
                    new_auditor_handles: auditor_handles.clone(),
                })
                .unwrap();
            assert!(scheme
                .withdraw_verify(
                    ConfidentialWithdrawStatementBytes {
                        sender_address: sender,
                        token_address: token,
                        chain_id: 2,
                        amount: 1,
                        public_key: sender_pair.public_key,
                        old_commitments,
                        old_handles,
                        new_commitments,
                        new_handles,
                        auditor_public_key: Some(auditor_pair.public_key),
                        new_auditor_handles: auditor_handles,
                    },
                    &proof,
                )
                .unwrap());
        }
    }

    #[test]
    fn transfer_sigma_round_trip_for_aptos_and_custom_profiles() {
        let aptos = ConfidentialAssetScheme::from_preset(ConfidentialAssetPreset::Aptos);
        let custom = ConfidentialAssetScheme::from_config(custom_profile_config()).unwrap();

        for scheme in [&aptos, &custom] {
            let blinding_base = point(&scheme.config().blinding_base_point).unwrap();
            let sender_pair = scheme.generate_keypair();
            let recipient_pair = scheme.generate_keypair();
            let voluntary_pair = scheme.generate_keypair();
            let effective_pair = scheme.generate_keypair();
            let old_values = vec![100, 1];
            let new_values = vec![90, 1];
            let transfer_values = vec![10, 0];
            let old_randomness = random_scalars(2);
            let new_randomness = random_scalars(2);
            let transfer_randomness = random_scalars(2);
            let old_commitments = commitments(&blinding_base, &old_values, &old_randomness);
            let old_handles = handles(&sender_pair.public_key, &old_randomness);
            let new_commitments = commitments(&blinding_base, &new_values, &new_randomness);
            let new_handles = handles(&sender_pair.public_key, &new_randomness);
            let transfer_commitments =
                commitments(&blinding_base, &transfer_values, &transfer_randomness);
            let transfer_sender_handles = handles(&sender_pair.public_key, &transfer_randomness);
            let transfer_recipient_handles =
                handles(&recipient_pair.public_key, &transfer_randomness);
            let effective_new_handles = handles(&effective_pair.public_key, &new_randomness);
            let mut auditor_transfer_handles =
                handles(&voluntary_pair.public_key, &transfer_randomness);
            auditor_transfer_handles
                .extend(handles(&effective_pair.public_key, &transfer_randomness));
            let auditor_public_keys = vec![
                voluntary_pair.public_key.clone(),
                effective_pair.public_key.clone(),
            ];
            let sender = address(13);
            let recipient = address(14);
            let token = address(15);

            let proof = scheme
                .transfer_prove(ConfidentialTransferProofInputBytes {
                    private_key: sender_pair.private_key,
                    sender_address: sender.clone(),
                    recipient_address: recipient.clone(),
                    token_address: token.clone(),
                    chain_id: 2,
                    recipient_public_key: recipient_pair.public_key.clone(),
                    old_commitments: old_commitments.clone(),
                    old_handles: old_handles.clone(),
                    new_commitments: new_commitments.clone(),
                    new_handles: new_handles.clone(),
                    new_amount_chunks: new_values,
                    new_randomness: new_randomness
                        .iter()
                        .map(|value| value.to_bytes().to_vec())
                        .collect(),
                    transfer_commitments: transfer_commitments.clone(),
                    transfer_sender_handles: transfer_sender_handles.clone(),
                    transfer_recipient_handles: transfer_recipient_handles.clone(),
                    transfer_amount_chunks: transfer_values,
                    transfer_randomness: transfer_randomness
                        .iter()
                        .map(|value| value.to_bytes().to_vec())
                        .collect(),
                    has_effective_auditor: true,
                    auditor_public_keys: auditor_public_keys.clone(),
                    effective_new_balance_handles: effective_new_handles.clone(),
                    auditor_transfer_handles: auditor_transfer_handles.clone(),
                })
                .unwrap();
            assert!(scheme
                .transfer_verify(
                    ConfidentialTransferStatementBytes {
                        sender_address: sender,
                        recipient_address: recipient,
                        token_address: token,
                        chain_id: 2,
                        sender_public_key: sender_pair.public_key,
                        recipient_public_key: recipient_pair.public_key,
                        old_commitments,
                        old_handles,
                        new_commitments,
                        new_handles,
                        transfer_commitments,
                        transfer_sender_handles,
                        transfer_recipient_handles,
                        has_effective_auditor: true,
                        auditor_public_keys,
                        effective_new_balance_handles: effective_new_handles,
                        auditor_transfer_handles,
                    },
                    &proof,
                )
                .unwrap());
        }
    }

    #[test]
    fn rejects_invalid_confidential_configs() {
        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.blinding_base_point = RistrettoPoint::identity().compress().to_bytes().to_vec();
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());

        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.blinding_base_point = RISTRETTO_BASEPOINT_POINT.compress().to_bytes().to_vec();
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());

        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.range_bit_width = 12;
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());

        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.range_proof_domain.clear();
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());

        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.range_proof_domain = vec![b'x'; 257];
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());

        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.framework_address = vec![1; 31];
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());

        let mut cfg = ConfidentialAssetPreset::Aptos.config();
        cfg.transfer_protocol.clear();
        assert!(ConfidentialAssetScheme::from_config(cfg).is_err());
    }
}
