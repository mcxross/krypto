// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Aptos batch encryption for encrypted transaction payloads.
//!
//! Uses Aptos Core's Arkworks 0.5 fork via `[patch.crates-io]` in the workspace root so
//! hash-to-field output is wire-compatible with Aptos validators.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes128Gcm, Nonce,
};
use aptos_ark_bls12_381::{
    g1::Config as G1Config, Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective,
};
use aptos_ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::Pairing,
    AffineRepr, CurveGroup,
};
use aptos_ark_ff::field_hashers::{DefaultFieldHasher, HashToField};
use aptos_ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use aptos_ark_std::UniformRand;
use hmac::{Hmac, Mac};
use krypto_core::ed25519;
use krypto_error::{KryptoError, KryptoResult};
use rand::{thread_rng, RngCore};
use sha2::Sha256;
use zeroize::Zeroize;

const G2_LENGTH: usize = 96;
const FR_LENGTH: usize = 32;
const SYMMETRIC_KEY_LENGTH: usize = 16;
const GCM_NONCE_LENGTH: usize = 12;
const HKDF_SALT: &[u8] = b"APTOS_BATCH_ENCRYPTION_OTP";
const ID_HASH_DST: &[u8] = b"APTOS_BATCH_ENCRYPTION_HASH_ID";
const HASH_G2_ELEMENT_DST: &[u8] = b"APTOS_BATCH_ENCRYPTION_HASH_G2_ELEMENT";

type G1Hasher = MapToCurveBasedHasher<G1Projective, DefaultFieldHasher<Sha256>, WBMap<G1Config>>;

/// Encrypts already-BCS-encoded Aptos transaction plaintext and associated data with the
/// node-advertised BCS encryption key.
pub fn encrypt(
    encryption_key_bcs: &[u8],
    plaintext_bcs: &[u8],
    associated_data_bcs: &[u8],
) -> KryptoResult<Vec<u8>> {
    if plaintext_bcs.is_empty() || associated_data_bcs.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    let (sig_mpk_g2, tau_g2) = parse_encryption_key(encryption_key_bcs)?;
    let mut rng = thread_rng();

    let kp = ed25519::generate_keypair();
    let verification_key = kp.public_key;

    let mut id_preimage = Vec::with_capacity(verification_key.len() + associated_data_bcs.len());
    id_preimage.extend_from_slice(&verification_key);
    id_preimage.extend_from_slice(associated_data_bcs);
    let id = hash_to_fr(&id_preimage);

    let r = [Fr::rand(&mut rng), Fr::rand(&mut rng)];
    let hashed_encryption_key = hash_g2_element(&sig_mpk_g2)?;
    let generator = G2Affine::generator();
    let ct_g2 = [
        (generator * r[0] + sig_mpk_g2 * r[1]).into_affine(),
        ((generator * id - G2Projective::from(tau_g2)) * r[0]).into_affine(),
        (-(generator * r[1])).into_affine(),
    ];

    let otp_source = -Bls12_381::pairing(hashed_encryption_key, sig_mpk_g2) * r[1];
    let otp_source_bytes = canonical_bytes(&otp_source)?;
    let otp = derive_otp(&otp_source_bytes)?;

    let mut symmetric_key = [0u8; SYMMETRIC_KEY_LENGTH];
    rng.fill_bytes(&mut symmetric_key);
    let mut padded_key = [0u8; SYMMETRIC_KEY_LENGTH];
    for index in 0..SYMMETRIC_KEY_LENGTH {
        padded_key[index] = symmetric_key[index] ^ otp[index];
    }

    let mut nonce = [0u8; GCM_NONCE_LENGTH];
    rng.fill_bytes(&mut nonce);
    let cipher = Aes128Gcm::new_from_slice(&symmetric_key).map_err(|_| KryptoError::InvalidInput)?;
    let body = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext_bcs)
        .map_err(|_| KryptoError::General("Aptos batch encryption failed".to_string()))?;
    symmetric_key.zeroize();

    let id_bytes = canonical_bytes(&id)?;
    if id_bytes.len() != FR_LENGTH {
        return Err(KryptoError::General(
            "Unexpected BLS12-381 scalar encoding".to_string(),
        ));
    }
    let mut points_bytes = Vec::with_capacity(G2_LENGTH * 3);
    for point in &ct_g2 {
        let encoded = canonical_bytes(point)?;
        if encoded.len() != G2_LENGTH {
            return Err(KryptoError::General(
                "Unexpected BLS12-381 G2 encoding".to_string(),
            ));
        }
        points_bytes.extend_from_slice(&encoded);
    }

    let mut bibe_ciphertext = Vec::new();
    write_bcs_bytes(&mut bibe_ciphertext, &id_bytes)?;
    write_bcs_bytes(&mut bibe_ciphertext, &points_bytes)?;
    bibe_ciphertext.extend_from_slice(&padded_key);
    bibe_ciphertext.extend_from_slice(&nonce);
    write_bcs_bytes(&mut bibe_ciphertext, &body)?;

    // Rust signs BCS(&(bibe_ct, associated_data_bytes)). The tuple is encoded by concatenation.
    let mut to_sign = bibe_ciphertext.clone();
    write_bcs_bytes(&mut to_sign, associated_data_bcs)?;
    let signature = ed25519::sign(kp.private_key, &to_sign)?;

    let mut ciphertext = Vec::new();
    write_bcs_bytes(&mut ciphertext, &verification_key)?;
    ciphertext.extend_from_slice(&bibe_ciphertext);
    write_bcs_bytes(&mut ciphertext, associated_data_bcs)?;
    ciphertext.extend_from_slice(&signature);
    Ok(ciphertext)
}

fn parse_encryption_key(input: &[u8]) -> KryptoResult<(G2Affine, G2Affine)> {
    let mut offset = 0usize;
    let sig_mpk_bytes = read_bcs_bytes(input, &mut offset)?;
    let tau_bytes = read_bcs_bytes(input, &mut offset)?;
    if offset != input.len() || sig_mpk_bytes.len() != G2_LENGTH || tau_bytes.len() != G2_LENGTH {
        return Err(KryptoError::InvalidInput);
    }
    let sig_mpk = G2Affine::deserialize_compressed(sig_mpk_bytes)
        .map_err(|_| KryptoError::InvalidInput)?;
    let tau = G2Affine::deserialize_compressed(tau_bytes).map_err(|_| KryptoError::InvalidInput)?;
    Ok((sig_mpk, tau))
}

fn hash_to_fr(input: &[u8]) -> Fr {
    let hasher = <DefaultFieldHasher<Sha256> as HashToField<Fr>>::new(ID_HASH_DST);
    hasher.hash_to_field::<1>(input)[0]
}

fn hash_g2_element(point: &G2Affine) -> KryptoResult<G1Affine> {
    let bytes = canonical_bytes(point)?;
    let hasher = G1Hasher::new(HASH_G2_ELEMENT_DST)
        .map_err(|_| KryptoError::General("Unable to initialize Aptos hash-to-curve".to_string()))?;
    hasher
        .hash(&bytes)
        .map_err(|_| KryptoError::General("Aptos hash-to-curve failed".to_string()))
}

fn canonical_bytes(value: &impl CanonicalSerialize) -> KryptoResult<Vec<u8>> {
    let mut output = Vec::new();
    value
        .serialize_compressed(&mut output)
        .map_err(|_| KryptoError::InvalidInput)?;
    Ok(output)
}

fn derive_otp(source: &[u8]) -> KryptoResult<[u8; SYMMETRIC_KEY_LENGTH]> {
    type HmacSha256 = Hmac<Sha256>;
    let mut extract =
        <HmacSha256 as Mac>::new_from_slice(HKDF_SALT).map_err(|_| KryptoError::InvalidInput)?;
    extract.update(source);
    let prk = extract.finalize().into_bytes();

    let mut expand =
        <HmacSha256 as Mac>::new_from_slice(&prk).map_err(|_| KryptoError::InvalidInput)?;
    expand.update(&[1]);
    let okm = expand.finalize().into_bytes();
    let mut result = [0u8; SYMMETRIC_KEY_LENGTH];
    result.copy_from_slice(&okm[..SYMMETRIC_KEY_LENGTH]);
    Ok(result)
}

fn write_bcs_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> KryptoResult<()> {
    write_uleb128(output, bytes.len())?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn write_uleb128(output: &mut Vec<u8>, value: usize) -> KryptoResult<()> {
    let mut remaining =
        u32::try_from(value).map_err(|_| KryptoError::InputTooLong(u32::MAX as u64))?;
    loop {
        let mut byte = (remaining & 0x7f) as u8;
        remaining >>= 7;
        if remaining != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if remaining == 0 {
            return Ok(());
        }
    }
}

fn read_bcs_bytes<'a>(input: &'a [u8], offset: &mut usize) -> KryptoResult<&'a [u8]> {
    let length = read_uleb128(input, offset)?;
    let end = offset
        .checked_add(length)
        .ok_or(KryptoError::InvalidInput)?;
    if end > input.len() {
        return Err(KryptoError::InvalidInput);
    }
    let result = &input[*offset..end];
    *offset = end;
    Ok(result)
}

fn read_uleb128(input: &[u8], offset: &mut usize) -> KryptoResult<usize> {
    let mut value = 0u32;
    for shift in (0..=28).step_by(7) {
        let byte = *input.get(*offset).ok_or(KryptoError::InvalidInput)?;
        *offset += 1;
        let digit = (byte & 0x7f) as u32;
        if shift == 28 && digit > 0x0f {
            return Err(KryptoError::InvalidInput);
        }
        value |= digit << shift;
        if byte & 0x80 == 0 {
            if shift > 0 && digit == 0 {
                return Err(KryptoError::InvalidInput);
            }
            return Ok(value as usize);
        }
    }
    Err(KryptoError::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testing_encryption_key() -> Vec<u8> {
        let sig_mpk = G2Affine::generator();
        let tau = (G2Affine::generator() * Fr::from(2u64)).into_affine();
        let mut output = Vec::new();
        write_bcs_bytes(&mut output, &canonical_bytes(&sig_mpk).unwrap()).unwrap();
        write_bcs_bytes(&mut output, &canonical_bytes(&tau).unwrap()).unwrap();
        output
    }

    #[test]
    fn id_hash_matches_aptos_core_consensus_vector() {
        let input = (0u8..99).collect::<Vec<_>>();
        assert_eq!(
            hex::encode(canonical_bytes(&hash_to_fr(&input)).unwrap()),
            "edcaab659d3d8daaa6c6bd899775e63fc80ae6bf0046d5be8785180f4b348a5b"
        );
    }

    #[test]
    fn ciphertext_has_exact_aptos_bcs_shape_and_valid_signature() {
        let associated_data = vec![0, 1, 2, 3];
        let ciphertext = encrypt(&testing_encryption_key(), &[4, 5, 6], &associated_data).unwrap();
        let mut offset = 0;
        let verification_key = read_bcs_bytes(&ciphertext, &mut offset).unwrap();
        assert_eq!(verification_key.len(), 32);

        let bibe_start = offset;
        assert_eq!(
            read_bcs_bytes(&ciphertext, &mut offset).unwrap().len(),
            FR_LENGTH
        );
        assert_eq!(
            read_bcs_bytes(&ciphertext, &mut offset).unwrap().len(),
            G2_LENGTH * 3
        );
        offset += SYMMETRIC_KEY_LENGTH + GCM_NONCE_LENGTH;
        let body = read_bcs_bytes(&ciphertext, &mut offset).unwrap();
        assert_eq!(body.len(), 3 + 16);
        let bibe_end = offset;
        assert_eq!(
            read_bcs_bytes(&ciphertext, &mut offset).unwrap(),
            associated_data
        );
        let signature_bytes = &ciphertext[offset..];
        assert_eq!(signature_bytes.len(), 64);

        let mut signed = ciphertext[bibe_start..bibe_end].to_vec();
        write_bcs_bytes(&mut signed, &associated_data).unwrap();
        assert!(ed25519::verify(verification_key, &signed, signature_bytes).unwrap());
    }

    #[test]
    fn rejects_malformed_or_noncanonical_encryption_keys() {
        assert!(encrypt(&[0, 1], &[1], &[1]).is_err());
        let mut invalid = testing_encryption_key();
        invalid.push(0);
        assert!(encrypt(&invalid, &[1], &[1]).is_err());
    }
}
