// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! BLS12-381 Identity-Based Encryption (IBE) and key-server PoP verification for Sui Seal.

use std::ptr;

use blst::*;
use krypto_error::{ensure_len, KryptoError, KryptoResult};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{Digest, Sha3_256};

const DST_POP: &[u8] = b"SUI-SEAL-IBE-BLS12381-POP-00";
const BLS_SIG_DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";
const DST_ID: &[u8] = b"SUI-SEAL-IBE-BLS12381-00";
const DST_KDF: &[u8] = b"SUI-SEAL-IBE-BLS12381-H2-00";
const DST_DERIVE_KEY: &[u8] = b"SUI-SEAL-IBE-BLS12381-H3-00";
const SUI_ADDRESS_LENGTH: usize = 32;

pub struct IBEEncryptionResult {
    pub nonce: Vec<u8>,
    pub encrypted_shares: Vec<Vec<u8>>,
    pub encrypted_randomness: Vec<u8>,
}

fn from_hex(hex: &str) -> KryptoResult<Vec<u8>> {
    let hex = hex.trim_start_matches("0x");
    hex::decode(hex).map_err(|_| KryptoError::InvalidInput)
}

fn hash_to_g1(id: &[u8]) -> blst_p1 {
    let mut msg = Vec::with_capacity(DST_ID.len() + id.len());
    msg.extend_from_slice(DST_ID);
    msg.extend_from_slice(id);

    let mut p1 = blst_p1::default();
    unsafe {
        blst_hash_to_g1(
            &mut p1,
            msg.as_ptr(),
            msg.len(),
            BLS_SIG_DST.as_ptr(),
            BLS_SIG_DST.len(),
            ptr::null(),
            0,
        );
    }
    p1
}

fn sha3_256(data: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha3_256::new();
    for d in data {
        hasher.update(d);
    }
    hasher.finalize().to_vec()
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

fn kdf(
    element: &blst_fp12,
    nonce: &blst_p2,
    id: &[u8],
    object_id: &str,
    index: u32,
) -> KryptoResult<Vec<u8>> {
    let object_id_bytes = from_hex(object_id)?;
    ensure_len(object_id_bytes.len(), SUI_ADDRESS_LENGTH)?;

    let element_bytes = unsafe {
        let mut out = [0u8; 576];
        blst_bendian_from_fp12(out.as_mut_ptr(), element);
        out
    };

    let mut nonce_bytes = [0u8; 96];
    unsafe {
        blst_p2_compress(nonce_bytes.as_mut_ptr(), nonce);
    }

    let p1 = hash_to_g1(id);
    let mut gid_bytes = [0u8; 48];
    unsafe {
        blst_p1_compress(gid_bytes.as_mut_ptr(), &p1);
    }

    let index_byte = [index as u8];

    Ok(sha3_256(&[
        DST_KDF,
        &element_bytes,
        &nonce_bytes,
        &gid_bytes,
        &object_id_bytes,
        &index_byte,
    ]))
}

pub fn derive_key(
    purpose: u8,
    base_key: &[u8],
    encrypted_shares: &[Vec<u8>],
    threshold: u32,
    key_servers: &[String],
) -> KryptoResult<Vec<u8>> {
    if encrypted_shares.len() != key_servers.len() {
        return Err(KryptoError::InvalidInput);
    }
    let mut hash_input = Vec::new();
    hash_input.push(DST_DERIVE_KEY);
    hash_input.push(base_key);
    let purpose_byte = [purpose];
    hash_input.push(&purpose_byte);
    let threshold_byte = [threshold as u8];
    hash_input.push(&threshold_byte);

    for share in encrypted_shares {
        hash_input.push(share);
    }

    let mut server_bytes = Vec::with_capacity(key_servers.len());
    for server in key_servers {
        server_bytes.push(from_hex(server)?);
    }
    for sb in &server_bytes {
        hash_input.push(sb);
    }

    Ok(sha3_256(&hash_input))
}

pub fn verify_pop(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    if public_key.len() != 96 || signature.len() != 48 {
        return Err(KryptoError::InvalidInput);
    }

    let mut pk_affine = blst_p2_affine::default();
    unsafe {
        if blst_p2_uncompress(&mut pk_affine, public_key.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
    }

    let mut sig_affine = blst_p1_affine::default();
    unsafe {
        if blst_p1_uncompress(&mut sig_affine, signature.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidSignature);
        }
    }

    let mut full_msg = Vec::with_capacity(DST_POP.len() + public_key.len() + message.len());
    full_msg.extend_from_slice(DST_POP);
    full_msg.extend_from_slice(public_key);
    full_msg.extend_from_slice(message);

    let res = unsafe {
        blst_core_verify_pk_in_g2(
            &pk_affine,
            &sig_affine,
            true,
            full_msg.as_ptr(),
            full_msg.len(),
            BLS_SIG_DST.as_ptr(),
            BLS_SIG_DST.len(),
            ptr::null(),
            0,
        )
    };
    Ok(res == BLST_ERROR::BLST_SUCCESS)
}

pub fn ibe_encrypt(
    public_keys: &[Vec<u8>],
    id: &[u8],
    shares: &[Vec<u8>],
    indices: &[u32],
    base_key: &[u8],
    threshold: u32,
    object_ids: &[String],
) -> KryptoResult<IBEEncryptionResult> {
    if public_keys.len() != shares.len()
        || public_keys.len() != object_ids.len()
        || public_keys.len() != indices.len()
    {
        return Err(KryptoError::InvalidInput);
    }

    let mut r_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut r_bytes);

    let mut r_scalar = blst_scalar::default();
    unsafe {
        blst_scalar_from_be_bytes(&mut r_scalar, r_bytes.as_ptr(), 32);
    }

    let mut nonce_p2 = blst_p2::default();
    unsafe {
        let mut gen_p2 = blst_p2::default();
        blst_p2_from_affine(&mut gen_p2, &BLS12_381_G2);
        blst_p2_mult(&mut nonce_p2, &gen_p2, r_scalar.b.as_ptr(), 255);
    }

    let mut gid_r = blst_p1::default();
    unsafe {
        let p1 = hash_to_g1(id);
        blst_p1_mult(&mut gid_r, &p1, r_scalar.b.as_ptr(), 255);
    }

    let mut encrypted_shares = Vec::with_capacity(public_keys.len());
    for i in 0..public_keys.len() {
        if public_keys[i].len() != 96 {
            return Err(KryptoError::InvalidInput);
        }
        let mut pk_affine = blst_p2_affine::default();
        unsafe {
            if blst_p2_uncompress(&mut pk_affine, public_keys[i].as_ptr())
                != BLST_ERROR::BLST_SUCCESS
            {
                return Err(KryptoError::InvalidInput);
            }
        }

        let mut key_gt = blst_fp12::default();
        unsafe {
            let mut gid_r_affine = blst_p1_affine::default();
            blst_p1_to_affine(&mut gid_r_affine, &gid_r);
            blst_miller_loop(&mut key_gt, &pk_affine, &gid_r_affine);
            blst_final_exp(&mut key_gt, &key_gt);
        }

        let kdf_key = kdf(&key_gt, &nonce_p2, id, &object_ids[i], indices[i])?;
        encrypted_shares.push(xor(&shares[i], &kdf_key));
    }

    let randomness_key = derive_key(0, base_key, &encrypted_shares, threshold, object_ids)?;
    let encrypted_randomness = xor(&r_bytes, &randomness_key);

    let mut nonce_bytes = [0u8; 96];
    unsafe {
        blst_p2_compress(nonce_bytes.as_mut_ptr(), &nonce_p2);
    }

    Ok(IBEEncryptionResult {
        nonce: nonce_bytes.to_vec(),
        encrypted_shares,
        encrypted_randomness,
    })
}

pub fn ibe_decrypt(
    nonce: &[u8],
    sk: &[u8],
    ciphertext: &[u8],
    id: &[u8],
    object_id: &str,
    index: u32,
) -> KryptoResult<Vec<u8>> {
    if nonce.len() != 96 || sk.len() != 48 {
        return Err(KryptoError::InvalidInput);
    }

    let mut nonce_p2 = blst_p2::default();
    let mut nonce_affine = blst_p2_affine::default();
    unsafe {
        if blst_p2_uncompress(&mut nonce_affine, nonce.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
        blst_p2_from_affine(&mut nonce_p2, &nonce_affine);
    }

    let mut sk_affine = blst_p1_affine::default();
    unsafe {
        if blst_p1_uncompress(&mut sk_affine, sk.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
    }

    let mut key_gt = blst_fp12::default();
    unsafe {
        blst_miller_loop(&mut key_gt, &nonce_affine, &sk_affine);
        blst_final_exp(&mut key_gt, &key_gt);
    }

    let kdf_key = kdf(&key_gt, &nonce_p2, id, object_id, index)?;
    Ok(xor(ciphertext, &kdf_key))
}

pub fn verify_user_secret_key(sk: &[u8], id: &[u8], pk: &[u8]) -> KryptoResult<bool> {
    if sk.len() != 48 || pk.len() != 96 {
        return Err(KryptoError::InvalidInput);
    }

    let mut sk_affine = blst_p1_affine::default();
    unsafe {
        if blst_p1_uncompress(&mut sk_affine, sk.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
    }

    let mut pk_affine = blst_p2_affine::default();
    unsafe {
        if blst_p2_uncompress(&mut pk_affine, pk.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
    }

    let mut lhs = blst_fp12::default();
    unsafe {
        blst_miller_loop(&mut lhs, &BLS12_381_G2, &sk_affine);
        blst_final_exp(&mut lhs, &lhs);
    }

    let mut rhs = blst_fp12::default();
    unsafe {
        let p1 = hash_to_g1(id);
        let mut p1_affine = blst_p1_affine::default();
        blst_p1_to_affine(&mut p1_affine, &p1);
        blst_miller_loop(&mut rhs, &pk_affine, &p1_affine);
        blst_final_exp(&mut rhs, &rhs);
    }

    unsafe { Ok(blst_fp12_is_equal(&lhs, &rhs)) }
}

pub fn derive_pk(scalar_bytes: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(scalar_bytes.len(), 32)?;

    let mut scalar = blst_scalar::default();
    unsafe {
        blst_scalar_from_be_bytes(&mut scalar, scalar_bytes.as_ptr(), 32);
    }

    let mut pk_p2 = blst_p2::default();
    unsafe {
        let mut gen_p2 = blst_p2::default();
        blst_p2_from_affine(&mut gen_p2, &BLS12_381_G2);
        blst_p2_mult(&mut pk_p2, &gen_p2, scalar.b.as_ptr(), 255);
    }

    let mut pk_bytes = [0u8; 96];
    unsafe {
        blst_p2_compress(pk_bytes.as_mut_ptr(), &pk_p2);
    }
    Ok(pk_bytes.to_vec())
}

pub fn extract_usk(master_sk_bytes: &[u8], id: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(master_sk_bytes.len(), 32)?;

    let mut scalar = blst_scalar::default();
    unsafe {
        blst_scalar_from_be_bytes(&mut scalar, master_sk_bytes.as_ptr(), 32);
    }

    let mut usk_p1 = blst_p1::default();
    unsafe {
        let p1 = hash_to_g1(id);
        blst_p1_mult(&mut usk_p1, &p1, scalar.b.as_ptr(), 255);
    }

    let mut usk_bytes = [0u8; 48];
    unsafe {
        blst_p1_compress(usk_bytes.as_mut_ptr(), &usk_p1);
    }
    Ok(usk_bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elgamal::{derive_pk_g1, elgamal_decrypt};

    #[test]
    fn seal_ibe_and_usk_roundtrip() {
        let mut msk = [0u8; 32];
        msk[31] = 7;
        let pk = derive_pk(&msk).unwrap();
        let id = b"test-identity".to_vec();
        let usk = extract_usk(&msk, &id).unwrap();
        assert!(verify_user_secret_key(&usk, &id, &pk).unwrap());
        assert!(!verify_user_secret_key(&usk, b"other-id", &pk).unwrap());

        let share = vec![0xabu8; 32];
        let base_key = vec![0xcdu8; 32];
        let object_id = "0x".to_string() + &"01".repeat(32);

        let encrypted = ibe_encrypt(
            &[pk],
            &id,
            std::slice::from_ref(&share),
            &[1],
            &base_key,
            1,
            std::slice::from_ref(&object_id),
        )
        .unwrap();
        let decrypted = ibe_decrypt(
            &encrypted.nonce,
            &usk,
            &encrypted.encrypted_shares[0],
            &id,
            &object_id,
            1,
        )
        .unwrap();
        assert_eq!(decrypted, share);
    }

    #[test]
    fn seal_elgamal_decrypt_roundtrip() {
        let mut sk = [0u8; 32];
        sk[31] = 5;
        let pk_g1 = derive_pk_g1(&sk).unwrap();
        assert_eq!(pk_g1.len(), 48);

        // Encrypt identity (0 * G1) with randomness 1: C0 = G1, C1 = sk * G1 = pk_g1
        let mut one = [0u8; 32];
        one[31] = 1;
        let c0 = derive_pk_g1(&one).unwrap();
        let decrypted = elgamal_decrypt(&sk, &c0, &pk_g1).unwrap();
        let identity = {
            let mut buf = [0u8; 48];
            unsafe {
                blst_p1_compress(buf.as_mut_ptr(), &blst_p1::default());
            }
            buf.to_vec()
        };
        assert_eq!(decrypted, identity);
    }
}
