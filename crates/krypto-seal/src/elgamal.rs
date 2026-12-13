// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! BLS12-381 G1 ElGamal decryption and key derivation helpers for Sui Seal.

use blst::*;
use krypto_error::{ensure_len, KryptoError, KryptoResult};

pub fn derive_pk_g1(scalar_bytes: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(scalar_bytes.len(), 32)?;

    let mut scalar = blst_scalar::default();
    unsafe {
        blst_scalar_from_be_bytes(&mut scalar, scalar_bytes.as_ptr(), 32);
    }

    let mut pk_p1 = blst_p1::default();
    unsafe {
        let mut gen_p1 = blst_p1::default();
        blst_p1_from_affine(&mut gen_p1, &BLS12_381_G1);
        blst_p1_mult(&mut pk_p1, &gen_p1, scalar.b.as_ptr(), 255);
    }

    let mut pk_bytes = [0u8; 48];
    unsafe {
        blst_p1_compress(pk_bytes.as_mut_ptr(), &pk_p1);
    }
    Ok(pk_bytes.to_vec())
}

pub fn elgamal_decrypt(secret_key: &[u8], c0: &[u8], c1: &[u8]) -> KryptoResult<Vec<u8>> {
    if secret_key.len() != 32 || c0.len() != 48 || c1.len() != 48 {
        return Err(KryptoError::InvalidInput);
    }

    let mut scalar = blst_scalar::default();
    unsafe {
        blst_scalar_from_be_bytes(&mut scalar, secret_key.as_ptr(), 32);
    }

    let mut c0_p1 = blst_p1::default();
    unsafe {
        let mut c0_affine = blst_p1_affine::default();
        if blst_p1_uncompress(&mut c0_affine, c0.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
        blst_p1_from_affine(&mut c0_p1, &c0_affine);
    }

    let mut c1_p1 = blst_p1::default();
    unsafe {
        let mut c1_affine = blst_p1_affine::default();
        if blst_p1_uncompress(&mut c1_affine, c1.as_ptr()) != BLST_ERROR::BLST_SUCCESS {
            return Err(KryptoError::InvalidInput);
        }
        blst_p1_from_affine(&mut c1_p1, &c1_affine);
    }

    let mut sk_c0 = blst_p1::default();
    unsafe {
        blst_p1_mult(&mut sk_c0, &c0_p1, scalar.b.as_ptr(), 255);
        blst_p1_cneg(&mut sk_c0, true);
        blst_p1_add_or_double(&mut c1_p1, &c1_p1, &sk_c0);
    }

    let mut res_bytes = [0u8; 48];
    unsafe {
        blst_p1_compress(res_bytes.as_mut_ptr(), &c1_p1);
    }
    Ok(res_bytes.to_vec())
}
