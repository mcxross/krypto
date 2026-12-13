// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Profile-independent BLS12-381 G1/G2 public key derivation and G1 ElGamal decryption.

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

pub fn derive_pk_g2(scalar_bytes: &[u8]) -> KryptoResult<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elgamal_decrypt_roundtrip() {
        let mut sk = [0u8; 32];
        sk[31] = 5;
        let pk_g1 = derive_pk_g1(&sk).unwrap();
        assert_eq!(pk_g1.len(), 48);

        let pk_g2 = derive_pk_g2(&sk).unwrap();
        assert_eq!(pk_g2.len(), 96);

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
