// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! BLS12-381 Boneh-Franklin Identity-Based Encryption (IBE) and key-server PoP verification.

use std::ptr;
use std::sync::Arc;

use blst::*;
use krypto_error::{ensure_len, KryptoError, KryptoResult};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{Digest, Sha3_256};

use crate::profiles::{IbeConfig, IbePreset, ResolvedIbeProfile};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbeEncryptionResult {
    pub nonce: Vec<u8>,
    pub encrypted_shares: Vec<Vec<u8>>,
    pub encrypted_randomness: Vec<u8>,
}

/// Reusable BLS12-381 Boneh-Franklin IBE scheme bound to a preset or custom domain-separation profile.
#[derive(Clone)]
pub struct IbeScheme {
    profile: Arc<ResolvedIbeProfile>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<IbeScheme>();
};

fn from_hex(hex: &str) -> KryptoResult<Vec<u8>> {
    let hex = hex.trim_start_matches("0x");
    hex::decode(hex).map_err(|_| KryptoError::InvalidInput)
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

impl IbeScheme {
    /// Creates an `IbeScheme` from a built-in preset (cached lock-free in memory).
    pub fn from_preset(preset: IbePreset) -> Self {
        Self {
            profile: preset.resolve(),
        }
    }

    /// Creates an `IbeScheme` from a validated custom configuration.
    pub fn from_config(config: IbeConfig) -> KryptoResult<Self> {
        Ok(Self {
            profile: ResolvedIbeProfile::from_config(config)?,
        })
    }

    /// Returns the resolved domain-separation configuration used by this handle.
    pub fn config(&self) -> IbeConfig {
        self.profile.to_config()
    }

    fn decode_object_id(&self, object_id: &str) -> KryptoResult<Vec<u8>> {
        let bytes = from_hex(object_id)?;
        match self.profile.object_id_len() {
            Some(expected_len) => ensure_len(bytes.len(), expected_len)?,
            None if bytes.is_empty() => return Err(KryptoError::InvalidInput),
            None => {}
        }
        Ok(bytes)
    }

    fn hash_to_g1(&self, id: &[u8]) -> blst_p1 {
        let id_dst = self.profile.id_dst();
        let bls_sig_dst = self.profile.bls_sig_dst();

        let mut msg = Vec::with_capacity(id_dst.len() + id.len());
        msg.extend_from_slice(id_dst);
        msg.extend_from_slice(id);

        let mut p1 = blst_p1::default();
        unsafe {
            blst_hash_to_g1(
                &mut p1,
                msg.as_ptr(),
                msg.len(),
                bls_sig_dst.as_ptr(),
                bls_sig_dst.len(),
                ptr::null(),
                0,
            );
        }
        p1
    }

    fn kdf(
        &self,
        element: &blst_fp12,
        nonce: &blst_p2,
        id: &[u8],
        object_id: &str,
        index: u32,
    ) -> KryptoResult<Vec<u8>> {
        let object_id_bytes = self.decode_object_id(object_id)?;

        let element_bytes = unsafe {
            let mut out = [0u8; 576];
            blst_bendian_from_fp12(out.as_mut_ptr(), element);
            out
        };

        let mut nonce_bytes = [0u8; 96];
        unsafe {
            blst_p2_compress(nonce_bytes.as_mut_ptr(), nonce);
        }

        let p1 = self.hash_to_g1(id);
        let mut gid_bytes = [0u8; 48];
        unsafe {
            blst_p1_compress(gid_bytes.as_mut_ptr(), &p1);
        }

        let index_byte = [index as u8];

        Ok(sha3_256(&[
            self.profile.kdf_dst(),
            &element_bytes,
            &nonce_bytes,
            &gid_bytes,
            &object_id_bytes,
            &index_byte,
        ]))
    }

    pub fn derive_key(
        &self,
        purpose: u8,
        base_key: &[u8],
        encrypted_shares: &[Vec<u8>],
        threshold: u32,
        key_servers: &[String],
    ) -> KryptoResult<Vec<u8>> {
        if encrypted_shares.len() != key_servers.len() {
            return Err(KryptoError::InvalidInput);
        }
        let mut server_bytes = Vec::with_capacity(key_servers.len());
        for server in key_servers {
            server_bytes.push(self.decode_object_id(server)?);
        }

        let mut hash_input = Vec::new();
        hash_input.push(self.profile.derive_key_dst());
        hash_input.push(base_key);
        let purpose_byte = [purpose];
        hash_input.push(&purpose_byte);
        let threshold_byte = [threshold as u8];
        hash_input.push(&threshold_byte);

        for share in encrypted_shares {
            hash_input.push(share);
        }
        for sb in &server_bytes {
            hash_input.push(sb);
        }

        Ok(sha3_256(&hash_input))
    }

    pub fn verify_pop(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> KryptoResult<bool> {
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

        let pop_dst = self.profile.pop_dst();
        let bls_sig_dst = self.profile.bls_sig_dst();
        let mut full_msg = Vec::with_capacity(pop_dst.len() + public_key.len() + message.len());
        full_msg.extend_from_slice(pop_dst);
        full_msg.extend_from_slice(public_key);
        full_msg.extend_from_slice(message);

        let res = unsafe {
            blst_core_verify_pk_in_g2(
                &pk_affine,
                &sig_affine,
                true,
                full_msg.as_ptr(),
                full_msg.len(),
                bls_sig_dst.as_ptr(),
                bls_sig_dst.len(),
                ptr::null(),
                0,
            )
        };
        Ok(res == BLST_ERROR::BLST_SUCCESS)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        &self,
        public_keys: &[Vec<u8>],
        id: &[u8],
        shares: &[Vec<u8>],
        indices: &[u32],
        base_key: &[u8],
        threshold: u32,
        object_ids: &[String],
    ) -> KryptoResult<IbeEncryptionResult> {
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
            let p1 = self.hash_to_g1(id);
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

            let kdf_key = self.kdf(&key_gt, &nonce_p2, id, &object_ids[i], indices[i])?;
            encrypted_shares.push(xor(&shares[i], &kdf_key));
        }

        let randomness_key =
            self.derive_key(0, base_key, &encrypted_shares, threshold, object_ids)?;
        let encrypted_randomness = xor(&r_bytes, &randomness_key);

        let mut nonce_bytes = [0u8; 96];
        unsafe {
            blst_p2_compress(nonce_bytes.as_mut_ptr(), &nonce_p2);
        }

        Ok(IbeEncryptionResult {
            nonce: nonce_bytes.to_vec(),
            encrypted_shares,
            encrypted_randomness,
        })
    }

    pub fn decrypt(
        &self,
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

        let kdf_key = self.kdf(&key_gt, &nonce_p2, id, object_id, index)?;
        Ok(xor(ciphertext, &kdf_key))
    }

    pub fn verify_user_secret_key(&self, sk: &[u8], id: &[u8], pk: &[u8]) -> KryptoResult<bool> {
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
            let p1 = self.hash_to_g1(id);
            let mut p1_affine = blst_p1_affine::default();
            blst_p1_to_affine(&mut p1_affine, &p1);
            blst_miller_loop(&mut rhs, &pk_affine, &p1_affine);
            blst_final_exp(&mut rhs, &rhs);
        }

        unsafe { Ok(blst_fp12_is_equal(&lhs, &rhs)) }
    }

    pub fn extract_user_secret_key(
        &self,
        master_sk_bytes: &[u8],
        id: &[u8],
    ) -> KryptoResult<Vec<u8>> {
        ensure_len(master_sk_bytes.len(), 32)?;

        let mut scalar = blst_scalar::default();
        unsafe {
            blst_scalar_from_be_bytes(&mut scalar, master_sk_bytes.as_ptr(), 32);
        }

        let mut usk_p1 = blst_p1::default();
        unsafe {
            let p1 = self.hash_to_g1(id);
            blst_p1_mult(&mut usk_p1, &p1, scalar.b.as_ptr(), 255);
        }

        let mut usk_bytes = [0u8; 48];
        unsafe {
            blst_p1_compress(usk_bytes.as_mut_ptr(), &usk_p1);
        }
        Ok(usk_bytes.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elgamal::derive_pk_g2;

    fn sign_pop(sk_bytes: &[u8], pk: &[u8], msg: &[u8], cfg: &IbeConfig) -> Vec<u8> {
        let mut scalar = blst_scalar::default();
        let mut full_msg = Vec::with_capacity(cfg.pop_dst.len() + pk.len() + msg.len());
        full_msg.extend_from_slice(&cfg.pop_dst);
        full_msg.extend_from_slice(pk);
        full_msg.extend_from_slice(msg);

        let mut hash_p1 = blst_p1::default();
        let mut sig_p1 = blst_p1::default();
        let mut out = [0u8; 48];
        unsafe {
            blst_scalar_from_be_bytes(&mut scalar, sk_bytes.as_ptr(), 32);
            blst_hash_to_g1(
                &mut hash_p1,
                full_msg.as_ptr(),
                full_msg.len(),
                cfg.bls_sig_dst.as_ptr(),
                cfg.bls_sig_dst.len(),
                ptr::null(),
                0,
            );
            blst_sign_pk_in_g2(&mut sig_p1, &hash_p1, &scalar);
            blst_p1_compress(out.as_mut_ptr(), &sig_p1);
        }
        out.to_vec()
    }

    #[test]
    fn sui_seal_preset_ibe_pop_and_usk_roundtrip() {
        let scheme = IbeScheme::from_preset(IbePreset::SuiSeal);
        let mut msk = [0u8; 32];
        msk[31] = 7;
        let pk = derive_pk_g2(&msk).unwrap();
        let id = b"test-identity".to_vec();
        let usk = scheme.extract_user_secret_key(&msk, &id).unwrap();
        assert!(scheme.verify_user_secret_key(&usk, &id, &pk).unwrap());
        assert!(!scheme
            .verify_user_secret_key(&usk, b"other-id", &pk)
            .unwrap());

        let pop = sign_pop(&msk, &pk, b"server-meta", &scheme.config());
        assert!(scheme.verify_pop(&pk, b"server-meta", &pop).unwrap());
        assert!(!scheme.verify_pop(&pk, b"tampered", &pop).unwrap());

        let share = vec![0xabu8; 32];
        let base_key = vec![0xcdu8; 32];
        let object_id = "0x".to_string() + &"01".repeat(32);

        let encrypted = scheme
            .encrypt(
                &[pk],
                &id,
                std::slice::from_ref(&share),
                &[1],
                &base_key,
                1,
                std::slice::from_ref(&object_id),
            )
            .unwrap();
        let decrypted = scheme
            .decrypt(
                &encrypted.nonce,
                &usk,
                &encrypted.encrypted_shares[0],
                &id,
                &object_id,
                1,
            )
            .unwrap();
        assert_eq!(decrypted, share);

        // SuiSeal requires 32-byte object IDs.
        assert!(scheme
            .decrypt(
                &encrypted.nonce,
                &usk,
                &encrypted.encrypted_shares[0],
                &id,
                "0x1234",
                1,
            )
            .is_err());
    }

    #[test]
    fn custom_ibe_profile_roundtrip_and_cross_domain_isolation() {
        let seal = IbeScheme::from_preset(IbePreset::SuiSeal);
        let mut custom_cfg = IbePreset::SuiSeal.config();
        custom_cfg.id_dst = b"CUSTOM-IBE-ID-01".to_vec();
        custom_cfg.pop_dst = b"CUSTOM-IBE-POP-01".to_vec();
        custom_cfg.kdf_dst = b"CUSTOM-IBE-KDF-01".to_vec();
        custom_cfg.derive_key_dst = b"CUSTOM-IBE-KEY-01".to_vec();
        custom_cfg.object_id_len = None;
        let custom = IbeScheme::from_config(custom_cfg.clone()).unwrap();

        let mut msk = [0u8; 32];
        msk[31] = 9;
        let pk = derive_pk_g2(&msk).unwrap();
        let id = b"alice@example".to_vec();
        let usk_custom = custom.extract_user_secret_key(&msk, &id).unwrap();
        let usk_seal = seal.extract_user_secret_key(&msk, &id).unwrap();

        assert!(custom
            .verify_user_secret_key(&usk_custom, &id, &pk)
            .unwrap());
        assert!(!seal.verify_user_secret_key(&usk_custom, &id, &pk).unwrap());
        assert!(!custom.verify_user_secret_key(&usk_seal, &id, &pk).unwrap());

        let pop_custom = sign_pop(&msk, &pk, b"server", &custom_cfg);
        assert!(custom.verify_pop(&pk, b"server", &pop_custom).unwrap());
        assert!(!seal.verify_pop(&pk, b"server", &pop_custom).unwrap());

        let share = vec![0x5au8; 32];
        let base_key = vec![0x77u8; 32];
        let short_id = "0x1234";
        let encrypted = custom
            .encrypt(
                &[pk],
                &id,
                std::slice::from_ref(&share),
                &[1],
                &base_key,
                1,
                &[short_id.to_string()],
            )
            .unwrap();
        let decrypted = custom
            .decrypt(
                &encrypted.nonce,
                &usk_custom,
                &encrypted.encrypted_shares[0],
                &id,
                short_id,
                1,
            )
            .unwrap();
        assert_eq!(decrypted, share);

        // Encrypt under SuiSeal and verify custom scheme does not recover the share.
        let full_id = "0x".to_string() + &"02".repeat(32);
        let seal_enc = seal
            .encrypt(
                &[derive_pk_g2(&msk).unwrap()],
                &id,
                std::slice::from_ref(&share),
                &[1],
                &base_key,
                1,
                std::slice::from_ref(&full_id),
            )
            .unwrap();
        let wrong_pt = custom
            .decrypt(
                &seal_enc.nonce,
                &usk_custom,
                &seal_enc.encrypted_shares[0],
                &id,
                &full_id,
                1,
            )
            .unwrap();
        assert_ne!(wrong_pt, share);
    }

    #[test]
    fn rejects_invalid_ibe_config() {
        let mut cfg = IbePreset::SuiSeal.config();
        cfg.id_dst.clear();
        assert!(IbeScheme::from_config(cfg).is_err());

        let mut cfg = IbePreset::SuiSeal.config();
        cfg.object_id_len = Some(0);
        assert!(IbeScheme::from_config(cfg).is_err());
    }
}
