// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_error::{KryptoError, KryptoResult};
use krypto_ibe::{elgamal, ibe, profiles};
use krypto_wasm_common::{js_result, ByteReader, ByteWriter};
use wasm_bindgen::prelude::*;

fn decode_preset(ordinal: u8) -> KryptoResult<profiles::IbePreset> {
    match ordinal {
        0 => Ok(profiles::IbePreset::SuiSeal),
        _ => Err(KryptoError::InvalidInput),
    }
}

fn encode_config(cfg: &profiles::IbeConfig) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.write_bytes(&cfg.bls_sig_dst);
    w.write_bytes(&cfg.id_dst);
    w.write_bytes(&cfg.pop_dst);
    w.write_bytes(&cfg.kdf_dst);
    w.write_bytes(&cfg.derive_key_dst);
    w.write_opt_u32(cfg.object_id_len);
    w.into_vec()
}

fn decode_config(encoded: &[u8]) -> KryptoResult<profiles::IbeConfig> {
    let mut r = ByteReader::new(encoded);
    let cfg = profiles::IbeConfig {
        bls_sig_dst: r.read_bytes()?,
        id_dst: r.read_bytes()?,
        pop_dst: r.read_bytes()?,
        kdf_dst: r.read_bytes()?,
        derive_key_dst: r.read_bytes()?,
        object_id_len: r.read_opt_u32()?,
    };
    r.finish()?;
    Ok(cfg)
}

#[wasm_bindgen]
pub struct WasmIbeScheme {
    inner: ibe::IbeScheme,
}

#[wasm_bindgen]
impl WasmIbeScheme {
    pub fn config(&self) -> Vec<u8> {
        encode_config(&self.inner.config())
    }

    pub fn derive_key(&self, encoded_args: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let purpose = r.read_u8()?;
            let base_key = r.read_bytes()?;
            let encrypted_shares = r.read_vec_bytes()?;
            let threshold = r.read_u32()?;
            let key_servers = r.read_vec_string()?;
            r.finish()?;
            self.inner.derive_key(
                purpose,
                &base_key,
                &encrypted_shares,
                threshold,
                &key_servers,
            )
        })())
    }

    pub fn verify_pop(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, JsError> {
        js_result(self.inner.verify_pop(public_key, message, signature))
    }

    pub fn encrypt(&self, encoded_args: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let public_keys = r.read_vec_bytes()?;
            let id = r.read_bytes()?;
            let shares = r.read_vec_bytes()?;
            let indices = r.read_vec_u32()?;
            let base_key = r.read_bytes()?;
            let threshold = r.read_u32()?;
            let object_ids = r.read_vec_string()?;
            r.finish()?;
            let res = self.inner.encrypt(
                &public_keys,
                &id,
                &shares,
                &indices,
                &base_key,
                threshold,
                &object_ids,
            )?;
            let mut w = ByteWriter::new();
            w.write_bytes(&res.nonce);
            w.write_vec_bytes(&res.encrypted_shares);
            w.write_bytes(&res.encrypted_randomness);
            Ok(w.into_vec())
        })())
    }

    pub fn decrypt(
        &self,
        nonce: &[u8],
        sk: &[u8],
        ciphertext: &[u8],
        id: &[u8],
        object_id: &str,
        index: u32,
    ) -> Result<Vec<u8>, JsError> {
        js_result(
            self.inner
                .decrypt(nonce, sk, ciphertext, id, object_id, index),
        )
    }

    pub fn verify_user_secret_key(&self, sk: &[u8], id: &[u8], pk: &[u8]) -> Result<bool, JsError> {
        js_result(self.inner.verify_user_secret_key(sk, id, pk))
    }

    pub fn extract_user_secret_key(
        &self,
        master_sk_bytes: &[u8],
        id: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        js_result(self.inner.extract_user_secret_key(master_sk_bytes, id))
    }
}

#[wasm_bindgen]
pub fn ibe_scheme_from_preset(preset_ordinal: u8) -> Result<WasmIbeScheme, JsError> {
    let preset = js_result(decode_preset(preset_ordinal))?;
    Ok(WasmIbeScheme {
        inner: ibe::IbeScheme::from_preset(preset),
    })
}

#[wasm_bindgen]
pub fn ibe_scheme_from_config(encoded_config: &[u8]) -> Result<WasmIbeScheme, JsError> {
    let cfg = js_result(decode_config(encoded_config))?;
    Ok(WasmIbeScheme {
        inner: js_result(ibe::IbeScheme::from_config(cfg))?,
    })
}

#[wasm_bindgen]
pub fn ibe_preset_config(preset_ordinal: u8) -> Result<Vec<u8>, JsError> {
    let preset = js_result(decode_preset(preset_ordinal))?;
    Ok(encode_config(&preset.config()))
}

#[wasm_bindgen]
pub fn bls12381_derive_public_key_g2(scalar_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(elgamal::derive_pk_g2(scalar_bytes))
}

#[wasm_bindgen]
pub fn bls12381_derive_public_key_g1(scalar_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(elgamal::derive_pk_g1(scalar_bytes))
}

#[wasm_bindgen]
pub fn bls12381_elgamal_decrypt(
    secret_key: &[u8],
    c0: &[u8],
    c1: &[u8],
) -> Result<Vec<u8>, JsError> {
    js_result(elgamal::elgamal_decrypt(secret_key, c0, c1))
}
