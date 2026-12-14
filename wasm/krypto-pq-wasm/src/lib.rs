// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_core::KeyPairBytes;
use krypto_pq::mldsa65;
use krypto_wasm_common::{js_result, ByteReader, ByteWriter};
use wasm_bindgen::prelude::*;

fn encode_keypair(kp: KeyPairBytes) -> Vec<u8> {
    let mut w = ByteWriter::with_capacity(8 + kp.public_key.len() + kp.private_key.len());
    w.write_bytes(&kp.public_key);
    w.write_bytes(&kp.private_key);
    w.into_vec()
}

#[wasm_bindgen]
pub struct WasmMlDsa65Signer {
    inner: mldsa65::MlDsa65Signer,
}

#[wasm_bindgen]
impl WasmMlDsa65Signer {
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key()
    }

    pub fn seed(&self) -> Vec<u8> {
        self.inner.seed().to_vec()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result(self.inner.sign(message))
    }
}

#[wasm_bindgen]
pub fn mldsa65_signer_from_seed(seed: &[u8]) -> Result<WasmMlDsa65Signer, JsError> {
    Ok(WasmMlDsa65Signer {
        inner: js_result(mldsa65::MlDsa65Signer::from_seed(seed))?,
    })
}

#[wasm_bindgen]
pub fn mldsa65_signer_from_mnemonic(
    phrase: &str,
    passphrase: &str,
    path: Option<String>,
) -> Result<WasmMlDsa65Signer, JsError> {
    Ok(WasmMlDsa65Signer {
        inner: js_result(mldsa65::MlDsa65Signer::from_mnemonic(
            phrase,
            passphrase,
            path.as_deref(),
        ))?,
    })
}

#[wasm_bindgen]
pub fn mldsa65_generate_keypair() -> Vec<u8> {
    encode_keypair(mldsa65::generate_keypair())
}

#[wasm_bindgen]
pub fn mldsa65_public_key_from_seed(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(mldsa65::public_key_from_seed(seed.to_vec()))
}

#[wasm_bindgen]
pub fn mldsa65_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(mldsa65::sign(seed.to_vec(), message))
}

#[wasm_bindgen]
pub fn mldsa65_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    js_result(mldsa65::verify(public_key, message, signature))
}

#[wasm_bindgen]
pub fn mldsa65_verify_batch(encoded_batch: &[u8]) -> Result<bool, JsError> {
    js_result((|| {
        let mut r = ByteReader::new(encoded_batch);
        let public_keys = r.read_vec_bytes()?;
        let messages = r.read_vec_bytes()?;
        let signatures = r.read_vec_bytes()?;
        r.finish()?;
        mldsa65::verify_batch(&public_keys, &messages, &signatures)
    })())
}

#[wasm_bindgen]
pub fn mldsa65_derive_keypair_from_seed(
    seed: &[u8],
    path: Option<String>,
) -> Result<Vec<u8>, JsError> {
    Ok(encode_keypair(js_result(mldsa65::derive_keypair_from_seed(
        seed,
        path.as_deref(),
    ))?))
}

#[wasm_bindgen]
pub fn mldsa65_derive_keypair(
    phrase: &str,
    passphrase: &str,
    path: Option<String>,
) -> Result<Vec<u8>, JsError> {
    Ok(encode_keypair(js_result(
        mldsa65::derive_keypair_from_mnemonic(phrase, passphrase, path.as_deref()),
    )?))
}

#[wasm_bindgen]
pub fn mldsa65_sui_address_bytes(public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(mldsa65::sui_address_bytes(public_key))
}
