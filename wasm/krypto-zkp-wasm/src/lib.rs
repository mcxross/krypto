// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_error::KryptoResult;
use krypto_wasm_common::{js_result, ByteReader, ByteWriter};
use krypto_zkp::{groth16, poseidon};
use wasm_bindgen::prelude::*;

fn encode_prepared_vk(v: &groth16::Bn254PreparedVerifyingKeyBytes) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.write_bytes(&v.gamma_abc_g1);
    w.write_bytes(&v.alpha_g1_beta_g2);
    w.write_bytes(&v.gamma_g2_neg_pc);
    w.write_bytes(&v.delta_g2_neg_pc);
    w.into_vec()
}

fn decode_prepared_vk(encoded: &[u8]) -> KryptoResult<groth16::Bn254PreparedVerifyingKeyBytes> {
    let mut r = ByteReader::new(encoded);
    let key = groth16::Bn254PreparedVerifyingKeyBytes {
        gamma_abc_g1: r.read_bytes()?,
        alpha_g1_beta_g2: r.read_bytes()?,
        gamma_g2_neg_pc: r.read_bytes()?,
        delta_g2_neg_pc: r.read_bytes()?,
    };
    r.finish()?;
    Ok(key)
}

#[wasm_bindgen]
pub struct WasmBn254Groth16Verifier {
    inner: groth16::Bn254Groth16Verifier,
}

#[wasm_bindgen]
impl WasmBn254Groth16Verifier {
    pub fn verify(&self, public_inputs: &[u8], proof: &[u8]) -> Result<bool, JsError> {
        js_result(self.inner.verify(public_inputs, proof))
    }
}

#[wasm_bindgen]
pub fn bn254_groth16_verifier_from_verifying_key(
    verifying_key: &[u8],
) -> Result<WasmBn254Groth16Verifier, JsError> {
    Ok(WasmBn254Groth16Verifier {
        inner: js_result(groth16::Bn254Groth16Verifier::from_verifying_key(
            verifying_key,
        ))?,
    })
}

#[wasm_bindgen]
pub fn bn254_groth16_verifier_from_components(
    encoded_components: &[u8],
) -> Result<WasmBn254Groth16Verifier, JsError> {
    let inner = js_result((|| {
        let mut r = ByteReader::new(encoded_components);
        let alpha_g1 = r.read_bytes()?;
        let beta_g2 = r.read_bytes()?;
        let gamma_g2 = r.read_bytes()?;
        let delta_g2 = r.read_bytes()?;
        let gamma_abc_g1 = r.read_vec_bytes()?;
        r.finish()?;
        groth16::Bn254Groth16Verifier::from_components(
            &alpha_g1,
            &beta_g2,
            &gamma_g2,
            &delta_g2,
            &gamma_abc_g1,
        )
    })())?;
    Ok(WasmBn254Groth16Verifier { inner })
}

#[wasm_bindgen]
pub fn bn254_groth16_verifier_from_prepared_bytes(
    encoded_prepared_key: &[u8],
) -> Result<WasmBn254Groth16Verifier, JsError> {
    let key = js_result(decode_prepared_vk(encoded_prepared_key))?;
    Ok(WasmBn254Groth16Verifier {
        inner: js_result(groth16::Bn254Groth16Verifier::from_prepared_bytes(&key))?,
    })
}

#[wasm_bindgen]
pub fn bn254_poseidon_hash(encoded_inputs: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result((|| {
        let mut r = ByteReader::new(encoded_inputs);
        let inputs = r.read_vec_bytes()?;
        r.finish()?;
        poseidon::poseidon_hash(&inputs)
    })())
}

#[wasm_bindgen]
pub fn bn254_poseidon_hash_batch(encoded_batches: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result((|| {
        let mut r = ByteReader::new(encoded_batches);
        let batches = r.read_vec_vec_bytes()?;
        r.finish()?;
        let out = poseidon::poseidon_hash_batch(&batches)?;
        let mut w = ByteWriter::new();
        w.write_vec_bytes(&out);
        Ok(w.into_vec())
    })())
}

#[wasm_bindgen]
pub fn bn254_prepare_groth16_verifying_key(verifying_key: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(encode_prepared_vk(&js_result(
        groth16::prepare_verifying_key(verifying_key),
    )?))
}

#[wasm_bindgen]
pub fn bn254_prepare_groth16_verifying_key_components(
    encoded_components: &[u8],
) -> Result<Vec<u8>, JsError> {
    js_result((|| {
        let mut r = ByteReader::new(encoded_components);
        let alpha_g1 = r.read_bytes()?;
        let beta_g2 = r.read_bytes()?;
        let gamma_g2 = r.read_bytes()?;
        let delta_g2 = r.read_bytes()?;
        let gamma_abc_g1 = r.read_vec_bytes()?;
        r.finish()?;
        let prepared = groth16::prepare_verifying_key_components(
            &alpha_g1,
            &beta_g2,
            &gamma_g2,
            &delta_g2,
            &gamma_abc_g1,
        )?;
        Ok(encode_prepared_vk(&prepared))
    })())
}

#[wasm_bindgen]
pub fn bn254_verify_groth16(
    encoded_prepared_key: &[u8],
    public_inputs: &[u8],
    proof: &[u8],
) -> Result<bool, JsError> {
    let key = js_result(decode_prepared_vk(encoded_prepared_key))?;
    js_result(groth16::verify_groth16(&key, public_inputs, proof))
}
