// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_confidential::batch_encryption;
use krypto_confidential::confidential::{self, dlog, elgamal, keys};
use krypto_error::{KryptoError, KryptoResult};
use krypto_wasm_common::{js_result, ByteReader, ByteWriter};
use wasm_bindgen::prelude::*;

fn decode_batch_preset(ordinal: u8) -> KryptoResult<batch_encryption::BatchEncryptionPreset> {
    match ordinal {
        0 => Ok(batch_encryption::BatchEncryptionPreset::Aptos),
        _ => Err(KryptoError::InvalidInput),
    }
}

fn encode_batch_config(cfg: &batch_encryption::BatchEncryptionConfig) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.write_bytes(&cfg.hkdf_salt);
    w.write_bytes(&cfg.id_hash_dst);
    w.write_bytes(&cfg.hash_g2_element_dst);
    w.into_vec()
}

fn decode_batch_config(encoded: &[u8]) -> KryptoResult<batch_encryption::BatchEncryptionConfig> {
    let mut r = ByteReader::new(encoded);
    let cfg = batch_encryption::BatchEncryptionConfig {
        hkdf_salt: r.read_bytes()?,
        id_hash_dst: r.read_bytes()?,
        hash_g2_element_dst: r.read_bytes()?,
    };
    r.finish()?;
    Ok(cfg)
}

#[wasm_bindgen]
pub struct WasmBatchEncryptor {
    inner: batch_encryption::BatchEncryptor,
}

#[wasm_bindgen]
impl WasmBatchEncryptor {
    pub fn config(&self) -> Vec<u8> {
        encode_batch_config(&self.inner.config())
    }

    pub fn encrypt(
        &self,
        encryption_key_bcs: &[u8],
        plaintext_bcs: &[u8],
        associated_data_bcs: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        js_result(
            self.inner
                .encrypt(encryption_key_bcs, plaintext_bcs, associated_data_bcs),
        )
    }
}

#[wasm_bindgen]
pub fn batch_encryptor_from_preset(preset_ordinal: u8) -> Result<WasmBatchEncryptor, JsError> {
    let preset = js_result(decode_batch_preset(preset_ordinal))?;
    Ok(WasmBatchEncryptor {
        inner: batch_encryption::BatchEncryptor::from_preset(preset),
    })
}

#[wasm_bindgen]
pub fn batch_encryptor_from_config(encoded_config: &[u8]) -> Result<WasmBatchEncryptor, JsError> {
    let cfg = js_result(decode_batch_config(encoded_config))?;
    Ok(WasmBatchEncryptor {
        inner: js_result(batch_encryption::BatchEncryptor::from_config(cfg))?,
    })
}

#[wasm_bindgen]
pub fn batch_encryption_preset_config(preset_ordinal: u8) -> Result<Vec<u8>, JsError> {
    let preset = js_result(decode_batch_preset(preset_ordinal))?;
    Ok(encode_batch_config(&preset.config()))
}

// --- Confidential Assets ---

fn decode_asset_preset(ordinal: u8) -> KryptoResult<confidential::ConfidentialAssetPreset> {
    match ordinal {
        0 => Ok(confidential::ConfidentialAssetPreset::Aptos),
        _ => Err(KryptoError::InvalidInput),
    }
}

fn encode_asset_config(cfg: &confidential::ConfidentialAssetConfig) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.write_bytes(&cfg.blinding_base_point);
    w.write_bytes(&cfg.range_proof_domain);
    w.write_u8(cfg.range_bit_width);
    w.write_bytes(&cfg.framework_address);
    w.write_string(&cfg.registration_protocol);
    w.write_string(&cfg.registration_type);
    w.write_string(&cfg.key_rotation_protocol);
    w.write_string(&cfg.key_rotation_type);
    w.write_string(&cfg.withdraw_protocol);
    w.write_string(&cfg.withdraw_type);
    w.write_string(&cfg.transfer_protocol);
    w.write_string(&cfg.transfer_type);
    w.into_vec()
}

fn decode_asset_config(encoded: &[u8]) -> KryptoResult<confidential::ConfidentialAssetConfig> {
    let mut r = ByteReader::new(encoded);
    let cfg = confidential::ConfidentialAssetConfig {
        blinding_base_point: r.read_bytes()?,
        range_proof_domain: r.read_bytes()?,
        range_bit_width: r.read_u8()?,
        framework_address: r.read_bytes()?,
        registration_protocol: r.read_string()?,
        registration_type: r.read_string()?,
        key_rotation_protocol: r.read_string()?,
        key_rotation_type: r.read_string()?,
        withdraw_protocol: r.read_string()?,
        withdraw_type: r.read_string()?,
        transfer_protocol: r.read_string()?,
        transfer_type: r.read_string()?,
    };
    r.finish()?;
    Ok(cfg)
}

fn encode_ciphertext(ct: &confidential::TwistedElGamalCiphertextBytes) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.write_bytes(&ct.commitment);
    w.write_bytes(&ct.handle);
    w.write_bytes(&ct.randomness);
    w.into_vec()
}

fn write_sigma_proof(w: &mut ByteWriter, proof: &confidential::ConfidentialSigmaProofBytes) {
    w.write_vec_bytes(&proof.commitment);
    w.write_vec_bytes(&proof.response);
}

fn read_sigma_proof(
    r: &mut ByteReader<'_>,
) -> KryptoResult<confidential::ConfidentialSigmaProofBytes> {
    Ok(confidential::ConfidentialSigmaProofBytes {
        commitment: r.read_vec_bytes()?,
        response: r.read_vec_bytes()?,
    })
}

#[wasm_bindgen]
pub struct WasmConfidentialAssetScheme {
    inner: confidential::ConfidentialAssetScheme,
}

#[wasm_bindgen]
impl WasmConfidentialAssetScheme {
    pub fn config(&self) -> Vec<u8> {
        encode_asset_config(&self.inner.config())
    }

    pub fn generate_keypair(&self) -> Vec<u8> {
        let kp = self.inner.generate_keypair();
        let mut w = ByteWriter::new();
        w.write_bytes(&kp.public_key);
        w.write_bytes(&kp.private_key);
        w.into_vec()
    }

    pub fn public_key_from_private(&self, private_key: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result(self.inner.public_key_from_private(private_key.to_vec()))
    }

    pub fn encrypt(&self, encoded_args: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let public_key = r.read_bytes()?;
            let amount = r.read_u64()?;
            let randomness = r.read_opt_bytes()?;
            r.finish()?;
            let ct = self
                .inner
                .encrypt(&public_key, amount, randomness.as_deref())?;
            Ok(encode_ciphertext(&ct))
        })())
    }

    /// Returns 8-byte little-endian `u64` amount.
    pub fn decrypt(
        &self,
        private_key: &[u8],
        commitment: &[u8],
        handle: &[u8],
        bit_width: u8,
    ) -> Result<Vec<u8>, JsError> {
        let amount =
            js_result(
                self.inner
                    .decrypt(private_key.to_vec(), commitment, handle, bit_width),
            )?;
        Ok(amount.to_le_bytes().to_vec())
    }

    pub fn range_prove(&self, encoded_args: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let values = r.read_vec_u64()?;
            let blindings = r.read_vec_bytes()?;
            r.finish()?;
            let rp = self.inner.range_prove(&values, blindings)?;
            let mut w = ByteWriter::new();
            w.write_bytes(&rp.proof);
            w.write_vec_bytes(&rp.commitments);
            Ok(w.into_vec())
        })())
    }

    pub fn range_verify(&self, encoded_args: &[u8]) -> Result<bool, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let proof = r.read_bytes()?;
            let commitments = r.read_vec_bytes()?;
            r.finish()?;
            self.inner.range_verify(&proof, &commitments)
        })())
    }

    pub fn registration_prove(
        &self,
        private_key: &[u8],
        sender_address: &[u8],
        token_address: &[u8],
        chain_id: u8,
    ) -> Result<Vec<u8>, JsError> {
        let proof = js_result(self.inner.registration_prove(
            private_key.to_vec(),
            sender_address,
            token_address,
            chain_id,
        ))?;
        let mut w = ByteWriter::new();
        write_sigma_proof(&mut w, &proof);
        Ok(w.into_vec())
    }

    pub fn registration_verify(&self, encoded_args: &[u8]) -> Result<bool, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let public_key = r.read_bytes()?;
            let sender_address = r.read_bytes()?;
            let token_address = r.read_bytes()?;
            let chain_id = r.read_u8()?;
            let proof = read_sigma_proof(&mut r)?;
            r.finish()?;
            self.inner.registration_verify(
                &public_key,
                &sender_address,
                &token_address,
                chain_id,
                &proof,
            )
        })())
    }

    pub fn key_rotation_prove(&self, encoded_args: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let current_private_key = r.read_bytes()?;
            let new_private_key = r.read_bytes()?;
            let old_handles = r.read_vec_bytes()?;
            let sender_address = r.read_bytes()?;
            let token_address = r.read_bytes()?;
            let chain_id = r.read_u8()?;
            r.finish()?;
            let res = self.inner.key_rotation_prove(
                current_private_key,
                new_private_key,
                old_handles,
                &sender_address,
                &token_address,
                chain_id,
            )?;
            let mut w = ByteWriter::new();
            w.write_bytes(&res.new_public_key);
            w.write_vec_bytes(&res.new_handles);
            write_sigma_proof(&mut w, &res.proof);
            Ok(w.into_vec())
        })())
    }

    pub fn key_rotation_verify(&self, encoded_args: &[u8]) -> Result<bool, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let old_public_key = r.read_bytes()?;
            let new_public_key = r.read_bytes()?;
            let old_handles = r.read_vec_bytes()?;
            let new_handles = r.read_vec_bytes()?;
            let sender_address = r.read_bytes()?;
            let token_address = r.read_bytes()?;
            let chain_id = r.read_u8()?;
            let proof = read_sigma_proof(&mut r)?;
            r.finish()?;
            self.inner.key_rotation_verify(
                old_public_key,
                new_public_key,
                old_handles,
                new_handles,
                &sender_address,
                &token_address,
                chain_id,
                &proof,
            )
        })())
    }

    pub fn withdraw_prove(&self, encoded_input: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_input);
            let input = confidential::ConfidentialWithdrawProofInputBytes {
                private_key: r.read_bytes()?,
                sender_address: r.read_bytes()?,
                token_address: r.read_bytes()?,
                chain_id: r.read_u8()?,
                amount: r.read_u64()?,
                old_commitments: r.read_vec_bytes()?,
                old_handles: r.read_vec_bytes()?,
                new_commitments: r.read_vec_bytes()?,
                new_handles: r.read_vec_bytes()?,
                new_amount_chunks: r.read_vec_u64()?,
                new_randomness: r.read_vec_bytes()?,
                auditor_public_key: r.read_opt_bytes()?,
                new_auditor_handles: r.read_vec_bytes()?,
            };
            r.finish()?;
            let proof = self.inner.withdraw_prove(input)?;
            let mut w = ByteWriter::new();
            write_sigma_proof(&mut w, &proof);
            Ok(w.into_vec())
        })())
    }

    pub fn withdraw_verify(&self, encoded_args: &[u8]) -> Result<bool, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let input = confidential::ConfidentialWithdrawStatementBytes {
                sender_address: r.read_bytes()?,
                token_address: r.read_bytes()?,
                chain_id: r.read_u8()?,
                amount: r.read_u64()?,
                public_key: r.read_bytes()?,
                old_commitments: r.read_vec_bytes()?,
                old_handles: r.read_vec_bytes()?,
                new_commitments: r.read_vec_bytes()?,
                new_handles: r.read_vec_bytes()?,
                auditor_public_key: r.read_opt_bytes()?,
                new_auditor_handles: r.read_vec_bytes()?,
            };
            let proof = read_sigma_proof(&mut r)?;
            r.finish()?;
            self.inner.withdraw_verify(input, &proof)
        })())
    }

    pub fn transfer_prove(&self, encoded_input: &[u8]) -> Result<Vec<u8>, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_input);
            let input = confidential::ConfidentialTransferProofInputBytes {
                private_key: r.read_bytes()?,
                sender_address: r.read_bytes()?,
                recipient_address: r.read_bytes()?,
                token_address: r.read_bytes()?,
                chain_id: r.read_u8()?,
                recipient_public_key: r.read_bytes()?,
                old_commitments: r.read_vec_bytes()?,
                old_handles: r.read_vec_bytes()?,
                new_commitments: r.read_vec_bytes()?,
                new_handles: r.read_vec_bytes()?,
                new_amount_chunks: r.read_vec_u64()?,
                new_randomness: r.read_vec_bytes()?,
                transfer_commitments: r.read_vec_bytes()?,
                transfer_sender_handles: r.read_vec_bytes()?,
                transfer_recipient_handles: r.read_vec_bytes()?,
                transfer_amount_chunks: r.read_vec_u64()?,
                transfer_randomness: r.read_vec_bytes()?,
                has_effective_auditor: r.read_bool()?,
                auditor_public_keys: r.read_vec_bytes()?,
                effective_new_balance_handles: r.read_vec_bytes()?,
                auditor_transfer_handles: r.read_vec_bytes()?,
            };
            r.finish()?;
            let proof = self.inner.transfer_prove(input)?;
            let mut w = ByteWriter::new();
            write_sigma_proof(&mut w, &proof);
            Ok(w.into_vec())
        })())
    }

    pub fn transfer_verify(&self, encoded_args: &[u8]) -> Result<bool, JsError> {
        js_result((|| {
            let mut r = ByteReader::new(encoded_args);
            let input = confidential::ConfidentialTransferStatementBytes {
                sender_address: r.read_bytes()?,
                recipient_address: r.read_bytes()?,
                token_address: r.read_bytes()?,
                chain_id: r.read_u8()?,
                sender_public_key: r.read_bytes()?,
                recipient_public_key: r.read_bytes()?,
                old_commitments: r.read_vec_bytes()?,
                old_handles: r.read_vec_bytes()?,
                new_commitments: r.read_vec_bytes()?,
                new_handles: r.read_vec_bytes()?,
                transfer_commitments: r.read_vec_bytes()?,
                transfer_sender_handles: r.read_vec_bytes()?,
                transfer_recipient_handles: r.read_vec_bytes()?,
                has_effective_auditor: r.read_bool()?,
                auditor_public_keys: r.read_vec_bytes()?,
                effective_new_balance_handles: r.read_vec_bytes()?,
                auditor_transfer_handles: r.read_vec_bytes()?,
            };
            let proof = read_sigma_proof(&mut r)?;
            r.finish()?;
            self.inner.transfer_verify(input, &proof)
        })())
    }
}

#[wasm_bindgen]
pub fn confidential_asset_scheme_from_preset(
    preset_ordinal: u8,
) -> Result<WasmConfidentialAssetScheme, JsError> {
    let preset = js_result(decode_asset_preset(preset_ordinal))?;
    Ok(WasmConfidentialAssetScheme {
        inner: confidential::ConfidentialAssetScheme::from_preset(preset),
    })
}

#[wasm_bindgen]
pub fn confidential_asset_scheme_from_config(
    encoded_config: &[u8],
) -> Result<WasmConfidentialAssetScheme, JsError> {
    let cfg = js_result(decode_asset_config(encoded_config))?;
    Ok(WasmConfidentialAssetScheme {
        inner: js_result(confidential::ConfidentialAssetScheme::from_config(cfg))?,
    })
}

#[wasm_bindgen]
pub fn confidential_asset_preset_config(preset_ordinal: u8) -> Result<Vec<u8>, JsError> {
    let preset = js_result(decode_asset_preset(preset_ordinal))?;
    Ok(encode_asset_config(&preset.config()))
}

#[wasm_bindgen]
pub fn twisted_ed25519_private_key_from_signature(signature: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(keys::private_key_from_signature(signature.to_vec()))
}

#[wasm_bindgen]
pub fn twisted_elgamal_encrypt_zero_randomness(encoded_amount: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result((|| {
        let mut r = ByteReader::new(encoded_amount);
        let amount = r.read_u64()?;
        r.finish()?;
        Ok(encode_ciphertext(&elgamal::encrypt_zero_randomness(amount)))
    })())
}

#[wasm_bindgen]
pub fn twisted_elgamal_combine(
    left_commitment: &[u8],
    left_handle: &[u8],
    right_commitment: &[u8],
    right_handle: &[u8],
    subtract: bool,
) -> Result<Vec<u8>, JsError> {
    Ok(encode_ciphertext(&js_result(elgamal::combine(
        left_commitment,
        left_handle,
        right_commitment,
        right_handle,
        subtract,
    ))?))
}

#[wasm_bindgen]
pub fn ristretto_solve_bounded_discrete_log(
    compressed_point: &[u8],
    bit_width: u8,
) -> Result<Vec<u8>, JsError> {
    let amount = js_result(dlog::solve_bounded_discrete_log(
        compressed_point,
        bit_width,
    ))?;
    Ok(amount.to_le_bytes().to_vec())
}
