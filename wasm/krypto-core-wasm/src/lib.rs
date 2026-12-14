// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_core::{aes, ed25519, hash, kdf, mnemonic, random, secp256k1, secp256r1, KeyPairBytes};
use krypto_error::KryptoError;
use krypto_wasm_common::{js_result, to_js_error, ByteReader, ByteWriter};
use wasm_bindgen::prelude::*;

fn encode_keypair(kp: KeyPairBytes) -> Vec<u8> {
    let mut w = ByteWriter::with_capacity(8 + kp.public_key.len() + kp.private_key.len());
    w.write_bytes(&kp.public_key);
    w.write_bytes(&kp.private_key);
    w.into_vec()
}

fn decode_signature_scheme(ordinal: u8) -> Result<mnemonic::SignatureScheme, JsError> {
    match ordinal {
        0 => Ok(mnemonic::SignatureScheme::Ed25519),
        1 => Ok(mnemonic::SignatureScheme::Secp256k1),
        2 => Ok(mnemonic::SignatureScheme::Secp256r1),
        3 => Ok(mnemonic::SignatureScheme::MlDsa65),
        _ => Err(to_js_error(KryptoError::InvalidInput)),
    }
}

// --- Ed25519 ---

#[wasm_bindgen]
pub fn ed25519_generate_keypair() -> Vec<u8> {
    encode_keypair(ed25519::generate_keypair())
}

#[wasm_bindgen]
pub fn ed25519_public_key_from_private(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(ed25519::public_key_from_private(private_key.to_vec()))
}

#[wasm_bindgen]
pub fn ed25519_sign(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(ed25519::sign(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn ed25519_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    js_result(ed25519::verify(public_key, message, signature))
}

#[wasm_bindgen]
pub fn ed25519_verify_batch(encoded_batch: &[u8]) -> Result<bool, JsError> {
    js_result((|| {
        let mut r = ByteReader::new(encoded_batch);
        let public_keys = r.read_vec_bytes()?;
        let messages = r.read_vec_bytes()?;
        let signatures = r.read_vec_bytes()?;
        r.finish()?;
        ed25519::verify_batch(&public_keys, &messages, &signatures)
    })())
}

// --- Secp256k1 ---

#[wasm_bindgen]
pub fn secp256k1_generate_keypair() -> Vec<u8> {
    encode_keypair(secp256k1::generate_keypair())
}

#[wasm_bindgen]
pub fn secp256k1_public_key_from_private(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::public_key_from_private(private_key.to_vec()))
}

#[wasm_bindgen]
pub fn secp256k1_public_key_uncompressed(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::public_key_uncompressed(private_key.to_vec()))
}

#[wasm_bindgen]
pub fn secp256k1_sign(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::sign(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn secp256k1_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    js_result(secp256k1::verify(public_key, message, signature))
}

#[wasm_bindgen]
pub fn secp256k1_sign_sha3_256(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::sign_sha3_256(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn secp256k1_verify_sha3_256(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    js_result(secp256k1::verify_sha3_256(public_key, message, signature))
}

#[wasm_bindgen]
pub fn secp256k1_sign_recoverable(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::sign_recoverable(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn secp256k1_recover_public_key(message: &[u8], signature: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::recover_public_key(message, signature))
}

#[wasm_bindgen]
pub fn secp256k1_sign_recoverable_keccak256(
    private_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::sign_recoverable_keccak256(
        private_key.to_vec(),
        message,
    ))
}

#[wasm_bindgen]
pub fn secp256k1_recover_public_key_keccak256(
    message: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, JsError> {
    js_result(secp256k1::recover_public_key_keccak256(message, signature))
}

// --- Secp256r1 ---

#[wasm_bindgen]
pub fn secp256r1_generate_keypair() -> Vec<u8> {
    encode_keypair(secp256r1::generate_keypair())
}

#[wasm_bindgen]
pub fn secp256r1_public_key_from_private(private_key: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256r1::public_key_from_private(private_key.to_vec()))
}

#[wasm_bindgen]
pub fn secp256r1_normalize_public_key(
    public_key: &[u8],
    compressed: bool,
) -> Result<Vec<u8>, JsError> {
    js_result(secp256r1::normalize_public_key(public_key, compressed))
}

#[wasm_bindgen]
pub fn secp256r1_sign(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256r1::sign(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn secp256r1_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    js_result(secp256r1::verify(public_key, message, signature))
}

#[wasm_bindgen]
pub fn secp256r1_sign_sha3_256(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256r1::sign_sha3_256(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn secp256r1_verify_sha3_256(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsError> {
    js_result(secp256r1::verify_sha3_256(public_key, message, signature))
}

#[wasm_bindgen]
pub fn secp256r1_sign_recoverable(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256r1::sign_recoverable(private_key.to_vec(), message))
}

#[wasm_bindgen]
pub fn secp256r1_recover_public_key(message: &[u8], signature: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(secp256r1::recover_public_key(message, signature))
}

// --- Hashes & KDF ---

#[wasm_bindgen]
pub fn sha256(message: &[u8]) -> Vec<u8> {
    hash::sha256(message)
}

#[wasm_bindgen]
pub fn sha512(message: &[u8]) -> Vec<u8> {
    hash::sha512(message)
}

#[wasm_bindgen]
pub fn sha3_256(message: &[u8]) -> Vec<u8> {
    hash::sha3_256(message)
}

#[wasm_bindgen]
pub fn sha3_512(message: &[u8]) -> Vec<u8> {
    hash::sha3_512(message)
}

#[wasm_bindgen]
pub fn keccak256(message: &[u8]) -> Vec<u8> {
    hash::keccak256(message)
}

#[wasm_bindgen]
pub fn blake2b256(message: &[u8]) -> Vec<u8> {
    hash::blake2b256(message)
}

#[wasm_bindgen]
pub fn hmac_sha3_256_digest(key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    js_result(kdf::hmac_sha3_256_digest(key, message))
}

#[wasm_bindgen]
pub fn hkdf_sha3_256_expand(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output_length: u32,
) -> Result<Vec<u8>, JsError> {
    js_result(kdf::hkdf_sha3_256_expand(
        ikm,
        salt,
        info,
        output_length as usize,
    ))
}

// --- Symmetric AEAD (AES-256-GCM) ---

#[wasm_bindgen]
pub fn aes_256_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    js_result(aes::aes_256_gcm_encrypt(key, nonce, plaintext, aad))
}

#[wasm_bindgen]
pub fn aes_256_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, JsError> {
    js_result(aes::aes_256_gcm_decrypt(key, nonce, ciphertext, aad))
}

// --- Random ---

#[wasm_bindgen]
pub fn secure_random_bytes(length: u32) -> Result<Vec<u8>, JsError> {
    js_result(random::secure_random_bytes(length))
}

// --- BIP-39 / SLIP-0010 / BIP-32 ---

#[wasm_bindgen]
pub fn mnemonic_generate(word_count: u32) -> Result<String, JsError> {
    js_result(mnemonic::generate(word_count))
}

#[wasm_bindgen]
pub fn mnemonic_validate(phrase: &str) -> bool {
    mnemonic::validate(phrase)
}

#[wasm_bindgen]
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<Vec<u8>, JsError> {
    js_result(mnemonic::to_seed(phrase, passphrase))
}

#[wasm_bindgen]
pub fn mnemonic_derive_private_key(
    phrase: &str,
    passphrase: &str,
    scheme_ordinal: u8,
    path: &str,
) -> Result<Vec<u8>, JsError> {
    let scheme = decode_signature_scheme(scheme_ordinal)?;
    js_result(mnemonic::derive_private_key(
        phrase, passphrase, scheme, path,
    ))
}

#[wasm_bindgen]
pub fn mnemonic_derive_public_key(
    phrase: &str,
    passphrase: &str,
    scheme_ordinal: u8,
    path: &str,
) -> Result<Vec<u8>, JsError> {
    let scheme = decode_signature_scheme(scheme_ordinal)?;
    js_result(mnemonic::derive_public_key(
        phrase, passphrase, scheme, path,
    ))
}

#[wasm_bindgen]
pub fn mnemonic_derive_keypair(
    phrase: &str,
    passphrase: &str,
    scheme_ordinal: u8,
    path: &str,
) -> Result<Vec<u8>, JsError> {
    let scheme = decode_signature_scheme(scheme_ordinal)?;
    Ok(encode_keypair(js_result(mnemonic::derive_keypair(
        phrase, passphrase, scheme, path,
    ))?))
}
