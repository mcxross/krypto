// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Lean, pure-Rust classical cryptography primitives for `krypto`.

pub mod aes;
pub mod ed25519;
pub mod hash;
pub mod kdf;
pub mod mnemonic;
pub mod random;
pub mod secp256k1;
pub mod secp256r1;

/// Raw public/private keypair bytes returned by key-generation and derivation helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}
