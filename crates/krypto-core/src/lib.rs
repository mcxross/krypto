// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Lean, pure-Rust classical cryptography primitives for `krypto`.

#[cfg(feature = "aes")]
pub mod aes;
#[cfg(feature = "mnemonic")]
mod bip39;
#[cfg(feature = "ed25519")]
pub mod ed25519;
pub mod hash;
pub mod kdf;
#[cfg(feature = "mnemonic")]
pub mod mnemonic;
pub mod random;
#[cfg(feature = "secp256k1")]
pub mod secp256k1;
#[cfg(feature = "secp256r1")]
pub mod secp256r1;

/// Raw public/private keypair bytes returned by key-generation and derivation helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPairBytes {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}
