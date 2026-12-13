// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Cryptographic hash functions (`SHA-2`, `SHA-3`, `Keccak-256`, `BLAKE2b-256`).

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use sha2::{Sha256, Sha512};
use sha3::{Keccak256, Sha3_256, Sha3_512};

pub type Blake2b256 = Blake2b<U32>;

pub fn sha256(message: &[u8]) -> Vec<u8> {
    Sha256::digest(message).to_vec()
}

pub fn sha512(message: &[u8]) -> Vec<u8> {
    Sha512::digest(message).to_vec()
}

pub fn sha3_256(message: &[u8]) -> Vec<u8> {
    Sha3_256::digest(message).to_vec()
}

pub fn sha3_512(message: &[u8]) -> Vec<u8> {
    Sha3_512::digest(message).to_vec()
}

pub fn keccak256(message: &[u8]) -> Vec<u8> {
    Keccak256::digest(message).to_vec()
}

pub fn blake2b256(message: &[u8]) -> Vec<u8> {
    Blake2b256::digest(message).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_lengths_and_vectors() {
        assert_eq!(sha256(b"abc").len(), 32);
        assert_eq!(sha512(b"abc").len(), 64);
        assert_eq!(sha3_256(b"abc").len(), 32);
        assert_eq!(sha3_512(b"abc").len(), 64);
        assert_eq!(keccak256(b"abc").len(), 32);
        assert_eq!(blake2b256(b"abc").len(), 32);
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
