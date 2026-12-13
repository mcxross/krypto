// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! BIP-39 mnemonics, hardened SLIP-0010 (Ed25519 & ML-DSA-65), and BIP-32 (secp256k1 / secp256r1).

use bip39::{Language, Mnemonic};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::{NonZeroScalar, PrimeField};
use k256::{FieldBytes as K256FieldBytes, PublicKey as K256PublicKey, Scalar as K256Scalar};
use krypto_error::{KryptoError, KryptoResult};
use subtle::CtOption;
use zeroize::Zeroize;

use crate::kdf::hmac_sha512;
use crate::{ed25519, secp256k1, secp256r1, KeyPairBytes};

pub const SLIP10_MIN_SEED_LENGTH: usize = 16;
pub const SLIP10_MAX_SEED_LENGTH: usize = 64;
pub const ED25519_SLIP10_MASTER_KEY: &[u8] = b"ed25519 seed";
/// Master key proposed in satoshilabs/slips#1968 for ML-DSA-65.
pub const MLDSA65_SLIP10_MASTER_KEY: &[u8] = b"ML-DSA-65 seed";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SignatureScheme {
    Ed25519,
    Secp256k1,
    Secp256r1,
    MlDsa65,
}

#[derive(Clone)]
pub struct Slip10Node {
    pub secret: [u8; 32],
    pub chain_code: [u8; 32],
}

impl Drop for Slip10Node {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.chain_code.zeroize();
    }
}

fn ensure_mnemonic_word_count(word_count: usize) -> KryptoResult<usize> {
    if (12..=24).contains(&word_count) && word_count.is_multiple_of(3) {
        Ok(word_count)
    } else {
        Err(KryptoError::InvalidInput)
    }
}

fn parse_mnemonic(phrase: &str) -> KryptoResult<Mnemonic> {
    Mnemonic::parse_in_normalized(Language::English, phrase).map_err(|_| KryptoError::InvalidInput)
}

pub fn parse_derivation_path(path: &str) -> KryptoResult<Vec<(u32, bool)>> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    let mut work = trimmed;
    if work.starts_with("m/") || work.starts_with("M/") {
        work = &work[2..];
    } else if work == "m" || work == "M" {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for part in work.split('/') {
        if part.is_empty() {
            return Err(KryptoError::InvalidInput);
        }
        let hardened = part.ends_with('\'') || part.ends_with('H') || part.ends_with('h');
        let index_str = if hardened {
            &part[..part.len() - 1]
        } else {
            part
        };
        let index: u32 = index_str.parse().map_err(|_| KryptoError::InvalidInput)?;
        if index >= 0x8000_0000 {
            return Err(KryptoError::InvalidInput);
        }
        out.push((index, hardened));
    }
    Ok(out)
}

/// Derives a hardened SLIP-0010 node from `seed` under `master_key` along `indexes`.
pub fn slip10_derive_hardened(
    master_key: &[u8],
    seed: &[u8],
    indexes: &[u32],
) -> KryptoResult<Slip10Node> {
    if seed.len() < SLIP10_MIN_SEED_LENGTH {
        return Err(KryptoError::InputTooShort(SLIP10_MIN_SEED_LENGTH as u64));
    }
    if seed.len() > SLIP10_MAX_SEED_LENGTH {
        return Err(KryptoError::InputTooLong(SLIP10_MAX_SEED_LENGTH as u64));
    }

    let mut i = hmac_sha512(master_key, seed)?;
    let mut node = Slip10Node {
        secret: i[0..32].try_into().unwrap(),
        chain_code: i[32..64].try_into().unwrap(),
    };
    i.zeroize();

    for &index in indexes {
        let mut data = [0u8; 37];
        data[1..33].copy_from_slice(&node.secret);
        data[33..37].copy_from_slice(&(index | 0x8000_0000).to_be_bytes());
        let mut child = hmac_sha512(&node.chain_code, &data)?;
        data.zeroize();
        node.secret.copy_from_slice(&child[0..32]);
        node.chain_code.copy_from_slice(&child[32..64]);
        child.zeroize();
    }
    Ok(node)
}

/// Derives a hardened SLIP-0010 node from `seed` under `master_key` along a string path.
pub fn slip10_derive_path(
    master_key: &[u8],
    seed: &[u8],
    path: &str,
) -> KryptoResult<Slip10Node> {
    let steps = parse_derivation_path(path)?;
    let mut indexes = Vec::with_capacity(steps.len());
    for (index, hardened) in steps {
        if !hardened {
            return Err(KryptoError::InvalidInput);
        }
        indexes.push(index);
    }
    slip10_derive_hardened(master_key, seed, &indexes)
}

fn ct_option_to_result<T>(value: CtOption<T>) -> KryptoResult<T> {
    Option::<T>::from(value).ok_or(KryptoError::InvalidInput)
}

fn bip32_master_key(seed: &[u8]) -> KryptoResult<(K256Scalar, [u8; 32])> {
    let mut i = hmac_sha512(b"Bitcoin seed", seed)?;
    let mut il_bytes = [0u8; 32];
    il_bytes.copy_from_slice(&i[0..32]);
    let scalar = ct_option_to_result(K256Scalar::from_repr(K256FieldBytes::from(il_bytes)))?;
    il_bytes.zeroize();
    let mut chaincode = [0u8; 32];
    chaincode.copy_from_slice(&i[32..64]);
    i.zeroize();
    Ok((scalar, chaincode))
}

fn bip32_derive_child(
    parent_key: K256Scalar,
    chaincode: [u8; 32],
    index: u32,
    hardened: bool,
) -> KryptoResult<(K256Scalar, [u8; 32])> {
    let mut data = Vec::with_capacity(37);
    let child_index = if hardened { index | 0x8000_0000 } else { index };
    if hardened {
        data.push(0u8);
        data.extend_from_slice(&parent_key.to_bytes());
    } else {
        let nonzero = ct_option_to_result(NonZeroScalar::new(parent_key))?;
        let public = K256PublicKey::from_secret_scalar(&nonzero);
        let encoded = public.to_encoded_point(true);
        data.extend_from_slice(encoded.as_bytes());
    }
    data.extend_from_slice(&child_index.to_be_bytes());
    let mut i = hmac_sha512(&chaincode, &data)?;
    data.zeroize();

    let mut il_bytes = [0u8; 32];
    il_bytes.copy_from_slice(&i[0..32]);
    let il_scalar = ct_option_to_result(K256Scalar::from_repr(K256FieldBytes::from(il_bytes)))?;
    il_bytes.zeroize();
    let child_key = il_scalar + parent_key;
    if bool::from(child_key.is_zero()) {
        i.zeroize();
        return Err(KryptoError::InvalidInput);
    }
    let mut child_chaincode = [0u8; 32];
    child_chaincode.copy_from_slice(&i[32..64]);
    i.zeroize();
    Ok((child_key, child_chaincode))
}

fn bip32_derive_private_key(seed: &[u8], path: &str) -> KryptoResult<Vec<u8>> {
    let steps = parse_derivation_path(path)?;
    let (mut key, mut chaincode) = bip32_master_key(seed)?;
    for (index, hardened) in steps {
        let (child_key, child_chaincode) = bip32_derive_child(key, chaincode, index, hardened)?;
        key = child_key;
        chaincode = child_chaincode;
    }
    let out = key.to_bytes().to_vec();
    chaincode.zeroize();
    Ok(out)
}

pub fn generate(word_count: u32) -> KryptoResult<String> {
    let count = ensure_mnemonic_word_count(word_count as usize)?;
    let mnemonic =
        Mnemonic::generate_in(Language::English, count).map_err(|_| KryptoError::InvalidInput)?;
    Ok(mnemonic.to_string())
}

pub fn validate(phrase: &str) -> bool {
    Mnemonic::parse_in_normalized(Language::English, phrase).is_ok()
}

pub fn to_seed(phrase: &str, passphrase: &str) -> KryptoResult<Vec<u8>> {
    let mnemonic = parse_mnemonic(phrase)?;
    Ok(mnemonic.to_seed(passphrase).to_vec())
}

pub fn derive_private_key(
    phrase: &str,
    passphrase: &str,
    scheme: SignatureScheme,
    path: &str,
) -> KryptoResult<Vec<u8>> {
    let mnemonic = parse_mnemonic(phrase)?;
    let mut seed = mnemonic.to_seed(passphrase);
    let result = match scheme {
        SignatureScheme::Ed25519 => {
            slip10_derive_path(ED25519_SLIP10_MASTER_KEY, &seed, path).map(|n| n.secret.to_vec())
        }
        SignatureScheme::MlDsa65 => {
            slip10_derive_path(MLDSA65_SLIP10_MASTER_KEY, &seed, path).map(|n| n.secret.to_vec())
        }
        SignatureScheme::Secp256k1 | SignatureScheme::Secp256r1 => {
            bip32_derive_private_key(&seed, path)
        }
    };
    seed.zeroize();
    result
}

pub fn derive_public_key(
    phrase: &str,
    passphrase: &str,
    scheme: SignatureScheme,
    path: &str,
) -> KryptoResult<Vec<u8>> {
    let private_key = derive_private_key(phrase, passphrase, scheme, path)?;
    match scheme {
        SignatureScheme::Ed25519 => ed25519::public_key_from_private(private_key),
        SignatureScheme::Secp256k1 => secp256k1::public_key_from_private(private_key),
        SignatureScheme::Secp256r1 => secp256r1::public_key_from_private(private_key),
        SignatureScheme::MlDsa65 => Err(KryptoError::General(
            "Use krypto-pq to derive ML-DSA-65 public keys".to_string(),
        )),
    }
}

pub fn derive_keypair(
    phrase: &str,
    passphrase: &str,
    scheme: SignatureScheme,
    path: &str,
) -> KryptoResult<KeyPairBytes> {
    let private_key = derive_private_key(phrase, passphrase, scheme, path)?;
    let public_key = match scheme {
        SignatureScheme::Ed25519 => ed25519::public_key_from_private(private_key.clone())?,
        SignatureScheme::Secp256k1 => secp256k1::public_key_from_private(private_key.clone())?,
        SignatureScheme::Secp256r1 => secp256r1::public_key_from_private(private_key.clone())?,
        SignatureScheme::MlDsa65 => {
            return Err(KryptoError::General(
                "Use krypto-pq to derive ML-DSA-65 keypairs".to_string(),
            ));
        }
    };
    Ok(KeyPairBytes {
        public_key,
        private_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn mnemonic_generation_validation_and_derivation() {
        for &count in &[12u32, 15, 18, 21, 24] {
            let phrase = generate(count).unwrap();
            assert!(validate(&phrase));
        }
        assert!(generate(11).is_err());
        assert!(!validate("not a valid mnemonic"));
        assert_eq!(to_seed(TEST_MNEMONIC, "").unwrap().len(), 64);

        let ed = derive_keypair(
            TEST_MNEMONIC,
            "",
            SignatureScheme::Ed25519,
            "m/44'/784'/0'/0'/0'",
        )
        .unwrap();
        assert_eq!(ed.private_key.len(), 32);
        assert_eq!(ed.public_key.len(), 32);
        assert_eq!(
            ed25519::public_key_from_private(ed.private_key).unwrap(),
            ed.public_key
        );

        assert!(derive_private_key(
            TEST_MNEMONIC,
            "",
            SignatureScheme::Ed25519,
            "m/44'/784'/0'/0/0",
        )
        .is_err());

        let k1 = derive_keypair(
            TEST_MNEMONIC,
            "",
            SignatureScheme::Secp256k1,
            "m/44'/0'/0'/0/0",
        )
        .unwrap();
        assert_eq!(k1.public_key.len(), 33);

        let r1 = derive_keypair(
            TEST_MNEMONIC,
            "",
            SignatureScheme::Secp256r1,
            "m/44'/0'/0'/0/1",
        )
        .unwrap();
        assert_eq!(r1.public_key.len(), 33);
    }
}
