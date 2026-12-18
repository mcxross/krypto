// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! ML-DSA-65 (FIPS 204) post-quantum signatures backed by `mysten-mldsa-native-rs`.
//!
//! - Private key serialization is the 32-byte FIPS 204 seed.
//! - Signing is hedged (fresh 32 bytes from OS CSPRNG per call) with empty context `b""`.
//! - HD derivation follows SLIP-0010 (`"ML-DSA-65 seed"`, default path `m/94'/784'/0'/0'/0'`).

use krypto_core::hash::blake2b256;
use krypto_core::mnemonic::{
    slip10_derive_hardened, slip10_derive_path, to_seed as mnemonic_to_seed,
    MLDSA65_SLIP10_MASTER_KEY,
};
use krypto_core::KeyPairBytes;
use krypto_error::{ensure_len, KryptoError, KryptoResult};
use mysten_mldsa_native_rs as mldsa;
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

pub const MLDSA65_SEED_LENGTH: usize = mldsa::SEED_LENGTH;
pub const MLDSA65_PRIVATE_KEY_LENGTH: usize = mldsa::SEED_LENGTH;
pub const MLDSA65_PUBLIC_KEY_LENGTH: usize = mldsa::PUBLIC_KEY_LENGTH;
pub const MLDSA65_SIGNATURE_LENGTH: usize = mldsa::SIGNATURE_LENGTH;
pub const DEFAULT_MLDSA65_DERIVATION_PATH: &str = "m/94'/784'/0'/0'/0'";

/// Stateful ML-DSA-65 signer that caches the 4,032-byte expanded signing key in memory
/// so repeated signatures do not re-expand the 32-byte FIPS 204 seed.
pub struct MlDsa65Signer {
    seed: mldsa::SigningKeySeed,
    signing_key: mldsa::SigningKey,
    verifying_key: Box<mldsa::VerifyingKey>,
}

impl MlDsa65Signer {
    /// Expands a 32-byte FIPS 204 seed into a cached signer instance.
    pub fn from_seed(seed_bytes: &[u8]) -> KryptoResult<Self> {
        ensure_len(seed_bytes.len(), MLDSA65_SEED_LENGTH)?;
        let seed =
            mldsa::SigningKeySeed::from_bytes(seed_bytes).map_err(|_| KryptoError::InvalidInput)?;
        let (signing_key, verifying_key) = seed.expand();
        Ok(Self {
            seed,
            signing_key,
            verifying_key: Box::new(verifying_key),
        })
    }

    /// Generates a fresh ML-DSA-65 signer from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed_bytes = [0u8; MLDSA65_SEED_LENGTH];
        OsRng.fill_bytes(&mut seed_bytes);
        let seed = mldsa::SigningKeySeed::from(seed_bytes);
        seed_bytes.zeroize();
        let (signing_key, verifying_key) = seed.expand();
        Self {
            seed,
            signing_key,
            verifying_key: Box::new(verifying_key),
        }
    }

    /// Derives an ML-DSA-65 signer from a BIP-39 mnemonic via SLIP-0010.
    pub fn from_mnemonic(phrase: &str, passphrase: &str, path: Option<&str>) -> KryptoResult<Self> {
        let mut bip39_seed = mnemonic_to_seed(phrase, passphrase)?;
        let node = slip10_derive_path(
            MLDSA65_SLIP10_MASTER_KEY,
            &bip39_seed,
            path.unwrap_or(DEFAULT_MLDSA65_DERIVATION_PATH),
        );
        bip39_seed.zeroize();
        let node = node?;
        Self::from_seed(&node.secret)
    }

    pub fn seed(&self) -> &[u8] {
        self.seed.as_ref()
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.verifying_key.as_bytes().to_vec()
    }

    /// Signs `message` with hedged FIPS 204 ML-DSA-65 (32 bytes OS randomness, empty context).
    pub fn sign(&self, message: &[u8]) -> KryptoResult<Vec<u8>> {
        let mut rnd = [0u8; mldsa::RND_LENGTH];
        OsRng.fill_bytes(&mut rnd);
        self.signing_key
            .sign(message, b"", &rnd)
            .map(|sig| sig.as_bytes().to_vec())
            .map_err(|_| KryptoError::General("ML-DSA-65 signing failed".to_string()))
    }
}

/// Generates a fresh ML-DSA-65 keypair (1,952-byte public key, 32-byte FIPS 204 seed private key).
pub fn generate_keypair() -> KeyPairBytes {
    let signer = MlDsa65Signer::generate();
    KeyPairBytes {
        public_key: signer.public_key(),
        private_key: signer.seed().to_vec(),
    }
}

/// Derives the 1,952-byte ML-DSA-65 public key from a 32-byte FIPS 204 seed.
pub fn public_key_from_seed(mut seed: Vec<u8>) -> KryptoResult<Vec<u8>> {
    let signer = MlDsa65Signer::from_seed(&seed)?;
    seed.zeroize();
    Ok(signer.public_key())
}

/// Signs `message` using a 32-byte FIPS 204 seed (hedged signing, empty context `b""`).
pub fn sign(mut seed: Vec<u8>, message: &[u8]) -> KryptoResult<Vec<u8>> {
    let signer = MlDsa65Signer::from_seed(&seed)?;
    seed.zeroize();
    signer.sign(message)
}

/// Verifies a pure ML-DSA-65 signature (empty context `b""`).
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> KryptoResult<bool> {
    ensure_len(public_key.len(), MLDSA65_PUBLIC_KEY_LENGTH)?;
    ensure_len(signature.len(), MLDSA65_SIGNATURE_LENGTH)?;

    let Ok(vk) = mldsa::VerifyingKey::from_bytes(public_key) else {
        return Ok(false);
    };
    let Ok(sig) = mldsa::Signature::from_bytes(signature) else {
        return Ok(false);
    };
    Ok(vk.verify(message, b"", &sig).is_ok())
}

/// Verifies a batch of ML-DSA-65 signatures (empty context `b""`) in a single FFI crossing.
pub fn verify_batch(
    public_keys: &[Vec<u8>],
    messages: &[Vec<u8>],
    signatures: &[Vec<u8>],
) -> KryptoResult<bool> {
    if public_keys.is_empty()
        || public_keys.len() != messages.len()
        || public_keys.len() != signatures.len()
    {
        return Err(KryptoError::InvalidInput);
    }
    for i in 0..public_keys.len() {
        if !verify(&public_keys[i], &messages[i], &signatures[i])? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Derives an ML-DSA-65 keypair from a 16..=64-byte BIP-39/SLIP-0010 seed along `path`
/// (defaults to `m/94'/784'/0'/0'/0'`).
pub fn derive_keypair_from_seed(seed: &[u8], path: Option<&str>) -> KryptoResult<KeyPairBytes> {
    let node = slip10_derive_path(
        MLDSA65_SLIP10_MASTER_KEY,
        seed,
        path.unwrap_or(DEFAULT_MLDSA65_DERIVATION_PATH),
    )?;
    let signer = MlDsa65Signer::from_seed(&node.secret)?;
    Ok(KeyPairBytes {
        public_key: signer.public_key(),
        private_key: node.secret.to_vec(),
    })
}

/// Derives an ML-DSA-65 keypair from an English BIP-39 mnemonic along `path`
/// (defaults to `m/94'/784'/0'/0'/0'`).
pub fn derive_keypair_from_mnemonic(
    phrase: &str,
    passphrase: &str,
    path: Option<&str>,
) -> KryptoResult<KeyPairBytes> {
    let mut bip39_seed = mnemonic_to_seed(phrase, passphrase)?;
    let res = derive_keypair_from_seed(&bip39_seed, path);
    bip39_seed.zeroize();
    res
}

/// Derives an ML-DSA-65 keypair from hardened SLIP-0010 indices.
pub fn derive_keypair_hardened(seed: &[u8], indexes: &[u32]) -> KryptoResult<KeyPairBytes> {
    let node = slip10_derive_hardened(MLDSA65_SLIP10_MASTER_KEY, seed, indexes)?;
    let signer = MlDsa65Signer::from_seed(&node.secret)?;
    Ok(KeyPairBytes {
        public_key: signer.public_key(),
        private_key: node.secret.to_vec(),
    })
}

/// Computes the Sui address (`Blake2b-256(0x07 || public_key)`) for a 1,952-byte ML-DSA-65 public key.
pub fn sui_address_bytes(public_key: &[u8]) -> KryptoResult<Vec<u8>> {
    ensure_len(public_key.len(), MLDSA65_PUBLIC_KEY_LENGTH)?;
    let mut preimage = Vec::with_capacity(1 + MLDSA65_PUBLIC_KEY_LENGTH);
    preimage.push(0x07);
    preimage.extend_from_slice(public_key);
    Ok(blake2b256(&preimage))
}

#[cfg(test)]
mod tests {
    use super::*;
    use krypto_core::hash::sha256;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct TsVectors {
        scheme: String,
        producer: String,
        cases: Vec<TsCase>,
    }

    #[derive(Deserialize)]
    struct TsCase {
        name: String,
        seed: String,
        msg: String,
        ctx: String,
        rnd: String,
        pk: String,
        sig: String,
    }

    #[test]
    fn matches_sui_golden_address_vector() {
        // Matches Sui `sui-crypto` / `sui-sdk-types` golden fixture for seed [2; 32].
        let pk = public_key_from_seed(vec![2u8; 32]).unwrap();
        assert_eq!(pk.len(), MLDSA65_PUBLIC_KEY_LENGTH);
        let addr = sui_address_bytes(&pk).unwrap();
        assert_eq!(
            hex::encode(addr),
            "a44576e02f83a9e1bddac6fd742a77931d1689d9a61122eb3125dee425f6dd36"
        );
    }

    #[test]
    fn sign_verify_hedged_and_tamper_rejection() {
        let kp = generate_keypair();
        assert_eq!(kp.private_key.len(), MLDSA65_PRIVATE_KEY_LENGTH);
        assert_eq!(kp.public_key.len(), MLDSA65_PUBLIC_KEY_LENGTH);

        let msg = b"krypto-mldsa65";
        let sig1 = sign(kp.private_key.clone(), msg).unwrap();
        let sig2 = sign(kp.private_key.clone(), msg).unwrap();
        assert_eq!(sig1.len(), MLDSA65_SIGNATURE_LENGTH);
        // Hedged FIPS 204 signing produces distinct signatures per call.
        assert_ne!(sig1, sig2);
        assert!(verify(&kp.public_key, msg, &sig1).unwrap());
        assert!(verify(&kp.public_key, msg, &sig2).unwrap());
        assert!(!verify(&kp.public_key, b"other", &sig1).unwrap());

        let mut tampered = sig1;
        tampered[100] ^= 1;
        assert!(!verify(&kp.public_key, msg, &tampered).unwrap());

        let signer = MlDsa65Signer::from_seed(&kp.private_key).unwrap();
        assert_eq!(signer.public_key(), kp.public_key);
        let sig3 = signer.sign(msg).unwrap();
        assert!(verify(&kp.public_key, msg, &sig3).unwrap());
        assert!(verify_batch(
            &[kp.public_key.clone(), kp.public_key.clone()],
            &[msg.to_vec(), msg.to_vec()],
            &[sig2.clone(), sig3],
        )
        .unwrap());
        assert!(!verify_batch(
            &[kp.public_key.clone(), kp.public_key],
            &[msg.to_vec(), b"tampered".to_vec()],
            &[sig2.clone(), sig2],
        )
        .unwrap());
        assert!(verify_batch(&[], &[], &[]).is_err());
    }

    #[test]
    fn slip10_slips1968_vectors() {
        let seed_1 = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let kp_root = derive_keypair_hardened(&seed_1, &[]).unwrap();
        assert_eq!(
            hex::encode(sha256(&kp_root.public_key)),
            "f41b8366cd9b720dbab9dfcefde673e4c19798192d7543f30f277e57e77ba457"
        );
        let kp_child = derive_keypair_hardened(&seed_1, &[0, 1, 2, 2, 1_000_000_000]).unwrap();
        assert_eq!(
            hex::encode(sha256(&kp_child.public_key)),
            "9591ff122a7eff9cd64100f2123e678db9c257815ec5570b0b6acd8847e62f24"
        );

        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let derived = derive_keypair_from_mnemonic(mnemonic, "", None).unwrap();
        assert_eq!(
            public_key_from_seed(derived.private_key).unwrap(),
            derived.public_key
        );
        assert!(derive_keypair_from_mnemonic(mnemonic, "", Some("m/94'/784'/0'/0/0")).is_err());
    }

    #[test]
    fn matches_noble_post_quantum_interop_vectors() {
        let vectors: TsVectors =
            serde_json::from_str(include_str!("ts_interop_vectors.json")).unwrap();
        assert_eq!(vectors.scheme, "ML-DSA-65");
        assert_eq!(vectors.producer, "@noble/post-quantum");

        for case in &vectors.cases {
            let seed = hex::decode(&case.seed).unwrap();
            let msg = hex::decode(&case.msg).unwrap();
            let ctx = hex::decode(&case.ctx).unwrap();
            let rnd: [u8; 32] = hex::decode(&case.rnd).unwrap().try_into().unwrap();
            let expected_pk = hex::decode(&case.pk).unwrap();
            let expected_sig = hex::decode(&case.sig).unwrap();

            let pk = public_key_from_seed(seed.clone()).unwrap();
            assert_eq!(pk, expected_pk, "{}: pk mismatch", case.name);

            let (sk, _) = mldsa::SigningKeySeed::from_bytes(&seed).unwrap().expand();
            let sig = sk.sign(&msg, &ctx, &rnd).unwrap();
            assert_eq!(
                sig.as_bytes()[..],
                expected_sig[..],
                "{}: sig mismatch",
                case.name
            );
            assert_eq!(
                verify(&pk, &msg, &expected_sig).unwrap(),
                ctx.is_empty(),
                "{}: verify mismatch",
                case.name
            );
        }
    }
}
