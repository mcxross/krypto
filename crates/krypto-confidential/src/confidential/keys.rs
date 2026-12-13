// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Twisted Ed25519 key generation and derivation parameterized by blinding base point.

use curve25519_dalek_ng::{ristretto::RistrettoPoint, scalar::Scalar};
use krypto_error::{KryptoError, KryptoResult};
use rand::thread_rng;
use zeroize::Zeroize;

use super::{
    fixed, nonzero_canonical_scalar, TwistedEd25519KeyPairBytes, WIDE_SCALAR_BYTES,
};

pub(crate) fn generate_keypair(blinding_base: &RistrettoPoint) -> TwistedEd25519KeyPairBytes {
    let mut rng = thread_rng();
    let private_key = loop {
        let candidate = Scalar::random(&mut rng);
        if candidate != Scalar::zero() {
            break candidate;
        }
    };
    let public_key = *blinding_base * private_key.invert();
    TwistedEd25519KeyPairBytes {
        public_key: public_key.compress().to_bytes().to_vec(),
        private_key: private_key.to_bytes().to_vec(),
    }
}

pub(crate) fn public_key_from_private(
    mut private_key: Vec<u8>,
    blinding_base: &RistrettoPoint,
) -> KryptoResult<Vec<u8>> {
    let result = nonzero_canonical_scalar(&private_key).map(|dk| {
        (*blinding_base * dk.invert())
            .compress()
            .to_bytes()
            .to_vec()
    });
    private_key.zeroize();
    result
}

pub fn private_key_from_signature(mut signature: Vec<u8>) -> KryptoResult<Vec<u8>> {
    let result = (|| {
        let scalar = Scalar::from_bytes_mod_order_wide(&fixed::<WIDE_SCALAR_BYTES>(&signature)?);
        if scalar == Scalar::zero() {
            return Err(KryptoError::InvalidInput);
        }
        Ok(scalar.to_bytes().to_vec())
    })();
    signature.zeroize();
    result
}
