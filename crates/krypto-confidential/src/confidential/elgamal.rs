// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Twisted ElGamal encryption, homomorphic combination, and bounded decryption.

use curve25519_dalek_ng::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::RistrettoPoint,
    scalar::Scalar,
    traits::Identity,
};
use krypto_error::KryptoResult;
use rand::thread_rng;
use zeroize::Zeroize;

use super::dlog::solve_bounded_discrete_log;
use super::{
    canonical_scalar, nonzero_canonical_scalar, point, TwistedElGamalCiphertextBytes,
};

pub(crate) fn encrypt(
    public_key: &[u8],
    amount: u64,
    randomness: Option<&[u8]>,
    blinding_base: &RistrettoPoint,
) -> KryptoResult<TwistedElGamalCiphertextBytes> {
    let encryption_key = point(public_key)?;
    let random = match randomness {
        Some(bytes) => canonical_scalar(bytes)?,
        None => Scalar::random(&mut thread_rng()),
    };
    let commitment = RISTRETTO_BASEPOINT_POINT * Scalar::from(amount) + *blinding_base * random;
    let handle = encryption_key * random;
    Ok(TwistedElGamalCiphertextBytes {
        commitment: commitment.compress().to_bytes().to_vec(),
        handle: handle.compress().to_bytes().to_vec(),
        randomness: random.to_bytes().to_vec(),
    })
}

pub fn encrypt_zero_randomness(amount: u64) -> TwistedElGamalCiphertextBytes {
    TwistedElGamalCiphertextBytes {
        commitment: (RISTRETTO_BASEPOINT_POINT * Scalar::from(amount))
            .compress()
            .to_bytes()
            .to_vec(),
        handle: RistrettoPoint::identity().compress().to_bytes().to_vec(),
        randomness: Scalar::zero().to_bytes().to_vec(),
    }
}

pub fn combine(
    left_commitment: &[u8],
    left_handle: &[u8],
    right_commitment: &[u8],
    right_handle: &[u8],
    subtract: bool,
) -> KryptoResult<TwistedElGamalCiphertextBytes> {
    let left_c = point(left_commitment)?;
    let left_d = point(left_handle)?;
    let right_c = point(right_commitment)?;
    let right_d = point(right_handle)?;
    let (commitment, handle) = if subtract {
        (left_c - right_c, left_d - right_d)
    } else {
        (left_c + right_c, left_d + right_d)
    };
    Ok(TwistedElGamalCiphertextBytes {
        commitment: commitment.compress().to_bytes().to_vec(),
        handle: handle.compress().to_bytes().to_vec(),
        randomness: Vec::new(),
    })
}

pub fn decrypt(
    mut private_key: Vec<u8>,
    commitment: &[u8],
    handle: &[u8],
    bit_width: u8,
) -> KryptoResult<u64> {
    let result = (|| {
        let dk = nonzero_canonical_scalar(&private_key)?;
        let message_point = point(commitment)? - point(handle)? * dk;
        solve_bounded_discrete_log(&message_point.compress().to_bytes(), bit_width)
    })();
    private_key.zeroize();
    result
}
