// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! BN254 Poseidon hash over 1..=16 canonical 32-byte little-endian scalars.

use ark_bn254::Fr as ArkFr;
use ark_ff::{BigInteger, PrimeField};
use byte_slice_cast::AsByteSlice;
use ff::PrimeField as OtherPrimeField;
use krypto_error::{KryptoError, KryptoResult};
use neptune::poseidon::HashMode::OptimizedStatic;
use neptune::Poseidon;

use crate::poseidon::constants::*;

pub const FIELD_ELEMENT_SIZE_IN_BYTES: usize = 32;

mod constants;

macro_rules! define_poseidon_hash {
    ($inputs:expr, $poseidon_constants:expr) => {{
        let mut poseidon = Poseidon::new(&$poseidon_constants);
        poseidon.reset();
        for input in $inputs.iter() {
            poseidon.input(ark_fr_to_ff_fr(input)).expect("input arity matches constants");
        }
        poseidon.hash_in_mode(OptimizedStatic);
        poseidon.elements[0]
    }};
}

fn canonical_le_bytes_to_ark_fr(bytes: &[u8]) -> KryptoResult<ArkFr> {
    if bytes.len() != FIELD_ELEMENT_SIZE_IN_BYTES {
        return Err(KryptoError::InputLengthWrong(
            FIELD_ELEMENT_SIZE_IN_BYTES as u64,
        ));
    }
    let field_element = ArkFr::from_le_bytes_mod_order(bytes);
    let reduced_bytes = field_element.into_bigint().to_bytes_le();
    if reduced_bytes != bytes {
        return Err(KryptoError::InvalidInput);
    }
    Ok(field_element)
}

fn ark_fr_to_canonical_le_bytes(fr: &ArkFr) -> [u8; FIELD_ELEMENT_SIZE_IN_BYTES] {
    fr.into_bigint()
        .to_bytes_le()
        .try_into()
        .expect("BN254 Fr fits in 32 bytes")
}

fn ff_fr_to_ark_fr(fr: crate::Fr) -> ArkFr {
    ArkFr::from_be_bytes_mod_order(fr.to_repr().as_byte_slice())
}

fn ark_fr_to_ff_fr(fr: &ArkFr) -> crate::Fr {
    let mut bytes = [0u8; 32];
    bytes.clone_from_slice(&fr.into_bigint().to_bytes_be());
    crate::Fr::from_repr_vartime(crate::FrRepr(bytes))
        .expect("canonical BN254 Fr fits in FrRepr")
}

/// Computes the BN254 Poseidon hash of 1..=16 canonical 32-byte little-endian scalars.
pub fn poseidon_hash(inputs: &[Vec<u8>]) -> KryptoResult<Vec<u8>> {
    if inputs.is_empty() || inputs.len() > 16 {
        return Err(KryptoError::InvalidInput);
    }
    let field_elements = inputs
        .iter()
        .map(|b| canonical_le_bytes_to_ark_fr(b))
        .collect::<KryptoResult<Vec<_>>>()?;

    let result = match field_elements.len() {
        1 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U1),
        2 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U2),
        3 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U3),
        4 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U4),
        5 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U5),
        6 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U6),
        7 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U7),
        8 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U8),
        9 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U9),
        10 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U10),
        11 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U11),
        12 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U12),
        13 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U13),
        14 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U14),
        15 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U15),
        16 => define_poseidon_hash!(field_elements, POSEIDON_CONSTANTS_U16),
        _ => return Err(KryptoError::InvalidInput),
    };

    Ok(ark_fr_to_canonical_le_bytes(&ff_fr_to_ark_fr(result)).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poseidon_matches_known_aptos_vectors() {
        let mut one = vec![0u8; 32];
        one[0] = 1;
        let mut two = vec![0u8; 32];
        two[0] = 2;

        assert_eq!(
            hex::encode(poseidon_hash(&[one.clone()]).unwrap()),
            "33018202c57d898b84338b16d1a4960e133c6a4d656cfec1bd62a9ea00611729"
        );
        assert_eq!(
            hex::encode(poseidon_hash(&[one, two]).unwrap()),
            "9a1817447a60199e51453274f217362acfe962966b4cf63d4190d6e7f5c05c11"
        );
        assert!(poseidon_hash(&[]).is_err());
        assert!(poseidon_hash(&[vec![0u8; 31]]).is_err());
        assert!(poseidon_hash(&[vec![0xff; 32]]).is_err());
    }
}
