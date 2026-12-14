// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Lean BN254 Poseidon hash over 1..=16 canonical 32-byte little-endian scalars.
//!
//! Uses pure `ark_bn254::Fr` arithmetic with Poseidon round constants derived deterministically via
//! the standard Grain LFSR and Cauchy MDS matrices unpacked via batch inversion, matching the
//! Sui / Aptos / `neptune` BN254 Poseidon specification without pulling `neptune` or `bellpepper`.

use std::sync::OnceLock;

use ark_bn254::Fr;
use ark_ff::{batch_inversion, BigInt, BigInteger, Field, PrimeField};
use krypto_error::{KryptoError, KryptoResult};

pub const FIELD_ELEMENT_SIZE_IN_BYTES: usize = 32;
const FULL_ROUNDS: usize = 8;
const PARTIAL_ROUNDS: [usize; 16] = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68];
const MDS_CAUCHY_BYTES: &[u8] = include_bytes!("mds_cauchy.bin");

struct PoseidonParams {
    t: usize,
    partial_rounds: usize,
    round_constants: Vec<Fr>,
    mds: Vec<Fr>,
}

struct GrainLfsr {
    state: [u8; 80],
}

impl GrainLfsr {
    fn new(t: usize, rf: usize, rp: usize) -> Self {
        let mut state = [0u8; 80];
        let mut idx = 0;
        let mut push_bits = |val: u64, count: usize| {
            for bit in (0..count).rev() {
                state[idx] = ((val >> bit) & 1) as u8;
                idx += 1;
            }
        };
        push_bits(1, 2); // prime field
        push_bits(0, 4); // x^5 S-box
        push_bits(254, 12);
        push_bits(t as u64, 12);
        push_bits(rf as u64, 10);
        push_bits(rp as u64, 10);
        push_bits((1u64 << 30) - 1, 30);
        debug_assert_eq!(idx, 80);

        let mut lfsr = Self { state };
        for _ in 0..160 {
            lfsr.next_bit();
        }
        lfsr
    }

    fn next_bit(&mut self) -> u8 {
        let bit = self.state[62]
            ^ self.state[51]
            ^ self.state[38]
            ^ self.state[23]
            ^ self.state[13]
            ^ self.state[0];
        self.state.copy_within(1..80, 0);
        self.state[79] = bit;
        bit
    }

    fn next_field_element(&mut self) -> Fr {
        loop {
            let mut limbs = [0u64; 4];
            for pos in (0..254).rev() {
                while self.next_bit() == 0 {
                    self.next_bit();
                }
                if self.next_bit() == 1 {
                    limbs[pos / 64] |= 1u64 << (pos % 64);
                }
            }
            if let Some(fe) = Fr::from_bigint(BigInt::<4>(limbs)) {
                return fe;
            }
        }
    }
}

fn build_params(arity: usize) -> PoseidonParams {
    let t = arity + 1;
    let rp = PARTIAL_ROUNDS[arity - 1];
    let mut lfsr = GrainLfsr::new(t, FULL_ROUNDS, rp);
    let round_constants = (0..t * (FULL_ROUNDS + rp))
        .map(|_| lfsr.next_field_element())
        .collect();

    let scalar_start = arity * arity - 1;
    let mut read_fr = |index: usize| -> Fr {
        let offset = (scalar_start + index) * FIELD_ELEMENT_SIZE_IN_BYTES;
        Fr::from_le_bytes_mod_order(&MDS_CAUCHY_BYTES[offset..offset + FIELD_ELEMENT_SIZE_IN_BYTES])
    };

    let ys: Vec<Fr> = (0..t).map(&mut read_fr).collect();
    let mut xs = Vec::with_capacity(t);
    xs.push(Fr::from(0u64));
    for i in 0..arity {
        xs.push(read_fr(t + i));
    }

    let mut mds = Vec::with_capacity(t * t);
    for &x in &xs {
        for &y in &ys {
            mds.push(x + y);
        }
    }
    batch_inversion(&mut mds);

    PoseidonParams {
        t,
        partial_rounds: rp,
        round_constants,
        mds,
    }
}

fn params_for_arity(arity: usize) -> &'static PoseidonParams {
    static CACHE: [OnceLock<PoseidonParams>; 16] = [const { OnceLock::new() }; 16];
    CACHE[arity - 1].get_or_init(|| build_params(arity))
}

#[inline(always)]
fn sbox(x: Fr) -> Fr {
    let x2 = x.square();
    x2.square() * x
}

fn canonical_le_bytes_to_fr(bytes: &[u8]) -> KryptoResult<Fr> {
    if bytes.len() != FIELD_ELEMENT_SIZE_IN_BYTES {
        return Err(KryptoError::InputLengthWrong(
            FIELD_ELEMENT_SIZE_IN_BYTES as u64,
        ));
    }
    let fe = Fr::from_le_bytes_mod_order(bytes);
    if fe.into_bigint().to_bytes_le().as_slice() != bytes {
        return Err(KryptoError::InvalidInput);
    }
    Ok(fe)
}

fn fr_to_canonical_le_bytes(fr: &Fr) -> [u8; FIELD_ELEMENT_SIZE_IN_BYTES] {
    fr.into_bigint()
        .to_bytes_le()
        .try_into()
        .expect("BN254 Fr fits in 32 bytes")
}

/// Computes the BN254 Poseidon hash of 1..=16 canonical 32-byte little-endian scalars.
pub fn poseidon_hash(inputs: &[Vec<u8>]) -> KryptoResult<Vec<u8>> {
    if inputs.is_empty() || inputs.len() > 16 {
        return Err(KryptoError::InvalidInput);
    }
    let params = params_for_arity(inputs.len());
    let t = params.t;
    let mut state = [Fr::from(0u64); 17];
    let mut next_state = [Fr::from(0u64); 17];
    for (slot, input) in state[1..t].iter_mut().zip(inputs) {
        *slot = canonical_le_bytes_to_fr(input)?;
    }

    let half_full = FULL_ROUNDS / 2;
    let total_rounds = FULL_ROUNDS + params.partial_rounds;
    let mut rc_offset = 0;

    for round in 0..total_rounds {
        for (s, rc) in state[..t]
            .iter_mut()
            .zip(&params.round_constants[rc_offset..rc_offset + t])
        {
            *s += *rc;
        }
        rc_offset += t;

        if round < half_full || round >= half_full + params.partial_rounds {
            for s in &mut state[..t] {
                *s = sbox(*s);
            }
        } else {
            state[0] = sbox(state[0]);
        }

        for (i, dst) in next_state[..t].iter_mut().enumerate() {
            let row = &params.mds[i * t..(i + 1) * t];
            let mut acc = Fr::from(0u64);
            for (s, m) in state[..t].iter().zip(row) {
                acc += *s * *m;
            }
            *dst = acc;
        }
        state[..t].copy_from_slice(&next_state[..t]);
    }

    Ok(fr_to_canonical_le_bytes(&state[0]).to_vec())
}

/// Computes BN254 Poseidon hashes for multiple independent input lists in a single FFI call.
pub fn poseidon_hash_batch(batches: &[Vec<Vec<u8>>]) -> KryptoResult<Vec<Vec<u8>>> {
    if batches.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    batches
        .iter()
        .map(|inputs| poseidon_hash(inputs))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_ALL_ARITIES: [&str; 16] = [
        "33018202c57d898b84338b16d1a4960e133c6a4d656cfec1bd62a9ea00611729",
        "9a1817447a60199e51453274f217362acfe962966b4cf63d4190d6e7f5c05c11",
        "32d736ab34df25f768b9c59d260e23f30263ab8de5d503ffc039699ed832770e",
        "65042565df25a5ba3d66e01cbb0ee637980b51e440face9dd7fdc1b67d869c29",
        "c023b1ee8f5f1218c916a305d374218b599da4150b4c22158a39a1e44994ab0d",
        "e102632fca4c4a1339225fb0680a493875a4de94f0ebc8132844840085031a2d",
        "18c321495bf49d2eec3365fcfc859a4a37bcbd9aa4adb9ebc440b1db82342f1c",
        "d1d8c4d0d8b3434d9acdbefb544d7a3340fbfec09503e498bc0c14d09bab2129",
        "7890cd602ef34a201d46a4aab32bb275760b3360d249e7752280ada23a890b1e",
        "21dc6f2007adb98db738670dc66f815994fbac1d462806cccf9ec2096a121608",
        "a8475bc07fe0e0dadbac1cf711e22924aec5b685b7a6308f00ba2daa70b0e507",
        "b59376efc156e8948416c80287c01c683d5bc57c1ea048b27d93325294148805",
        "06788866a6904e74cc79d320394c8d8224a1656efea25664caad2f633989910f",
        "7677520e4f4d46a7851c5926fb8346db0c8305101573f58ba55cfcaa9a777812",
        "500ff2ec7342da11ea367c6fd978d022402d6417e955bb8a9945a8673be34a09",
        "65b719b996fb2fde06ecf2f1d7af08ae49f9ff9980a481821066bb1c559a1516",
    ];

    fn le_scalar(val: u8) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        out[0] = val;
        out
    }

    #[test]
    fn poseidon_matches_all_16_golden_arities_and_batch() {
        for (idx, expected_hex) in GOLDEN_ALL_ARITIES.iter().enumerate() {
            let n = idx + 1;
            let inputs: Vec<Vec<u8>> = (1..=n as u8).map(le_scalar).collect();
            assert_eq!(
                hex::encode(poseidon_hash(&inputs).unwrap()),
                *expected_hex,
                "arity {n} mismatch"
            );
        }

        let batch = poseidon_hash_batch(&[
            vec![le_scalar(1)],
            vec![le_scalar(1), le_scalar(2)],
        ])
        .unwrap();
        assert_eq!(hex::encode(&batch[0]), GOLDEN_ALL_ARITIES[0]);
        assert_eq!(hex::encode(&batch[1]), GOLDEN_ALL_ARITIES[1]);

        assert!(poseidon_hash(&[]).is_err());
        assert!(poseidon_hash(&vec![le_scalar(1); 17]).is_err());
        assert!(poseidon_hash(&[vec![0u8; 31]]).is_err());
        assert!(poseidon_hash(&[vec![0xff; 32]]).is_err());
        assert!(poseidon_hash_batch(&[]).is_err());
    }
}
