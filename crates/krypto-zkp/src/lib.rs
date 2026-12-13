// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Lean BN254 Poseidon hash and Groth16 proof verification.

extern crate ff;

use ff::PrimeField;

/// Definition of the BN254 prime field (big-endian representation for `neptune`).
#[derive(PrimeField)]
#[PrimeFieldModulus = "21888242871839275222246405745257275088548364400416034343698204186575808495617"]
#[PrimeFieldGenerator = "5"]
#[PrimeFieldReprEndianness = "big"]
pub struct Fr([u64; 4]);

pub mod groth16;
pub mod poseidon;
