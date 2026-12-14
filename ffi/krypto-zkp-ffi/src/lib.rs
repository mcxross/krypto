// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use krypto_error::KryptoError;
use krypto_zkp::{groth16, poseidon};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KryptoZkpError {
    #[error("Invalid input")]
    InvalidInput,
    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Input too short: expected at least {0}")]
    InputTooShort(u64),
    #[error("Input too long: expected at most {0}")]
    InputTooLong(u64),
    #[error("Input length wrong: expected {0}")]
    InputLengthWrong(u64),
    #[error("General error: {0}")]
    General(String),
}

impl From<KryptoError> for KryptoZkpError {
    fn from(err: KryptoError) -> Self {
        match err {
            KryptoError::InvalidInput => Self::InvalidInput,
            KryptoError::InvalidSignature => Self::InvalidSignature,
            KryptoError::InputTooShort(n) => Self::InputTooShort(n),
            KryptoError::InputTooLong(n) => Self::InputTooLong(n),
            KryptoError::InputLengthWrong(n) => Self::InputLengthWrong(n),
            KryptoError::General(msg) => Self::General(msg),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct Bn254PreparedVerifyingKeyBytes {
    pub gamma_abc_g1: Vec<u8>,
    pub alpha_g1_beta_g2: Vec<u8>,
    pub gamma_g2_neg_pc: Vec<u8>,
    pub delta_g2_neg_pc: Vec<u8>,
}

impl From<groth16::Bn254PreparedVerifyingKeyBytes> for Bn254PreparedVerifyingKeyBytes {
    fn from(value: groth16::Bn254PreparedVerifyingKeyBytes) -> Self {
        Self {
            gamma_abc_g1: value.gamma_abc_g1,
            alpha_g1_beta_g2: value.alpha_g1_beta_g2,
            gamma_g2_neg_pc: value.gamma_g2_neg_pc,
            delta_g2_neg_pc: value.delta_g2_neg_pc,
        }
    }
}

impl From<&Bn254PreparedVerifyingKeyBytes> for groth16::Bn254PreparedVerifyingKeyBytes {
    fn from(value: &Bn254PreparedVerifyingKeyBytes) -> Self {
        Self {
            gamma_abc_g1: value.gamma_abc_g1.clone(),
            alpha_g1_beta_g2: value.alpha_g1_beta_g2.clone(),
            gamma_g2_neg_pc: value.gamma_g2_neg_pc.clone(),
            delta_g2_neg_pc: value.delta_g2_neg_pc.clone(),
        }
    }
}

/// Stateful BN254 Groth16 verifier caching parsed curve points and G2 Miller-loop
/// precomputations in memory across repeated verifications.
#[derive(uniffi::Object)]
pub struct Bn254Groth16Verifier {
    inner: groth16::Bn254Groth16Verifier,
}

#[uniffi::export]
impl Bn254Groth16Verifier {
    #[uniffi::constructor]
    pub fn from_verifying_key(verifying_key: Vec<u8>) -> Result<Self, KryptoZkpError> {
        Ok(Self {
            inner: groth16::Bn254Groth16Verifier::from_verifying_key(&verifying_key)?,
        })
    }

    #[uniffi::constructor]
    pub fn from_components(
        alpha_g1: Vec<u8>,
        beta_g2: Vec<u8>,
        gamma_g2: Vec<u8>,
        delta_g2: Vec<u8>,
        gamma_abc_g1: Vec<Vec<u8>>,
    ) -> Result<Self, KryptoZkpError> {
        Ok(Self {
            inner: groth16::Bn254Groth16Verifier::from_components(
                &alpha_g1,
                &beta_g2,
                &gamma_g2,
                &delta_g2,
                &gamma_abc_g1,
            )?,
        })
    }

    #[uniffi::constructor]
    pub fn from_prepared_bytes(
        prepared_key: Bn254PreparedVerifyingKeyBytes,
    ) -> Result<Self, KryptoZkpError> {
        let key: groth16::Bn254PreparedVerifyingKeyBytes = (&prepared_key).into();
        Ok(Self {
            inner: groth16::Bn254Groth16Verifier::from_prepared_bytes(&key)?,
        })
    }

    pub fn verify(&self, public_inputs: Vec<u8>, proof: Vec<u8>) -> Result<bool, KryptoZkpError> {
        Ok(self.inner.verify(&public_inputs, &proof)?)
    }
}

#[uniffi::export]
pub fn bn254_poseidon_hash(inputs: Vec<Vec<u8>>) -> Result<Vec<u8>, KryptoZkpError> {
    Ok(poseidon::poseidon_hash(&inputs)?)
}

#[uniffi::export]
pub fn bn254_poseidon_hash_batch(
    batches: Vec<Vec<Vec<u8>>>,
) -> Result<Vec<Vec<u8>>, KryptoZkpError> {
    Ok(poseidon::poseidon_hash_batch(&batches)?)
}

#[uniffi::export]
pub fn bn254_prepare_groth16_verifying_key(
    verifying_key: Vec<u8>,
) -> Result<Bn254PreparedVerifyingKeyBytes, KryptoZkpError> {
    Ok(groth16::prepare_verifying_key(&verifying_key)?.into())
}

#[uniffi::export]
pub fn bn254_prepare_groth16_verifying_key_components(
    alpha_g1: Vec<u8>,
    beta_g2: Vec<u8>,
    gamma_g2: Vec<u8>,
    delta_g2: Vec<u8>,
    gamma_abc_g1: Vec<Vec<u8>>,
) -> Result<Bn254PreparedVerifyingKeyBytes, KryptoZkpError> {
    Ok(groth16::prepare_verifying_key_components(
        &alpha_g1,
        &beta_g2,
        &gamma_g2,
        &delta_g2,
        &gamma_abc_g1,
    )?
    .into())
}

#[uniffi::export]
pub fn bn254_verify_groth16(
    prepared_key: Bn254PreparedVerifyingKeyBytes,
    public_inputs: Vec<u8>,
    proof: Vec<u8>,
) -> Result<bool, KryptoZkpError> {
    let key: groth16::Bn254PreparedVerifyingKeyBytes = (&prepared_key).into();
    Ok(groth16::verify_groth16(&key, &public_inputs, &proof)?)
}
