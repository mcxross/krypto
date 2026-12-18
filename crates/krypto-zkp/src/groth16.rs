// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! BN254 Groth16 verifying-key preparation and proof verification.

use std::ops::Neg;
use std::sync::Arc;

use ark_bn254::{Bn254, Fq12, Fr, G1Affine, G2Affine};
use ark_ec::bn::G2Prepared;
use ark_ec::pairing::Pairing;
use ark_groth16::{
    Groth16, PreparedVerifyingKey as ArkPreparedVerifyingKey, Proof as ArkProof,
    VerifyingKey as ArkVerifyingKey,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use krypto_error::{ensure_len, KryptoError, KryptoResult};

pub const SCALAR_SIZE: usize = 32;
pub const G1_SIZE: usize = 32;
pub const G2_SIZE: usize = 64;
const COMPRESSED_PROOF_BYTES: usize = 128;
const MAX_VERIFYING_KEY_BYTES: usize = 1024 * 1024;
const MAX_PUBLIC_INPUT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bn254PreparedVerifyingKeyBytes {
    pub gamma_abc_g1: Vec<u8>,
    pub alpha_g1_beta_g2: Vec<u8>,
    pub gamma_g2_neg_pc: Vec<u8>,
    pub delta_g2_neg_pc: Vec<u8>,
}

/// Reusable BN254 Groth16 verifier that caches parsed curve points and G2 Miller-loop
/// precomputations in memory across multiple verifications.
#[derive(Clone)]
pub struct Bn254Groth16Verifier {
    pvk: Arc<ArkPreparedVerifyingKey<Bn254>>,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Bn254Groth16Verifier>();
};

fn deserialize_g1(bytes: &[u8]) -> KryptoResult<G1Affine> {
    G1Affine::deserialize_compressed(bytes).map_err(|_| KryptoError::InvalidInput)
}

fn deserialize_g2(bytes: &[u8]) -> KryptoResult<G2Affine> {
    G2Affine::deserialize_compressed(bytes).map_err(|_| KryptoError::InvalidInput)
}

fn parse_verifying_key(verifying_key: &[u8]) -> KryptoResult<ArkVerifyingKey<Bn254>> {
    if verifying_key.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    if verifying_key.len() > MAX_VERIFYING_KEY_BYTES {
        return Err(KryptoError::InputTooLong(MAX_VERIFYING_KEY_BYTES as u64));
    }
    ArkVerifyingKey::<Bn254>::deserialize_compressed(verifying_key)
        .map_err(|_| KryptoError::InvalidInput)
}

fn parse_verifying_key_components(
    alpha_g1: &[u8],
    beta_g2: &[u8],
    gamma_g2: &[u8],
    delta_g2: &[u8],
    gamma_abc_g1: &[Vec<u8>],
) -> KryptoResult<ArkVerifyingKey<Bn254>> {
    ensure_len(alpha_g1.len(), G1_SIZE)?;
    ensure_len(beta_g2.len(), G2_SIZE)?;
    ensure_len(gamma_g2.len(), G2_SIZE)?;
    ensure_len(delta_g2.len(), G2_SIZE)?;
    if gamma_abc_g1.is_empty() || gamma_abc_g1.len() > 1024 {
        return Err(KryptoError::InvalidInput);
    }
    if gamma_abc_g1.iter().any(|point| point.len() != G1_SIZE) {
        return Err(KryptoError::InputLengthWrong(G1_SIZE as u64));
    }

    Ok(ArkVerifyingKey::<Bn254> {
        alpha_g1: deserialize_g1(alpha_g1)?,
        beta_g2: deserialize_g2(beta_g2)?,
        gamma_g2: deserialize_g2(gamma_g2)?,
        delta_g2: deserialize_g2(delta_g2)?,
        gamma_abc_g1: gamma_abc_g1
            .iter()
            .map(|point| deserialize_g1(point))
            .collect::<KryptoResult<Vec<_>>>()?,
    })
}

fn build_ark_pvk_from_vk(vk: ArkVerifyingKey<Bn254>) -> ArkPreparedVerifyingKey<Bn254> {
    let alpha_g1_beta_g2 = Bn254::pairing(vk.alpha_g1, vk.beta_g2).0;
    let gamma_g2_neg_pc = G2Prepared::from(&vk.gamma_g2.neg());
    let delta_g2_neg_pc = G2Prepared::from(&vk.delta_g2.neg());
    ArkPreparedVerifyingKey {
        vk,
        alpha_g1_beta_g2,
        gamma_g2_neg_pc,
        delta_g2_neg_pc,
    }
}

fn serialize_ark_pvk(vk: &ArkVerifyingKey<Bn254>) -> KryptoResult<Bn254PreparedVerifyingKeyBytes> {
    let mut gamma_abc_g1 = Vec::with_capacity(vk.gamma_abc_g1.len() * G1_SIZE);
    for g1 in &vk.gamma_abc_g1 {
        g1.serialize_compressed(&mut gamma_abc_g1)
            .map_err(|_| KryptoError::InvalidInput)?;
    }

    let alpha_g1_beta_g2_val: Fq12 = Bn254::pairing(vk.alpha_g1, vk.beta_g2).0;
    let mut alpha_g1_beta_g2 = Vec::new();
    alpha_g1_beta_g2_val
        .serialize_compressed(&mut alpha_g1_beta_g2)
        .map_err(|_| KryptoError::InvalidInput)?;

    let mut gamma_g2_neg_pc = Vec::new();
    vk.gamma_g2
        .neg()
        .serialize_compressed(&mut gamma_g2_neg_pc)
        .map_err(|_| KryptoError::InvalidInput)?;

    let mut delta_g2_neg_pc = Vec::new();
    vk.delta_g2
        .neg()
        .serialize_compressed(&mut delta_g2_neg_pc)
        .map_err(|_| KryptoError::InvalidInput)?;

    Ok(Bn254PreparedVerifyingKeyBytes {
        gamma_abc_g1,
        alpha_g1_beta_g2,
        gamma_g2_neg_pc,
        delta_g2_neg_pc,
    })
}

impl Bn254Groth16Verifier {
    pub fn from_verifying_key(verifying_key: &[u8]) -> KryptoResult<Self> {
        let vk = parse_verifying_key(verifying_key)?;
        Ok(Self {
            pvk: Arc::new(build_ark_pvk_from_vk(vk)),
        })
    }

    pub fn from_components(
        alpha_g1: &[u8],
        beta_g2: &[u8],
        gamma_g2: &[u8],
        delta_g2: &[u8],
        gamma_abc_g1: &[Vec<u8>],
    ) -> KryptoResult<Self> {
        let vk =
            parse_verifying_key_components(alpha_g1, beta_g2, gamma_g2, delta_g2, gamma_abc_g1)?;
        Ok(Self {
            pvk: Arc::new(build_ark_pvk_from_vk(vk)),
        })
    }

    pub fn from_prepared_bytes(
        prepared_key: &Bn254PreparedVerifyingKeyBytes,
    ) -> KryptoResult<Self> {
        if prepared_key.gamma_abc_g1.is_empty()
            || !prepared_key.gamma_abc_g1.len().is_multiple_of(G1_SIZE)
        {
            return Err(KryptoError::InvalidInput);
        }
        let mut vk_gamma_abc_g1 = Vec::with_capacity(prepared_key.gamma_abc_g1.len() / G1_SIZE);
        for chunk in prepared_key.gamma_abc_g1.chunks(G1_SIZE) {
            vk_gamma_abc_g1.push(deserialize_g1(chunk)?);
        }
        let alpha_g1_beta_g2 =
            Fq12::deserialize_compressed(prepared_key.alpha_g1_beta_g2.as_slice())
                .map_err(|_| KryptoError::InvalidInput)?;
        let gamma_g2_neg = deserialize_g2(&prepared_key.gamma_g2_neg_pc)?;
        let delta_g2_neg = deserialize_g2(&prepared_key.delta_g2_neg_pc)?;

        let mut ark_pvk = ArkPreparedVerifyingKey::default();
        ark_pvk.vk.gamma_abc_g1 = vk_gamma_abc_g1;
        ark_pvk.alpha_g1_beta_g2 = alpha_g1_beta_g2;
        ark_pvk.gamma_g2_neg_pc = G2Prepared::from(&gamma_g2_neg);
        ark_pvk.delta_g2_neg_pc = G2Prepared::from(&delta_g2_neg);

        Ok(Self {
            pvk: Arc::new(ark_pvk),
        })
    }

    pub fn verify(&self, public_inputs: &[u8], proof: &[u8]) -> KryptoResult<bool> {
        if public_inputs.len() > MAX_PUBLIC_INPUT_BYTES {
            return Err(KryptoError::InputTooLong(MAX_PUBLIC_INPUT_BYTES as u64));
        }
        if !public_inputs.len().is_multiple_of(SCALAR_SIZE) {
            return Err(KryptoError::InputLengthWrong(SCALAR_SIZE as u64));
        }
        ensure_len(proof.len(), COMPRESSED_PROOF_BYTES)?;

        let ark_proof = ArkProof::<Bn254>::deserialize_compressed(proof)
            .map_err(|_| KryptoError::InvalidInput)?;
        let mut inputs = Vec::with_capacity(public_inputs.len() / SCALAR_SIZE);
        for chunk in public_inputs.chunks(SCALAR_SIZE) {
            let fr = Fr::deserialize_compressed(chunk).map_err(|_| KryptoError::InvalidInput)?;
            inputs.push(fr);
        }

        Groth16::<Bn254>::verify_with_processed_vk(&self.pvk, &inputs, &ark_proof)
            .map_err(|e| KryptoError::General(e.to_string()))
    }
}

/// Converts a compressed Arkworks BN254 Groth16 verifying key into verification-only bytes.
pub fn prepare_verifying_key(verifying_key: &[u8]) -> KryptoResult<Bn254PreparedVerifyingKeyBytes> {
    let vk = parse_verifying_key(verifying_key)?;
    serialize_ark_pvk(&vk)
}

/// Prepares an on-chain BN254 Groth16 verifying key from its compressed point fields.
pub fn prepare_verifying_key_components(
    alpha_g1: &[u8],
    beta_g2: &[u8],
    gamma_g2: &[u8],
    delta_g2: &[u8],
    gamma_abc_g1: &[Vec<u8>],
) -> KryptoResult<Bn254PreparedVerifyingKeyBytes> {
    let vk = parse_verifying_key_components(alpha_g1, beta_g2, gamma_g2, delta_g2, gamma_abc_g1)?;
    serialize_ark_pvk(&vk)
}

/// Verifies a compressed 128-byte BN254 Groth16 proof against a prepared verifying key.
pub fn verify_groth16(
    prepared_key: &Bn254PreparedVerifyingKeyBytes,
    public_inputs: &[u8],
    proof: &[u8],
) -> KryptoResult<bool> {
    Bn254Groth16Verifier::from_prepared_bytes(prepared_key)?.verify(public_inputs, proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::UniformRand;
    use ark_relations::lc;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
    use rand::thread_rng;

    #[derive(Clone, Copy)]
    struct DummyCircuit {
        a: Option<Fr>,
        b: Option<Fr>,
    }

    impl ConstraintSynthesizer<Fr> for DummyCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
            let a = cs.new_witness_variable(|| self.a.ok_or(SynthesisError::AssignmentMissing))?;
            let b = cs.new_witness_variable(|| self.b.ok_or(SynthesisError::AssignmentMissing))?;
            let c = cs.new_input_variable(|| {
                let a = self.a.ok_or(SynthesisError::AssignmentMissing)?;
                let b = self.b.ok_or(SynthesisError::AssignmentMissing)?;
                Ok(a * b)
            })?;
            cs.enforce_constraint(lc!() + a, lc!() + b, lc!() + c)?;
            Ok(())
        }
    }

    #[test]
    fn groth16_prepare_verifier_and_verify_roundtrip() {
        let rng = &mut thread_rng();
        let circuit = DummyCircuit {
            a: Some(Fr::rand(rng)),
            b: Some(Fr::rand(rng)),
        };
        let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, rng).unwrap();
        let proof = Groth16::<Bn254>::prove(&pk, circuit, rng).unwrap();
        let public_input = circuit.a.unwrap() * circuit.b.unwrap();

        let mut vk_bytes = Vec::new();
        vk.serialize_compressed(&mut vk_bytes).unwrap();
        let prepared = prepare_verifying_key(&vk_bytes).unwrap();
        let verifier = Bn254Groth16Verifier::from_verifying_key(&vk_bytes).unwrap();

        let mut public_input_bytes = Vec::new();
        public_input
            .serialize_compressed(&mut public_input_bytes)
            .unwrap();
        let mut proof_bytes = Vec::new();
        proof.a.serialize_compressed(&mut proof_bytes).unwrap();
        proof.b.serialize_compressed(&mut proof_bytes).unwrap();
        proof.c.serialize_compressed(&mut proof_bytes).unwrap();
        assert_eq!(proof_bytes.len(), 128);

        assert!(verifier.verify(&public_input_bytes, &proof_bytes).unwrap());
        assert!(verify_groth16(&prepared, &public_input_bytes, &proof_bytes).unwrap());
        public_input_bytes[0] ^= 1;
        assert!(!verifier.verify(&public_input_bytes, &proof_bytes).unwrap());
    }

    #[test]
    fn groth16_verifies_official_fastcrypto_regression_vector() {
        let prepared = Bn254PreparedVerifyingKeyBytes {
            gamma_abc_g1: hex::decode("df35140d037b211901de04f62a417c53c304328304d738bcc4ff623b1e65698765c6fa5f804bac35ce67f2c26e37bd0cba6f8a944a6c8c17a2417c7b88254f000f87f4f3b509521fbd63e8460ef9082880ada8f342803fd2188e5ce75bbb0d06").unwrap(),
            alpha_g1_beta_g2: hex::decode("b51f110c1840d39a3185436f5307ad47b375ff892acd78cfa2939556eb46d22112f76ffdd8f3be5fabcc44df3a6750edaaf65af3218f58988afedf6b4202b41066a18f1a8e6b06194838ab7331524da9389802cfd1cc87ef800cbf927fe65e1009fd4d603bf4790371ea2272d17f9a1d98f790b04af2fef1f35889b7e54cc210ce1e47a6ecece6f9d20e8c4514db8f74b96db01cd3528e49faf67d40b7e18f12cd4aadf7698d3fbca9d5a660f677a8c9bba800d3a125c9431e151fa9120c9d07c80d5f662fd6630f1c7441ce7c2f65cad89898222976d519fcadcd9a9beb7120625ee32258e4436e31b4661521c68dbd78027a0935423f2f3b74087c3dcc4b15f8c23a499e1b2e0e456d24274eb7e5c2a0ca3338c5e4ec4d31fd3392c32c790e05142edd5fe2e671260f33318826f2ce0e0cbadb2d347a1644d14824a1f2f402c2740188daef879da5139d06160b1bd44788a272e92d33553631cbc9db991f18606ba945064aff9ec7c0d6d0fde961d834783008718783f67c778dd952b1270f").unwrap(),
            gamma_g2_neg_pc: hex::decode("04d7dbe72328896134ed56890042202827ce6805cd384ab00afa0997b26a8d0905b8d48c57bcbc7e9d8a2ff6771a50f90d96970636a9e7d89aaf7369ce7e4d9f").unwrap(),
            delta_g2_neg_pc: hex::decode("06639a71c443532e6c7797e0b18926ea09962bd2fdad9a7130df397463afd315b4bfda26cbef66c4f62f6e65a90d70f058df1f57216846e93890f9b2be68ce85").unwrap(),
        };
        let public_inputs = hex::decode("7b00000000000000000000000000000000000000000000000000000000000000c801000000000000000000000000000000000000000000000000000000000000").unwrap();
        let proof = hex::decode("537a1b8ba0fc0f2b456c59769a58f22fbf9228311f5cc9070e7358e28c51d2033984c58d47b747c7e07bc87520f14e19029042259a21a910040b87533bf3c32613261dbeffd2913f3627895532b49e9cf623fdfa94e4ef9c040086b397ad640c54c165811c46fa50a880a7b8616d2165848b8f631db25b1b1ebf7fe021f4a11a").unwrap();

        let verifier = Bn254Groth16Verifier::from_prepared_bytes(&prepared).unwrap();
        assert!(verifier.verify(&public_inputs, &proof).unwrap());
        assert!(verify_groth16(&prepared, &public_inputs, &proof).unwrap());
    }
}
