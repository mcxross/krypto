// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Confidential-asset registration sigma protocol.

use curve25519_dalek_ng::{ristretto::RistrettoPoint, scalar::Scalar};
use krypto_error::KryptoResult;
use zeroize::Zeroize;

use super::{bcs_session, sigma_prove, sigma_verify, statement, SigmaStatement};
use crate::confidential::{
    nonzero_canonical_scalar, profiles::ResolvedConfidentialProfile, ConfidentialSigmaProofBytes,
};

fn registration_psi(stmt: &SigmaStatement, witness: &[Scalar]) -> Vec<RistrettoPoint> {
    vec![stmt.points[1] * witness[0]]
}

pub(crate) fn prove(
    profile: &ResolvedConfidentialProfile,
    mut private_key: Vec<u8>,
    sender_address: &[u8],
    token_address: &[u8],
    chain_id: u8,
) -> KryptoResult<ConfidentialSigmaProofBytes> {
    let result = (|| {
        let private = nonzero_canonical_scalar(&private_key)?;
        let public = profile.blinding_base_point * private.invert();
        let stmt = statement(
            vec![
                profile.blinding_base_compressed.to_vec(),
                public.compress().to_bytes().to_vec(),
            ],
            vec![],
        )?;
        let session = bcs_session(&[sender_address, token_address], &[], &[])?;
        sigma_prove(
            &profile.framework_address,
            chain_id,
            &profile.config.registration_protocol,
            &session,
            &profile.config.registration_type,
            &stmt,
            &[private],
            registration_psi,
        )
    })();
    private_key.zeroize();
    result
}

pub(crate) fn verify(
    profile: &ResolvedConfidentialProfile,
    public_key: &[u8],
    sender_address: &[u8],
    token_address: &[u8],
    chain_id: u8,
    proof: &ConfidentialSigmaProofBytes,
) -> KryptoResult<bool> {
    let stmt = statement(
        vec![
            profile.blinding_base_compressed.to_vec(),
            public_key.to_vec(),
        ],
        vec![],
    )?;
    let session = bcs_session(&[sender_address, token_address], &[], &[])?;
    sigma_verify(
        &profile.framework_address,
        chain_id,
        &profile.config.registration_protocol,
        &session,
        &profile.config.registration_type,
        &stmt,
        proof,
        registration_psi,
        |s| vec![s.points[0]],
    )
}
