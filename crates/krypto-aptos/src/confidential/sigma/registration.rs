// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Aptos confidential-asset registration sigma protocol.

use curve25519_dalek_ng::{ristretto::RistrettoPoint, scalar::Scalar};
use krypto_error::KryptoResult;
use zeroize::Zeroize;

use super::{bcs_session, sigma_prove, sigma_verify, statement, SigmaStatement};
use crate::confidential::{hash_base_point, nonzero_canonical_scalar, AptosConfidentialSigmaProofBytes};

pub(crate) const REGISTRATION_PROTOCOL: &str = "AptosConfidentialAsset/RegistrationV1";
pub(crate) const REGISTRATION_TYPE: &str = "0x1::sigma_protocol_registration::Registration";

fn registration_psi(stmt: &SigmaStatement, witness: &[Scalar]) -> Vec<RistrettoPoint> {
    vec![stmt.points[1] * witness[0]]
}

pub fn prove(
    mut private_key: Vec<u8>,
    sender_address: &[u8],
    token_address: &[u8],
    chain_id: u8,
) -> KryptoResult<AptosConfidentialSigmaProofBytes> {
    let result = (|| {
        let private = nonzero_canonical_scalar(&private_key)?;
        let public = hash_base_point() * private.invert();
        let stmt = statement(
            vec![
                hash_base_point().compress().to_bytes().to_vec(),
                public.compress().to_bytes().to_vec(),
            ],
            vec![],
        )?;
        let session = bcs_session(&[sender_address, token_address], &[], &[])?;
        sigma_prove(
            chain_id,
            REGISTRATION_PROTOCOL,
            &session,
            REGISTRATION_TYPE,
            &stmt,
            &[private],
            registration_psi,
        )
    })();
    private_key.zeroize();
    result
}

pub fn verify(
    public_key: &[u8],
    sender_address: &[u8],
    token_address: &[u8],
    chain_id: u8,
    proof: &AptosConfidentialSigmaProofBytes,
) -> KryptoResult<bool> {
    let stmt = statement(
        vec![
            hash_base_point().compress().to_bytes().to_vec(),
            public_key.to_vec(),
        ],
        vec![],
    )?;
    let session = bcs_session(&[sender_address, token_address], &[], &[])?;
    sigma_verify(
        chain_id,
        REGISTRATION_PROTOCOL,
        &session,
        REGISTRATION_TYPE,
        &stmt,
        proof,
        registration_psi,
        |s| vec![s.points[0]],
    )
}
