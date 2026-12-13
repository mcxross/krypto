// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Domain-separation profiles, presets, and cached Merlin transcript prototypes for Confidential Assets.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use bulletproofs::PedersenGens;
use curve25519_dalek_ng::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::RistrettoPoint,
    traits::Identity,
};
use krypto_error::{KryptoError, KryptoResult};
use merlin::Transcript;

use super::{fixed, point, POINT_BYTES};

pub const APTOS_RANGE_BITS: u8 = 16;
pub const APTOS_RANGE_DOMAIN: &[u8] = b"AptosConfidentialAsset/BulletproofRangeProof";
pub const APTOS_FRAMEWORK_ADDRESS: [u8; 32] = {
    let mut address = [0; 32];
    address[31] = 1;
    address
};
pub const APTOS_HASH_BASE_POINT_HEX: &str =
    "8c9240b456a9e6dc65c377a1048d745f94a08cdb7f44cbcd7b46f34048871134";

pub const APTOS_REGISTRATION_PROTOCOL: &str = "AptosConfidentialAsset/RegistrationV1";
pub const APTOS_REGISTRATION_TYPE: &str = "0x1::sigma_protocol_registration::Registration";
pub const APTOS_KEY_ROTATION_PROTOCOL: &str = "AptosConfidentialAsset/KeyRotationV1";
pub const APTOS_KEY_ROTATION_TYPE: &str = "0x1::sigma_protocol_key_rotation::KeyRotation";
pub const APTOS_WITHDRAW_PROTOCOL: &str = "AptosConfidentialAsset/WithdrawalV1";
pub const APTOS_WITHDRAW_TYPE: &str = "0x1::sigma_protocol_withdraw::Withdrawal";
pub const APTOS_TRANSFER_PROTOCOL: &str = "AptosConfidentialAsset/TransferV1";
pub const APTOS_TRANSFER_TYPE: &str = "0x1::sigma_protocol_transfer::Transfer";

const MAX_CUSTOM_RANGE_DOMAINS: usize = 64;
const MAX_RANGE_DOMAIN_LEN: usize = 256;

/// Built-in domain-separation presets for confidential asset protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfidentialAssetPreset {
    /// Aptos Confidential Assets (`0x1` framework, 16-bit chunks, `AptosConfidentialAsset/*` DSTs).
    Aptos,
}

/// Custom or inspectable domain-separation and generator configuration for confidential assets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidentialAssetConfig {
    pub blinding_base_point: Vec<u8>,
    pub range_proof_domain: Vec<u8>,
    pub range_bit_width: u8,
    pub framework_address: Vec<u8>,
    pub registration_protocol: String,
    pub registration_type: String,
    pub key_rotation_protocol: String,
    pub key_rotation_type: String,
    pub withdraw_protocol: String,
    pub withdraw_type: String,
    pub transfer_protocol: String,
    pub transfer_type: String,
}

pub(crate) struct ResolvedConfidentialProfile {
    pub(crate) config: ConfidentialAssetConfig,
    pub(crate) blinding_base_point: RistrettoPoint,
    pub(crate) blinding_base_compressed: [u8; POINT_BYTES],
    pub(crate) pedersen_gens: PedersenGens,
    pub(crate) range_transcript_proto: Transcript,
    pub(crate) range_bit_width: u8,
    pub(crate) framework_address: [u8; 32],
}

impl ResolvedConfidentialProfile {
    pub(crate) fn from_config(config: ConfidentialAssetConfig) -> KryptoResult<Arc<Self>> {
        let blinding_base_compressed = fixed::<POINT_BYTES>(&config.blinding_base_point)?;
        let blinding_base_point = point(&blinding_base_compressed)?;
        if blinding_base_point == RistrettoPoint::identity()
            || blinding_base_point == RISTRETTO_BASEPOINT_POINT
        {
            return Err(KryptoError::InvalidInput);
        }

        if !matches!(config.range_bit_width, 8 | 16 | 32 | 64) {
            return Err(KryptoError::InvalidInput);
        }

        let range_transcript_proto = resolve_range_transcript(&config.range_proof_domain)?;
        let framework_address = fixed::<32>(&config.framework_address)?;

        if config.registration_protocol.is_empty()
            || config.registration_type.is_empty()
            || config.key_rotation_protocol.is_empty()
            || config.key_rotation_type.is_empty()
            || config.withdraw_protocol.is_empty()
            || config.withdraw_type.is_empty()
            || config.transfer_protocol.is_empty()
            || config.transfer_type.is_empty()
        {
            return Err(KryptoError::InvalidInput);
        }

        let pedersen_gens = PedersenGens {
            B: RISTRETTO_BASEPOINT_POINT,
            B_blinding: blinding_base_point,
        };

        let range_bit_width = config.range_bit_width;
        Ok(Arc::new(Self {
            config,
            blinding_base_point,
            blinding_base_compressed,
            pedersen_gens,
            range_transcript_proto,
            range_bit_width,
            framework_address,
        }))
    }

    pub(crate) fn range_transcript(&self) -> Transcript {
        self.range_transcript_proto.clone()
    }

    pub(crate) fn value_in_range(&self, value: u64) -> bool {
        self.range_bit_width == 64 || value < (1u64 << self.range_bit_width)
    }
}

fn aptos_range_transcript() -> Transcript {
    static PROTO: OnceLock<Transcript> = OnceLock::new();
    PROTO
        .get_or_init(|| Transcript::new(APTOS_RANGE_DOMAIN))
        .clone()
}

fn custom_range_transcripts() -> &'static RwLock<HashMap<&'static [u8], Transcript>> {
    static CACHE: OnceLock<RwLock<HashMap<&'static [u8], Transcript>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn resolve_range_transcript(domain: &[u8]) -> KryptoResult<Transcript> {
    if domain.is_empty() || domain.len() > MAX_RANGE_DOMAIN_LEN {
        return Err(KryptoError::InvalidInput);
    }
    if domain == APTOS_RANGE_DOMAIN {
        return Ok(aptos_range_transcript());
    }

    let cache = custom_range_transcripts();
    {
        let guard = cache
            .read()
            .map_err(|_| KryptoError::General("Range domain cache is poisoned".to_string()))?;
        if let Some(proto) = guard.get(domain) {
            return Ok(proto.clone());
        }
    }

    let mut guard = cache
        .write()
        .map_err(|_| KryptoError::General("Range domain cache is poisoned".to_string()))?;
    if let Some(proto) = guard.get(domain) {
        return Ok(proto.clone());
    }
    if guard.len() >= MAX_CUSTOM_RANGE_DOMAINS {
        return Err(KryptoError::General(
            "Custom range-proof domain cache limit reached".to_string(),
        ));
    }

    // `merlin::Transcript::new` requires `'static` labels; bounded here to at most 64 x 256 B.
    let leaked: &'static [u8] = Box::leak(domain.to_vec().into_boxed_slice());
    let proto = Transcript::new(leaked);
    guard.insert(leaked, proto.clone());
    Ok(proto)
}

impl ConfidentialAssetPreset {
    pub fn config(self) -> ConfidentialAssetConfig {
        match self {
            Self::Aptos => ConfidentialAssetConfig {
                blinding_base_point: hex::decode(APTOS_HASH_BASE_POINT_HEX)
                    .expect("valid Aptos hash-base hex"),
                range_proof_domain: APTOS_RANGE_DOMAIN.to_vec(),
                range_bit_width: APTOS_RANGE_BITS,
                framework_address: APTOS_FRAMEWORK_ADDRESS.to_vec(),
                registration_protocol: APTOS_REGISTRATION_PROTOCOL.to_string(),
                registration_type: APTOS_REGISTRATION_TYPE.to_string(),
                key_rotation_protocol: APTOS_KEY_ROTATION_PROTOCOL.to_string(),
                key_rotation_type: APTOS_KEY_ROTATION_TYPE.to_string(),
                withdraw_protocol: APTOS_WITHDRAW_PROTOCOL.to_string(),
                withdraw_type: APTOS_WITHDRAW_TYPE.to_string(),
                transfer_protocol: APTOS_TRANSFER_PROTOCOL.to_string(),
                transfer_type: APTOS_TRANSFER_TYPE.to_string(),
            },
        }
    }

    pub(crate) fn resolve(self) -> Arc<ResolvedConfidentialProfile> {
        match self {
            Self::Aptos => {
                static CACHE: OnceLock<Arc<ResolvedConfidentialProfile>> = OnceLock::new();
                CACHE
                    .get_or_init(|| {
                        ResolvedConfidentialProfile::from_config(self.config())
                            .expect("valid Aptos confidential asset preset")
                    })
                    .clone()
            }
        }
    }
}
