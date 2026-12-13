// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Domain-separation profiles and presets for BLS12-381 IBE.

use std::sync::{Arc, OnceLock};

use krypto_error::{KryptoError, KryptoResult};

/// Built-in IBE domain-separation presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IbePreset {
    /// Sui Seal BLS12-381 Boneh-Franklin IBE profile (`SUI-SEAL-IBE-BLS12381-*`).
    SuiSeal,
}

/// Custom or inspectable IBE domain-separation configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbeConfig {
    pub bls_sig_dst: Vec<u8>,
    pub id_dst: Vec<u8>,
    pub pop_dst: Vec<u8>,
    pub kdf_dst: Vec<u8>,
    pub derive_key_dst: Vec<u8>,
    pub object_id_len: Option<u32>,
}

pub(crate) struct StaticIbeProfile {
    bls_sig_dst: &'static [u8],
    id_dst: &'static [u8],
    pop_dst: &'static [u8],
    kdf_dst: &'static [u8],
    derive_key_dst: &'static [u8],
    object_id_len: Option<u32>,
}

const SUI_SEAL_PROFILE: StaticIbeProfile = StaticIbeProfile {
    bls_sig_dst: b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_",
    id_dst: b"SUI-SEAL-IBE-BLS12381-00",
    pop_dst: b"SUI-SEAL-IBE-BLS12381-POP-00",
    kdf_dst: b"SUI-SEAL-IBE-BLS12381-H2-00",
    derive_key_dst: b"SUI-SEAL-IBE-BLS12381-H3-00",
    object_id_len: Some(32),
};

pub(crate) enum ResolvedIbeProfile {
    Static(&'static StaticIbeProfile),
    Owned(IbeConfig),
}

impl ResolvedIbeProfile {
    pub(crate) fn from_config(config: IbeConfig) -> KryptoResult<Arc<Self>> {
        if config.bls_sig_dst.is_empty()
            || config.id_dst.is_empty()
            || config.pop_dst.is_empty()
            || config.kdf_dst.is_empty()
            || config.derive_key_dst.is_empty()
            || config.object_id_len == Some(0)
        {
            return Err(KryptoError::InvalidInput);
        }
        Ok(Arc::new(Self::Owned(config)))
    }

    pub(crate) fn bls_sig_dst(&self) -> &[u8] {
        match self {
            Self::Static(p) => p.bls_sig_dst,
            Self::Owned(c) => &c.bls_sig_dst,
        }
    }

    pub(crate) fn id_dst(&self) -> &[u8] {
        match self {
            Self::Static(p) => p.id_dst,
            Self::Owned(c) => &c.id_dst,
        }
    }

    pub(crate) fn pop_dst(&self) -> &[u8] {
        match self {
            Self::Static(p) => p.pop_dst,
            Self::Owned(c) => &c.pop_dst,
        }
    }

    pub(crate) fn kdf_dst(&self) -> &[u8] {
        match self {
            Self::Static(p) => p.kdf_dst,
            Self::Owned(c) => &c.kdf_dst,
        }
    }

    pub(crate) fn derive_key_dst(&self) -> &[u8] {
        match self {
            Self::Static(p) => p.derive_key_dst,
            Self::Owned(c) => &c.derive_key_dst,
        }
    }

    pub(crate) fn object_id_len(&self) -> Option<usize> {
        match self {
            Self::Static(p) => p.object_id_len.map(|n| n as usize),
            Self::Owned(c) => c.object_id_len.map(|n| n as usize),
        }
    }

    pub(crate) fn to_config(&self) -> IbeConfig {
        IbeConfig {
            bls_sig_dst: self.bls_sig_dst().to_vec(),
            id_dst: self.id_dst().to_vec(),
            pop_dst: self.pop_dst().to_vec(),
            kdf_dst: self.kdf_dst().to_vec(),
            derive_key_dst: self.derive_key_dst().to_vec(),
            object_id_len: match self {
                Self::Static(p) => p.object_id_len,
                Self::Owned(c) => c.object_id_len,
            },
        }
    }
}

impl IbePreset {
    pub fn config(self) -> IbeConfig {
        self.resolve().to_config()
    }

    pub(crate) fn resolve(self) -> Arc<ResolvedIbeProfile> {
        match self {
            Self::SuiSeal => {
                static CACHE: OnceLock<Arc<ResolvedIbeProfile>> = OnceLock::new();
                CACHE
                    .get_or_init(|| Arc::new(ResolvedIbeProfile::Static(&SUI_SEAL_PROFILE)))
                    .clone()
            }
        }
    }
}
