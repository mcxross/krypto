// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! HMAC and HKDF key-derivation helpers.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use krypto_error::{KryptoError, KryptoResult};
#[cfg(feature = "mnemonic")]
use sha2::Sha512;
use sha3::Sha3_256;

const MAX_HKDF_OUTPUT_BYTES: usize = 255 * 32;

/// Computes `HMAC-SHA3-256(key, message)`.
pub fn hmac_sha3_256_digest(key: &[u8], message: &[u8]) -> KryptoResult<Vec<u8>> {
    if key.is_empty() {
        return Err(KryptoError::InvalidInput);
    }
    type HmacSha3_256 = Hmac<Sha3_256>;
    let mut mac =
        <HmacSha3_256 as Mac>::new_from_slice(key).map_err(|_| KryptoError::InvalidInput)?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Expands keying material using `HKDF-SHA3-256(ikm, salt, info)`.
pub fn hkdf_sha3_256_expand(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    output_length: usize,
) -> KryptoResult<Vec<u8>> {
    if ikm.is_empty() || output_length == 0 || output_length > MAX_HKDF_OUTPUT_BYTES {
        return Err(KryptoError::InvalidInput);
    }
    let hk = Hkdf::<Sha3_256>::new(Some(salt), ikm);
    let mut okm = vec![0u8; output_length];
    hk.expand(info, &mut okm)
        .map_err(|_| KryptoError::InvalidInput)?;
    Ok(okm)
}

/// Computes `HMAC-SHA512(key, data)` (used by SLIP-0010 and BIP-32).
#[cfg(feature = "mnemonic")]
pub(crate) fn hmac_sha512(key: &[u8], data: &[u8]) -> KryptoResult<[u8; 64]> {
    type HmacSha512 = Hmac<Sha512>;
    let mut mac =
        <HmacSha512 as Mac>::new_from_slice(key).map_err(|_| KryptoError::InvalidInput)?;
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_and_hkdf_sha3_256_work() {
        let mac = hmac_sha3_256_digest(b"secret-key", b"hello").unwrap();
        assert_eq!(mac.len(), 32);
        let okm = hkdf_sha3_256_expand(b"ikm", b"salt", b"info", 64).unwrap();
        assert_eq!(okm.len(), 64);
        assert!(hmac_sha3_256_digest(&[], b"hello").is_err());
        assert!(hkdf_sha3_256_expand(&[], b"salt", b"info", 32).is_err());
    }
}
