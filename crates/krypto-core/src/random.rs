// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Platform cryptographically secure random bytes.

use krypto_error::{KryptoError, KryptoResult};
use rand::rngs::OsRng;
use rand::RngCore;

const MAX_RANDOM_BYTES: u32 = 1024 * 1024;

/// Returns `length` bytes from the platform CSPRNG (capped at 1 MiB).
pub fn secure_random_bytes(length: u32) -> KryptoResult<Vec<u8>> {
    if length > MAX_RANDOM_BYTES {
        return Err(KryptoError::InputTooLong(MAX_RANDOM_BYTES as u64));
    }
    let mut output = vec![0u8; length as usize];
    OsRng.fill_bytes(&mut output);
    Ok(output)
}
