// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Shared error and validation types across all `krypto` crates.

use thiserror::Error;

/// Unified error type returned by all `krypto` domain crates.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KryptoError {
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

pub type KryptoResult<T> = Result<T, KryptoError>;

/// Validates that `actual == expected`, returning [`KryptoError::InputLengthWrong`] otherwise.
#[inline]
pub fn ensure_len(actual: usize, expected: usize) -> KryptoResult<()> {
    if actual != expected {
        return Err(KryptoError::InputLengthWrong(expected as u64));
    }
    Ok(())
}
