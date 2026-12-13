// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Bounded 16- or 32-bit Ristretto baby-step giant-step discrete log solver.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use curve25519_dalek_ng::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::RistrettoPoint,
    scalar::Scalar,
    traits::Identity,
};
use krypto_error::{KryptoError, KryptoResult};

use super::{point, POINT_BYTES};

type BsgsTable = HashMap<[u8; POINT_BYTES], u32>;

fn bsgs_tables() -> &'static Mutex<HashMap<u8, Arc<BsgsTable>>> {
    static TABLES: OnceLock<Mutex<HashMap<u8, Arc<BsgsTable>>>> = OnceLock::new();
    TABLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn bsgs_table(bit_width: u8) -> KryptoResult<Arc<BsgsTable>> {
    if !matches!(bit_width, 16 | 32) {
        return Err(KryptoError::InvalidInput);
    }
    if let Some(table) = bsgs_tables()
        .lock()
        .map_err(|_| KryptoError::General("Discrete-log cache is poisoned".to_string()))?
        .get(&bit_width)
        .cloned()
    {
        return Ok(table);
    }

    let half_bits = (bit_width as u32).div_ceil(2);
    let size = 1u32 << half_bits;
    let mut table = HashMap::with_capacity(size as usize);
    let mut current = RistrettoPoint::identity();
    for value in 0..size {
        table.insert(current.compress().to_bytes(), value);
        current += RISTRETTO_BASEPOINT_POINT;
    }
    let table = Arc::new(table);
    bsgs_tables()
        .lock()
        .map_err(|_| KryptoError::General("Discrete-log cache is poisoned".to_string()))?
        .insert(bit_width, table.clone());
    Ok(table)
}

pub fn solve_bounded_discrete_log(compressed_point: &[u8], bit_width: u8) -> KryptoResult<u64> {
    let target = point(compressed_point)?;
    if target == RistrettoPoint::identity() {
        return Ok(0);
    }
    let table = bsgs_table(bit_width)?;
    let half_bits = (bit_width as u32).div_ceil(2);
    let size = 1u64 << half_bits;
    let giant_step = RISTRETTO_BASEPOINT_POINT * Scalar::from(size);
    let rounds = 1u64 << (bit_width as u32 - half_bits);
    let mut candidate = target;
    let limit = 1u64 << bit_width;
    for giant in 0..rounds {
        if let Some(baby) = table.get(&candidate.compress().to_bytes()) {
            let value = giant * size + *baby as u64;
            if value < limit {
                return Ok(value);
            }
        }
        candidate -= giant_step;
    }
    Err(KryptoError::General(
        "Discrete logarithm is outside the requested range".to_string(),
    ))
}
