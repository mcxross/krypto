// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Shared binary codec and error encoding helpers for `krypto` WebAssembly crates.

use krypto_error::{KryptoError, KryptoResult};
use wasm_bindgen::JsError;

pub const ERROR_PREFIX: &str = "KRYPTO_ERR";
const MAX_COLLECTION_LEN: usize = 65_536;

/// Formats a [`KryptoError`] with a structured sentinel prefix so Kotlin `webMain`
/// wrappers can reconstruct the exact sealed `Krypto*Exception` subclass.
pub fn encode_krypto_error(err: &KryptoError) -> String {
    match err {
        KryptoError::InvalidInput => format!("{ERROR_PREFIX}|INVALID_INPUT"),
        KryptoError::InvalidSignature => format!("{ERROR_PREFIX}|INVALID_SIGNATURE"),
        KryptoError::InputTooShort(n) => format!("{ERROR_PREFIX}|INPUT_TOO_SHORT|{n}"),
        KryptoError::InputTooLong(n) => format!("{ERROR_PREFIX}|INPUT_TOO_LONG|{n}"),
        KryptoError::InputLengthWrong(n) => format!("{ERROR_PREFIX}|INPUT_LENGTH_WRONG|{n}"),
        KryptoError::General(msg) => format!("{ERROR_PREFIX}|GENERAL|{msg}"),
    }
}

pub fn to_js_error(err: KryptoError) -> JsError {
    JsError::new(&encode_krypto_error(&err))
}

pub fn js_result<T>(result: KryptoResult<T>) -> Result<T, JsError> {
    result.map_err(to_js_error)
}

pub struct ByteWriter {
    buf: Vec<u8>,
}

impl Default for ByteWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_string(&mut self, value: &str) {
        self.write_bytes(value.as_bytes());
    }

    pub fn write_opt_bytes(&mut self, value: Option<&[u8]>) {
        match value {
            None => self.write_u8(0),
            Some(bytes) => {
                self.write_u8(1);
                self.write_bytes(bytes);
            }
        }
    }

    pub fn write_opt_u32(&mut self, value: Option<u32>) {
        match value {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                self.write_u32(v);
            }
        }
    }

    pub fn write_vec_bytes(&mut self, items: &[Vec<u8>]) {
        self.write_u32(items.len() as u32);
        for item in items {
            self.write_bytes(item);
        }
    }

    pub fn write_vec_vec_bytes(&mut self, items: &[Vec<Vec<u8>>]) {
        self.write_u32(items.len() as u32);
        for group in items {
            self.write_vec_bytes(group);
        }
    }

    pub fn write_vec_string(&mut self, items: &[String]) {
        self.write_u32(items.len() as u32);
        for item in items {
            self.write_string(item);
        }
    }

    pub fn write_vec_u32(&mut self, items: &[u32]) {
        self.write_u32(items.len() as u32);
        for &item in items {
            self.write_u32(item);
        }
    }

    pub fn write_vec_u64(&mut self, items: &[u64]) {
        self.write_u32(items.len() as u32);
        for &item in items {
            self.write_u64(item);
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

pub struct ByteReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, len: usize) -> KryptoResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(KryptoError::InvalidInput)?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or(KryptoError::InvalidInput)?;
        self.offset = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> KryptoResult<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> KryptoResult<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(KryptoError::InvalidInput),
        }
    }

    pub fn read_u32(&mut self) -> KryptoResult<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64(&mut self) -> KryptoResult<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_bytes(&mut self) -> KryptoResult<Vec<u8>> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    pub fn read_string(&mut self) -> KryptoResult<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| KryptoError::InvalidInput)
    }

    pub fn read_opt_bytes(&mut self) -> KryptoResult<Option<Vec<u8>>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_bytes()?)),
            _ => Err(KryptoError::InvalidInput),
        }
    }

    pub fn read_opt_u32(&mut self) -> KryptoResult<Option<u32>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            _ => Err(KryptoError::InvalidInput),
        }
    }

    fn read_count(&mut self) -> KryptoResult<usize> {
        let count = self.read_u32()? as usize;
        if count > MAX_COLLECTION_LEN {
            return Err(KryptoError::InputTooLong(MAX_COLLECTION_LEN as u64));
        }
        Ok(count)
    }

    pub fn read_vec_bytes(&mut self) -> KryptoResult<Vec<Vec<u8>>> {
        let count = self.read_count()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_bytes()?);
        }
        Ok(out)
    }

    pub fn read_vec_vec_bytes(&mut self) -> KryptoResult<Vec<Vec<Vec<u8>>>> {
        let count = self.read_count()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_vec_bytes()?);
        }
        Ok(out)
    }

    pub fn read_vec_string(&mut self) -> KryptoResult<Vec<String>> {
        let count = self.read_count()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    pub fn read_vec_u32(&mut self) -> KryptoResult<Vec<u32>> {
        let count = self.read_count()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_u32()?);
        }
        Ok(out)
    }

    pub fn read_vec_u64(&mut self) -> KryptoResult<Vec<u64>> {
        let count = self.read_count()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_u64()?);
        }
        Ok(out)
    }

    pub fn finish(self) -> KryptoResult<()> {
        if self.offset != self.data.len() {
            return Err(KryptoError::InvalidInput);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_all_wire_primitives() {
        let mut w = ByteWriter::new();
        w.write_u8(7);
        w.write_bool(true);
        w.write_bool(false);
        w.write_u32(0x1234_5678);
        w.write_u64(0x0123_4567_89ab_cdef);
        w.write_bytes(b"hello");
        w.write_string("krypto-wasm");
        w.write_opt_bytes(None);
        w.write_opt_bytes(Some(b"opt"));
        w.write_opt_u32(None);
        w.write_opt_u32(Some(32));
        w.write_vec_bytes(&[b"a".to_vec(), b"bc".to_vec()]);
        w.write_vec_vec_bytes(&[vec![b"x".to_vec()], vec![b"y".to_vec(), b"z".to_vec()]]);
        w.write_vec_string(&["one".to_string(), "two".to_string()]);
        w.write_vec_u32(&[1, 2, 3]);
        w.write_vec_u64(&[10, u64::MAX]);

        let bytes = w.into_vec();
        let mut r = ByteReader::new(&bytes);
        assert_eq!(r.read_u8().unwrap(), 7);
        assert!(r.read_bool().unwrap());
        assert!(!r.read_bool().unwrap());
        assert_eq!(r.read_u32().unwrap(), 0x1234_5678);
        assert_eq!(r.read_u64().unwrap(), 0x0123_4567_89ab_cdef);
        assert_eq!(r.read_bytes().unwrap(), b"hello");
        assert_eq!(r.read_string().unwrap(), "krypto-wasm");
        assert_eq!(r.read_opt_bytes().unwrap(), None);
        assert_eq!(r.read_opt_bytes().unwrap(), Some(b"opt".to_vec()));
        assert_eq!(r.read_opt_u32().unwrap(), None);
        assert_eq!(r.read_opt_u32().unwrap(), Some(32));
        assert_eq!(
            r.read_vec_bytes().unwrap(),
            vec![b"a".to_vec(), b"bc".to_vec()]
        );
        assert_eq!(
            r.read_vec_vec_bytes().unwrap(),
            vec![vec![b"x".to_vec()], vec![b"y".to_vec(), b"z".to_vec()]]
        );
        assert_eq!(
            r.read_vec_string().unwrap(),
            vec!["one".to_string(), "two".to_string()]
        );
        assert_eq!(r.read_vec_u32().unwrap(), vec![1, 2, 3]);
        assert_eq!(r.read_vec_u64().unwrap(), vec![10, u64::MAX]);
        r.finish().unwrap();
    }

    #[test]
    fn encodes_all_krypto_errors() {
        assert_eq!(
            encode_krypto_error(&KryptoError::InvalidInput),
            "KRYPTO_ERR|INVALID_INPUT"
        );
        assert_eq!(
            encode_krypto_error(&KryptoError::InvalidSignature),
            "KRYPTO_ERR|INVALID_SIGNATURE"
        );
        assert_eq!(
            encode_krypto_error(&KryptoError::InputTooShort(16)),
            "KRYPTO_ERR|INPUT_TOO_SHORT|16"
        );
        assert_eq!(
            encode_krypto_error(&KryptoError::InputTooLong(64)),
            "KRYPTO_ERR|INPUT_TOO_LONG|64"
        );
        assert_eq!(
            encode_krypto_error(&KryptoError::InputLengthWrong(32)),
            "KRYPTO_ERR|INPUT_LENGTH_WRONG|32"
        );
        assert_eq!(
            encode_krypto_error(&KryptoError::General("boom".to_string())),
            "KRYPTO_ERR|GENERAL|boom"
        );
    }
}
