// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

//! Lean English BIP-39 mnemonic generation, validation, and seed derivation.
//!
//! Stores the 2,048-word English wordlist as a single contiguous NUL-free `.rodata` string with
//! compile-time `u16` byte offsets so it contributes zero dynamic pointer relocations.

use std::borrow::Cow;

use hmac::{Hmac, Mac};
use krypto_error::{KryptoError, KryptoResult};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

const ENGLISH_WORDLIST: &str = include_str!("bip39_english.txt");
const WORD_COUNT: usize = 2048;

const fn compute_offsets() -> [u16; WORD_COUNT + 1] {
    let bytes = ENGLISH_WORDLIST.as_bytes();
    let mut offsets = [0u16; WORD_COUNT + 1];
    let mut word_idx = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            word_idx += 1;
            offsets[word_idx] = (i + 1) as u16;
        }
        i += 1;
    }
    assert!(word_idx == WORD_COUNT);
    offsets
}

static WORD_OFFSETS: [u16; WORD_COUNT + 1] = compute_offsets();

fn word_at(index: usize) -> &'static str {
    let start = WORD_OFFSETS[index] as usize;
    let end = WORD_OFFSETS[index + 1] as usize - 1;
    &ENGLISH_WORDLIST[start..end]
}

fn word_index(word: &str) -> Option<usize> {
    let mut lo = 0usize;
    let mut hi = WORD_COUNT;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match word_at(mid).cmp(word) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Some(mid),
        }
    }
    None
}

fn nfkd_cow(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.nfkd().collect())
    }
}

pub(crate) fn ensure_word_count(word_count: usize) -> KryptoResult<usize> {
    if (12..=24).contains(&word_count) && word_count.is_multiple_of(3) {
        Ok(word_count)
    } else {
        Err(KryptoError::InvalidInput)
    }
}

pub(crate) fn generate_english(word_count: usize) -> KryptoResult<String> {
    ensure_word_count(word_count)?;
    let entropy_bytes = word_count * 4 / 3;
    let cs_bits = word_count / 3;
    let mut data = [0u8; 33];
    OsRng.fill_bytes(&mut data[..entropy_bytes]);
    let hash = Sha256::digest(&data[..entropy_bytes]);
    data[entropy_bytes] = hash[0];

    let mut phrase = String::with_capacity(word_count * 9);
    for i in 0..word_count {
        if i > 0 {
            phrase.push(' ');
        }
        let bit_offset = i * 11;
        let mut idx = 0usize;
        for b in 0..11 {
            let abs = bit_offset + b;
            let bit = (data[abs / 8] >> (7 - (abs % 8))) & 1;
            idx = (idx << 1) | bit as usize;
        }
        phrase.push_str(word_at(idx));
        debug_assert!(i * 11 + 11 <= entropy_bytes * 8 + cs_bits);
    }
    data.zeroize();
    Ok(phrase)
}

pub(crate) fn parse_english_normalized(phrase: &str) -> KryptoResult<String> {
    let mut indices = [0u16; 24];
    let mut word_count = 0usize;
    let mut normalized = String::with_capacity(phrase.len());

    for raw_word in phrase.split_whitespace() {
        if word_count == 24 {
            return Err(KryptoError::InvalidInput);
        }
        let norm = nfkd_cow(raw_word);
        let idx = word_index(norm.as_ref()).ok_or(KryptoError::InvalidInput)?;
        indices[word_count] = idx as u16;
        if word_count > 0 {
            normalized.push(' ');
        }
        normalized.push_str(word_at(idx));
        word_count += 1;
    }

    if ensure_word_count(word_count).is_err() {
        normalized.zeroize();
        return Err(KryptoError::InvalidInput);
    }

    let entropy_bytes = word_count * 4 / 3;
    let cs_bits = word_count / 3;
    let mut entropy = [0u8; 32];
    let mut actual_cs = 0u8;

    for (w_idx, &word_val) in indices[..word_count].iter().enumerate() {
        for bit_in_word in 0..11 {
            let abs = w_idx * 11 + bit_in_word;
            let bit = ((word_val >> (10 - bit_in_word)) & 1) as u8;
            if abs < entropy_bytes * 8 {
                entropy[abs / 8] |= bit << (7 - (abs % 8));
            } else {
                actual_cs = (actual_cs << 1) | bit;
            }
        }
    }

    let hash = Sha256::digest(&entropy[..entropy_bytes]);
    entropy.zeroize();
    let expected_cs = hash[0] >> (8 - cs_bits);
    if actual_cs != expected_cs {
        normalized.zeroize();
        return Err(KryptoError::InvalidInput);
    }
    Ok(normalized)
}

fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 64] {
    type HmacSha512 = Hmac<Sha512>;
    let mut out = [0u8; 64];
    let prf = HmacSha512::new_from_slice(password).expect("HMAC accepts any key size");

    for (block_idx, chunk) in out.chunks_exact_mut(64).enumerate() {
        let _ = (block_idx, chunk);
    }
    // BIP-39 dkLen = 64 == 1 * hLen (HMAC-SHA512 output is 64 bytes), so only block 1 is needed!
    let mut first = prf.clone();
    first.update(salt);
    first.update(&1u32.to_be_bytes());
    let mut u: [u8; 64] = first.finalize().into_bytes().into();
    out.copy_from_slice(&u);

    for _ in 1..iterations {
        let mut mac = prf.clone();
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    u.zeroize();
    out
}

pub(crate) fn to_seed(phrase: &str, passphrase: &str) -> KryptoResult<[u8; 64]> {
    let mut normalized = parse_english_normalized(phrase)?;
    let norm_pass = nfkd_cow(passphrase);
    let mut salt = Vec::with_capacity(8 + norm_pass.len());
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(norm_pass.as_bytes());
    let seed = pbkdf2_hmac_sha512(normalized.as_bytes(), &salt, 2048);
    normalized.zeroize();
    salt.zeroize();
    if let Cow::Owned(mut owned) = norm_pass {
        owned.zeroize();
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn wordlist_checksum_and_bip39_trezor_vector_match() {
        assert_eq!(
            hex::encode(Sha256::digest(ENGLISH_WORDLIST.as_bytes())),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        // Official BIP-39 test vector for "abandon ... about" with passphrase "TREZOR"
        let seed = to_seed(TEST_MNEMONIC, "TREZOR").unwrap();
        assert_eq!(
            hex::encode(seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );

        // NFKD equivalence on passphrase
        assert_eq!(
            to_seed(TEST_MNEMONIC, "caf\u{00e9}").unwrap(),
            to_seed(TEST_MNEMONIC, "cafe\u{0301}").unwrap()
        );
        // Full-width space normalization handling for phrase
        assert!(parse_english_normalized(&TEST_MNEMONIC.replace(' ', "\u{3000}")).is_ok());

        // Bad word count, unknown word, bad checksum
        assert!(parse_english_normalized("abandon about").is_err());
        assert!(parse_english_normalized(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
        ).is_err());
        assert!(parse_english_normalized(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
        ).is_err());
    }
}
