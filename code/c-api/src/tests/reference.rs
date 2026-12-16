// SPDX-FileCopyrightText: 2026 Matthew Klapman
// SPDX-License-Identifier: Apache-2.0

//! A [`TmCrypto`] table over the core's reference crypto, for this crate's
//! tests and proofs only.
//!
//! The library ships no crypto (owner, 2026-12-16); a consumer fills in a
//! `tm_crypto_t` from its own library or hardware. Tests need one too, and the
//! reference is the one that is checked against published vectors and the
//! reference implementation's captured traffic, so this table forwards each
//! function to `backend::Software`. Built only under `cfg(test)` or Kani,
//! never into the staticlib.

// Test support, in tests/ for the reason the crate's other tests are: the
// helpers below read through raw pointers the table's own callers made valid.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::too_many_arguments)]

use core::ffi::c_void;
use core::slice;

use tethermesh::backend::{Crypto, Error, SecretKey, Software};
use tethermesh::crypto::CcmError;

use crate::{
    TmCrypto, TM_CRYPTO_E_BAD_SIGNATURE, TM_CRYPTO_E_BAD_TAG_LEN, TM_CRYPTO_E_HARDWARE, TM_CRYPTO_E_SMALL_ORDER,
    TM_CRYPTO_E_UNAUTHENTIC, TM_CRYPTO_E_UNSUPPORTED, TM_CRYPTO_OK,
};

fn code(r: Result<(), Error>) -> i32 {
    match r {
        Ok(()) => TM_CRYPTO_OK,
        Err(Error::SmallOrderPeer) => TM_CRYPTO_E_SMALL_ORDER,
        Err(Error::Ccm(CcmError::Unauthentic)) => TM_CRYPTO_E_UNAUTHENTIC,
        Err(Error::Ccm(CcmError::BadTagLen)) => TM_CRYPTO_E_BAD_TAG_LEN,
        Err(Error::InvalidSignature) => TM_CRYPTO_E_BAD_SIGNATURE,
        Err(Error::Unsupported) => TM_CRYPTO_E_UNSUPPORTED,
        Err(_) => TM_CRYPTO_E_HARDWARE,
    }
}

fn arr<const N: usize>(p: *const u8) -> [u8; N] {
    let mut a = [0u8; N];
    for (d, s) in a.iter_mut().zip(unsafe { slice::from_raw_parts(p, N) }) {
        *d = *s;
    }
    a
}

fn put(dst: *mut u8, src: &[u8]) {
    for (d, s) in unsafe { slice::from_raw_parts_mut(dst, src.len()) }.iter_mut().zip(src) {
        *d = *s;
    }
}

/// An empty slice for a null pointer, as C passes for a zero length.
fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() { &[] } else { unsafe { slice::from_raw_parts(p, len) } }
}

unsafe extern "C" fn x25519(_: *mut c_void, private: *const u8, peer: *const u8, out: *mut u8) -> i32 {
    let k = arr::<32>(private);
    code(Software.x25519(SecretKey::Bytes(&k), &arr::<32>(peer)).map(|v| put(out, &v)))
}

unsafe extern "C" fn public_key(_: *mut c_void, private: *const u8, out: *mut u8) -> i32 {
    let k = arr::<32>(private);
    code(Software.public_key(SecretKey::Bytes(&k)).map(|v| put(out, &v)))
}

unsafe extern "C" fn sha256(_: *mut c_void, data: *const u8, len: usize, out: *mut u8) -> i32 {
    code(Software.sha256(bytes(data, len)).map(|v| put(out, &v)))
}

unsafe extern "C" fn sha512(_: *mut c_void, data: *const u8, len: usize, out: *mut u8) -> i32 {
    code(Software.sha512(bytes(data, len)).map(|v| put(out, &v)))
}

unsafe extern "C" fn aes256_ctr(_: *mut c_void, key: *const u8, iv: *const u8, buf: *mut u8, len: usize) -> i32 {
    let b = unsafe { slice::from_raw_parts_mut(buf, len) };
    code(Software.aes256_ctr_apply_keystream(&arr::<32>(key), &arr::<16>(iv), b))
}

unsafe extern "C" fn aes128_ctr(_: *mut c_void, key: *const u8, iv: *const u8, buf: *mut u8, len: usize) -> i32 {
    let b = unsafe { slice::from_raw_parts_mut(buf, len) };
    code(Software.aes128_ctr_apply_keystream(&arr::<16>(key), &arr::<16>(iv), b))
}

unsafe extern "C" fn ccm_encrypt(
    _: *mut c_void,
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_len: usize,
    buf: *mut u8,
    len: usize,
    tag: *mut u8,
    tag_len: usize,
) -> i32 {
    let b = unsafe { slice::from_raw_parts_mut(buf, len) };
    let t = unsafe { slice::from_raw_parts_mut(tag, tag_len) };
    code(Software.aes256_ccm_encrypt_in_place_detached(&arr::<32>(key), &arr::<13>(nonce), bytes(aad, aad_len), b, t))
}

unsafe extern "C" fn ccm_decrypt(
    _: *mut c_void,
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_len: usize,
    buf: *mut u8,
    len: usize,
    tag: *const u8,
    tag_len: usize,
) -> i32 {
    let b = unsafe { slice::from_raw_parts_mut(buf, len) };
    code(Software.aes256_ccm_decrypt_in_place_detached(&arr::<32>(key), &arr::<13>(nonce), bytes(aad, aad_len), b, bytes(tag, tag_len)))
}

unsafe extern "C" fn xeddsa_verify(_: *mut c_void, public: *const u8, msg: *const u8, msg_len: usize, sig: *const u8) -> i32 {
    code(Software.xeddsa_verify(&arr::<32>(public), bytes(msg, msg_len), &arr::<64>(sig)))
}

unsafe extern "C" fn xeddsa_sign(_: *mut c_void, private: *const u8, msg: *const u8, msg_len: usize, random: *const u8, out: *mut u8) -> i32 {
    let k = arr::<32>(private);
    code(Software.xeddsa_sign(SecretKey::Bytes(&k), bytes(msg, msg_len), &arr::<64>(random)).map(|v| put(out, &v)))
}

/// The reference table. Every function present.
pub(crate) const REFERENCE: TmCrypto = TmCrypto {
    ctx: core::ptr::null_mut(),
    x25519: Some(x25519),
    public_key: Some(public_key),
    sha256: Some(sha256),
    sha512: Some(sha512),
    aes128_ctr: Some(aes128_ctr),
    aes256_ctr: Some(aes256_ctr),
    aes256_ccm_encrypt: Some(ccm_encrypt),
    aes256_ccm_decrypt: Some(ccm_decrypt),
    xeddsa_verify: Some(xeddsa_verify),
    xeddsa_sign: Some(xeddsa_sign),
};

/// A table with every function missing: each library call that needs crypto
/// must answer TM_E_CRYPTO, never succeed and never misreport.
pub(crate) const EMPTY: TmCrypto = TmCrypto {
    ctx: core::ptr::null_mut(),
    x25519: None,
    public_key: None,
    sha256: None,
    sha512: None,
    aes128_ctr: None,
    aes256_ctr: None,
    aes256_ccm_encrypt: None,
    aes256_ccm_decrypt: None,
    xeddsa_verify: None,
    xeddsa_sign: None,
};
