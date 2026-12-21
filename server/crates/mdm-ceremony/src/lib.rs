// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The offline key ceremony as a library that also compiles to WebAssembly
//! (docs/design/key-setup-and-upgrade-wizards.md, "Part 1: signing keys and certificates in the
//! browser"). The console's key setup page runs it in the admin's browser: the trust root and the
//! root CA are made there, sign the key manifest and the intermediate CAs the server prepared, and
//! leave the tab only inside the passphrase-protected recovery kit.
//!
//! - [`keys`]: trust root and release keys in the JSON layout of `mydmctl keytool root-new`, and
//!   the key manifest signature (`manifest-sign`).
//! - [`ca`]: the root CA (`ca-root-new`) and intermediates (`ca-sign-intermediate`), with a
//!   pure-Rust P-256 signer, so no C code is compiled to WebAssembly.
//! - [`formats`]: certificates and root CAs from and to PEM, CER/DER and P12 files.
//! - [`kit`]: the recovery kit `recovery_kit@1`, age-encrypted to a passphrase.
//! - `wasm` (wasm32 only): the functions the page calls, JSON in and out.
//!
//! Security path: everything here handles offline private keys.

pub mod ca;
pub mod formats;
pub mod keys;
pub mod kit;
#[cfg(target_arch = "wasm32")]
mod wasm;

/// base64url without padding, as every key file uses.
pub(crate) fn b64(b: &[u8]) -> String {
    mdm_core::envelope::b64(b)
}

pub(crate) fn unb64(s: &str) -> Option<Vec<u8>> {
    mdm_core::envelope::unb64(s)
}
