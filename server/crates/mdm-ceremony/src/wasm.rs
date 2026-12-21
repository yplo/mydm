// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the console's key setup page calls (console/src/keySetup.tsx). JSON in and out; errors are
//! plain messages. Private keys exist only in the tab's memory and in the kit it builds.

use crate::{ca, formats, keys, kit};
use mdm_core::keys::KeyRole;
use wasm_bindgen::prelude::*;

fn err(e: anyhow::Error) -> JsError {
    JsError::new(&format!("{e:#}"))
}

fn json<T: serde::Serialize>(v: &T) -> Result<String, JsError> {
    serde_json::to_string(v).map_err(|e| JsError::new(&e.to_string()))
}

fn parse<T: serde::de::DeserializeOwned>(s: &str, what: &str) -> Result<T, JsError> {
    serde_json::from_str(s).map_err(|e| JsError::new(&format!("{what}: {e}")))
}

/// A new trust root (`alg`: `ed25519` or `ml-dsa-65`) as a key file.
#[wasm_bindgen(js_name = newTrustRoot)]
pub fn new_trust_root(version: i32, alg: &str) -> Result<String, JsError> {
    json(&keys::new_key(KeyRole::TrustRoot, version, alg).map_err(err)?)
}

/// A new release key as a key file.
#[wasm_bindgen(js_name = newReleaseKey)]
pub fn new_release_key(version: i32) -> Result<String, JsError> {
    json(&keys::new_key(KeyRole::Release, version, mdm_core::envelope::PRIMARY_ALG).map_err(err)?)
}

/// A new root CA as `keytool`'s root CA file; `organization` (optional) is its O, default MyDM,
/// `country` (optional, two letters) its C, and `key_type` (optional) `ecdsa-p384` (default),
/// `rsa-4096` or `ecdsa-p256`.
#[wasm_bindgen(js_name = newRootCa)]
pub fn new_root_ca(
    name: &str,
    years: i64,
    organization: Option<String>,
    country: Option<String>,
    key_type: Option<String>,
) -> Result<String, JsError> {
    let key = match key_type.as_deref() {
        None | Some("") => ca::KeyType::EcdsaP384,
        Some(k) => ca::KeyType::parse(k).ok_or_else(|| JsError::new("unknown key type"))?,
    };
    json(
        &ca::new_root_for(
            name,
            organization.as_deref(),
            country.as_deref(),
            key,
            years,
        )
        .map_err(err)?,
    )
}

/// Signs the draft from `GET /api/v1/key-manifests/draft` with the trust roots (a JSON list of key
/// files); returns the envelope for `POST /api/v1/key-manifests`.
#[wasm_bindgen(js_name = signManifest)]
pub fn sign_manifest(draft: &str, roots: &str) -> Result<String, JsError> {
    let m = keys::read_draft(draft).map_err(err)?;
    let roots: Vec<keys::KeyFile> = parse(roots, "trust roots")?;
    json(&keys::sign_manifest(&m, &roots).map_err(err)?)
}

/// Signs an intermediate's certificate request (PEM) with the root CA file; returns the
/// certificate (PEM).
#[wasm_bindgen(js_name = signIntermediate)]
pub fn sign_intermediate(root_ca: &str, csr_pem: &str, years: i64) -> Result<String, JsError> {
    let root: ca::RootCaFile = parse(root_ca, "root CA")?;
    ca::sign_intermediate(&root, csr_pem, years).map_err(err)
}

/// The next root of a rotation from the root CA file in use: a root CA file with
/// `cross_certificate_pem`, the part the old root signed.
#[wasm_bindgen(js_name = nextRootCa)]
pub fn next_root_ca(old_root_ca: &str, years: i64) -> Result<String, JsError> {
    let old: ca::RootCaFile = parse(old_root_ca, "root CA")?;
    json(&ca::next_root_ca(&old, years).map_err(err)?)
}

/// A kit's JSON with a next root added and everything else kept.
#[wasm_bindgen(js_name = kitWithRoot)]
pub fn kit_with_root(kit_json: &str, root_ca: &str, made_at: &str) -> Result<String, JsError> {
    let k: kit::Kit = parse(kit_json, "kit")?;
    json(
        &k.with_next_root(parse(root_ca, "root CA")?, made_at)
            .map_err(err)?,
    )
}

/// A kit's JSON for these keys, with its fingerprints: `server` is `{console_url, tenant_id,
/// organization}`, `roots` and `release` lists of key files, `root_ca` a root CA file or `null`,
/// `root_ca_rsa` (optional) the RSA root CA file or `null`.
#[wasm_bindgen(js_name = makeKit)]
pub fn make_kit(
    made_at: &str,
    server: &str,
    roots: &str,
    root_ca: &str,
    release: &str,
    root_ca_rsa: Option<String>,
) -> Result<String, JsError> {
    let rsa = match root_ca_rsa.as_deref() {
        None | Some("") => None,
        Some(r) => parse(r, "RSA root CA")?,
    };
    json(
        &kit::Kit::new(
            made_at,
            parse(server, "server")?,
            parse(roots, "trust roots")?,
            parse(root_ca, "root CA")?,
            parse(release, "release keys")?,
        )
        .with_rsa_root(rsa),
    )
}

/// Encrypts a kit (JSON of `recovery_kit@1`) to the passphrase; returns the file's bytes.
#[wasm_bindgen(js_name = sealKit)]
pub fn seal_kit(kit_json: &str, passphrase: &str) -> Result<Vec<u8>, JsError> {
    let k: kit::Kit = parse(kit_json, "kit")?;
    kit::seal(&k, passphrase).map_err(err)
}

/// Opens a kit file; returns its JSON.
#[wasm_bindgen(js_name = openKit)]
pub fn open_kit(file: &[u8], passphrase: &str) -> Result<String, JsError> {
    json(&kit::open(file, passphrase).map_err(err)?)
}

/// Whether a passphrase is long enough for a new kit.
#[wasm_bindgen(js_name = passphraseOk)]
pub fn passphrase_ok(p: &str) -> bool {
    kit::passphrase_ok(p)
}

/// The certificates in a PEM, CER, DER or P12 file as a JSON list; a private key in it is left out.
/// Fails with "password needed" for a P12 file without `password`.
#[wasm_bindgen(js_name = readCertificates)]
pub fn read_certificates(file: &[u8], password: Option<String>) -> Result<String, JsError> {
    json(&formats::certificates(file, password.as_deref()).map_err(err)?)
}

/// A root CA with its key from a P12 or PEM file: `{root_ca, family}`, `family` `ecdsa` or `rsa`.
#[wasm_bindgen(js_name = readRootCa)]
pub fn read_root_ca(file: &[u8], password: Option<String>) -> Result<String, JsError> {
    let (root, key) = formats::root_ca(file, password.as_deref()).map_err(err)?;
    let family = match key {
        ca::KeyType::Rsa4096 => "rsa",
        ca::KeyType::EcdsaP256 | ca::KeyType::EcdsaP384 => "ecdsa",
    };
    json(&serde_json::json!({"root_ca": root, "family": family}))
}

/// A root CA file's private key as PEM.
#[wasm_bindgen(js_name = rootKeyPem)]
pub fn root_key_pem(root_ca: &str) -> Result<String, JsError> {
    formats::key_pem(&parse(root_ca, "root CA")?).map_err(err)
}

/// A root CA file's certificate and key as a P12 file.
#[wasm_bindgen(js_name = rootP12)]
pub fn root_p12(root_ca: &str, password: &str) -> Result<Vec<u8>, JsError> {
    formats::p12(&parse(root_ca, "root CA")?, password).map_err(err)
}

/// The format a kit's JSON must carry.
#[wasm_bindgen(js_name = kitFormat)]
pub fn kit_format() -> String {
    kit::FORMAT.into()
}
