// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent single sign-on on managed devices (contract §41;
//! docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices
//! (device-bound)" and "The OS sign-in starts the SSO session"): the setting
//! `desktop.device_sso@1`, the wire types of `/device/v1/sso/*`, what the tray and the agent tell
//! each other, and the certificate request the tray signs with a key that never leaves the
//! person's key store.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const SETTING: &str = "desktop.device_sso@1";
pub const SETTING_NAME: &str = "desktop.device_sso";
/// Device-user certificates live this long; agents renew when [`RENEW_HOURS`] are left.
pub const CERT_DAYS: i64 = 7;
pub const RENEW_HOURS: i64 = 72;
/// A factor the server checked counts for a session started or refreshed within this time.
pub const PROOF_MINUTES: i64 = 10;
/// `amr` of a session: the device vouches for the OS sign-in.
pub const AMR_DEVICE: &str = "device";
/// Internal marker: only the device checked a second factor (it was offline at the sign-in).
/// Never put in a token as such; it becomes `mfa` for apps that accept it.
pub const AMR_DEVICE_MFA: &str = "device_mfa";

/// `desktop.device_sso@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Browsers whose certificate choice is set by policy (`chrome`, `edge`, `chromium`).
    #[serde(default = "all_browsers")]
    pub browsers: Vec<Browser>,
    /// Remove the certificate when the person signs out of the OS (shared PCs).
    #[serde(default)]
    pub remove_at_signout: bool,
    /// The certificate sign-in address, written by the server at publish
    /// (`MDM_SSO_DEVICE_URL`), never taken from the request.
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    Chrome,
    Edge,
    Chromium,
    #[serde(other)]
    Unknown,
}

fn yes() -> bool {
    true
}

fn all_browsers() -> Vec<Browser> {
    vec![Browser::Chrome, Browser::Edge, Browser::Chromium]
}

/// The origin of a certificate sign-in address: HTTPS, a host, no path, user or query. `None`
/// when it isn't one. Only this may reach a browser policy.
pub fn origin(url: &str) -> Option<String> {
    let u = url::Url::parse(url.trim()).ok()?;
    let host = u.host_str()?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !matches!(u.path(), "" | "/")
        || host.contains('*')
    {
        return None;
    }
    Some(u.origin().ascii_serialization())
}

/// One entry of `AutoSelectCertificateForUrls` for that address. The filter is empty: the server
/// names the only certificate authority it accepts in the TLS handshake, so the browser never
/// considers another certificate there, and a new certificate authority needs no new policy.
pub fn auto_select_entry(origin: &str) -> String {
    serde_json::json!({"pattern": origin, "filter": {}}).to_string()
}

/// Where the private key lives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyProtection {
    Tpm,
    #[default]
    #[serde(other)]
    Software,
}

impl KeyProtection {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyProtection::Tpm => "tpm",
            KeyProtection::Software => "software",
        }
    }
}

/// `POST /device/v1/sso/session`: start, keep or refresh the session of one OS session. Sent
/// when the tray appears, on every sync round and after a factor check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRequest {
    /// The local account, named by the agent from the connection or the OS, never by the person.
    pub account: String,
    /// The OS session: opaque to the server, different for every OS sign-in.
    pub os_session: String,
    /// Seconds since the OS sign-in (the device's clock may be wrong, so never a time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_in_secs_ago: Option<u64>,
    /// Seconds since the device itself checked a second factor the server didn't see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_factor_secs_ago: Option<u64>,
    /// The person chose **Sign in to work apps** after signing out of them in the tray.
    #[serde(default)]
    pub again: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Active,
    /// Not on for this device or this server.
    Off,
    /// The account belongs to no device user on this device.
    NotLinked,
    /// The device or the person may not (non-compliant, disabled).
    NotAllowed,
    /// The person signed out of work apps in this OS session.
    SignedOut,
    /// An admin ended it; the next OS sign-in starts a new one.
    Ended,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionResponse {
    pub state: SessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// Who the person is for work apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The person's account page with their apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_url: Option<String>,
    #[serde(default)]
    pub amr: Vec<String>,
    /// SHA-256 of the device-user certificates still valid for this account here; the tray
    /// removes any other one it holds.
    #[serde(default)]
    pub certificates: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Why a session ends (`POST /device/v1/sso/session/end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The OS session is gone (sign-out, restart).
    OsSignout,
    /// Another user is at the screen; the session starts again when this one returns.
    Switched,
    /// **Sign out of work apps** in the tray.
    Tray,
    #[serde(other)]
    Unknown,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::OsSignout | EndReason::Unknown => "os_signout",
            EndReason::Switched => "switched",
            EndReason::Tray => "tray",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnd {
    pub account: String,
    pub os_session: String,
    pub reason: EndReason,
    /// Revoke the account's certificates too (always for `tray`).
    #[serde(default)]
    pub revoke_certificates: bool,
}

/// `POST /device/v1/sso/certificate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateRequest {
    pub account: String,
    pub os_session: String,
    /// PKCS#10 (PEM or base64 DER); only its key is used.
    pub csr: String,
    #[serde(default)]
    pub key_protection: KeyProtection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateResponse {
    /// The certificate, then its issuer (PEM).
    pub chain: Vec<String>,
    pub sha256: String,
    pub not_after: DateTime<Utc>,
}

/// `POST /device/v1/sso/challenge`: a challenge for a security key at the OS sign-in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub id: Uuid,
    /// 32 bytes, base64url: the CTAP `clientDataHash` the key signs.
    pub challenge: String,
}

/// `POST /device/v1/sso/factor`: what the person just used at the OS sign-in, for the server to
/// check itself: a code, or a security key's signature over its challenge.
#[derive(Clone, Serialize, Deserialize)]
pub struct FactorProof {
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyProof>,
}

impl std::fmt::Debug for FactorProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactorProof")
            .field("account", &self.account)
            .field("kind", &if self.key.is_some() { "key" } else { "code" })
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyProof {
    pub challenge_id: Uuid,
    /// base64url
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FactorResult {
    pub accepted: bool,
}

/// What the tray learns from the agent (`sso_status`, `sso_signin`, `sso_signout`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TrayStatus {
    pub state: SessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_url: Option<String>,
    /// Certificates the server still accepts for this account; the tray removes others it made,
    /// and asks for a new one when it holds none of these or it ends soon. `None`: the agent
    /// doesn't know (offline), so the tray changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<Vec<String>>,
}

// --- the certificate request -----------------------------------------------------------------

/// The subject people see when a browser shows the certificate; also how the tray finds its own.
pub const CSR_SUBJECT: &str = "MyDM work apps";

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

fn der_uint(b: &[u8]) -> Vec<u8> {
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
    let mut v = b[first..].to_vec();
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    der(0x02, &v)
}

/// A PKCS#10 request for a P-256 key held elsewhere (a TPM, a key store): `public` is X ‖ Y
/// (64 bytes), `sign` signs a SHA-256 digest and gives r ‖ s (64 bytes).
pub fn csr_p256<E>(
    public: &[u8; 64],
    sign: impl FnOnce(&[u8; 32]) -> Result<[u8; 64], E>,
) -> Result<Vec<u8>, E> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let seq = |parts: &[Vec<u8>]| der(0x30, &parts.concat());
    let name = seq(&[der(
        0x31,
        &seq(&[der(0x06, OID_CN), der(0x0c, CSR_SUBJECT.as_bytes())]),
    )]);
    let mut point = vec![0u8, 0x04];
    point.extend(public);
    let spki = seq(&[
        seq(&[der(0x06, OID_EC), der(0x06, OID_P256)]),
        der(0x03, &point),
    ]);
    let info = seq(&[der(0x02, &[0]), name, spki, der(0xa0, &[])]);
    let digest: [u8; 32] = Sha256::digest(&info).into();
    let rs = sign(&digest)?;
    let mut sig = vec![0u8];
    sig.extend(seq(&[der_uint(&rs[..32]), der_uint(&rs[32..])]));
    Ok(seq(&[
        info,
        seq(&[der(0x06, OID_ECDSA_SHA256)]),
        der(0x03, &sig),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_origins_reach_a_browser_policy() {
        assert_eq!(
            origin("https://sso-device.example.org/").as_deref(),
            Some("https://sso-device.example.org")
        );
        assert_eq!(
            origin("https://mdm.lan:8444").as_deref(),
            Some("https://mdm.lan:8444")
        );
        for bad in [
            "",
            "http://mdm.lan",
            "https://mdm.lan/path",
            "https://u:p@mdm.lan",
            "https://mdm.lan/?q",
            "https://*.lan",
            "*",
        ] {
            assert_eq!(origin(bad), None, "{bad}");
        }
        assert_eq!(
            auto_select_entry("https://mdm.lan:8444"),
            r#"{"filter":{},"pattern":"https://mdm.lan:8444"}"#
        );
    }

    #[test]
    fn unknown_values_are_tolerated() {
        let s: Setting =
            serde_json::from_str(r#"{"browsers":["chrome","netscape"],"new":1}"#).unwrap();
        assert!(s.enabled);
        assert_eq!(s.browsers, vec![Browser::Chrome, Browser::Unknown]);
        let r: SessionResponse = serde_json::from_str(r#"{"state":"later"}"#).unwrap();
        assert_eq!(r.state, SessionState::Unknown);
    }

    #[test]
    fn csr_is_self_signed_by_the_key() {
        use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature};
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pt = key.verifying_key().to_encoded_point(false);
        let public: [u8; 64] = pt.as_bytes()[1..].try_into().unwrap();
        let mut seen = None;
        let csr = csr_p256(&public, |d| {
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            let s: Signature = key.sign_prehash(d).unwrap();
            key.verifying_key().verify_prehash(d, &s).unwrap();
            seen = Some(*d);
            Ok::<_, ()>(s.to_bytes().into())
        })
        .unwrap();
        // The outer length covers the whole request, so it is one well-formed SEQUENCE.
        assert_eq!(csr[0], 0x30);
        assert!(seen.is_some());
        let (hdr, len) = if csr[1] == 0x82 {
            (4, (csr[2] as usize) << 8 | csr[3] as usize)
        } else if csr[1] == 0x81 {
            (3, csr[2] as usize)
        } else {
            (2, csr[1] as usize)
        };
        assert_eq!(csr.len(), hdr + len);
    }
}
