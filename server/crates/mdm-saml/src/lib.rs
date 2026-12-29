// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! SAML 2.0 service provider core for console sign-in and the sign-in broker page
//! (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): a strict XML reader, exclusive
//! canonicalization, XML signature checks, opening encrypted assertions, response and metadata handling and the signed
//! HTTP-Redirect `AuthnRequest`. Pure Rust, no libxml2 or xmlsec; it accepts only the narrow profile
//! MyDM needs (SP-initiated Web Browser SSO, HTTP-POST responses) and refuses everything else.
//!
//! Security path: changes here need the owner's review.

pub mod c14n;
pub mod dsig;
pub mod metadata;
pub mod request;
pub mod response;
#[cfg(any(test, feature = "test-idp"))]
pub mod test_idp;
pub mod xml;
pub mod xmlenc;

pub use dsig::Certificate;
pub use metadata::{parse_idp, sp_metadata, IdpMetadata};
pub use request::{new_id, AuthnRequest, SpKey};
pub use response::{check, check_post, Assertion, Attribute, Expect};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The message isn't well-formed or uses something the strict reader refuses.
    #[error("invalid SAML message: {0}")]
    Invalid(String),
    /// The signature is missing, malformed or doesn't verify.
    #[error("signature: {0}")]
    Signature(String),
    /// A well-formed, signed message that fails a rule (audience, time, request, ...).
    #[error("{0}")]
    Rejected(String),
    /// An encrypted assertion that can't be opened, for whatever reason: always these words, so an
    /// answer never tells which step failed.
    #[error("the encrypted assertion can't be opened with MyDM's keys")]
    Decryption,
    /// The identity provider answered with a failure status.
    #[error("the identity provider refused the sign-in ({0})")]
    Status(String),
    /// Metadata, certificate or key problems on our side.
    #[error("{0}")]
    Config(String),
}
