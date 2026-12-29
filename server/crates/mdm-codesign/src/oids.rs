// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Object identifiers used here.

pub const SHA1: &str = "1.3.14.3.2.26";
pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
pub const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

pub const DATA: &str = "1.2.840.113549.1.7.1";
pub const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
/// id-aa-signingCertificateV2 (RFC 5035).
pub const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
/// id-ct-TSTInfo (RFC 3161).
pub const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

/// Authenticode (Microsoft).
pub const SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
pub const SPC_STATEMENT_TYPE: &str = "1.3.6.1.4.1.311.2.1.11";
pub const SPC_SP_OPUS_INFO: &str = "1.3.6.1.4.1.311.2.1.12";
pub const SPC_PE_IMAGE_DATA: &str = "1.3.6.1.4.1.311.2.1.15";
pub const SPC_INDIVIDUAL_SP_KEY_PURPOSE: &str = "1.3.6.1.4.1.311.2.1.21";
pub const SPC_SIPINFO: &str = "1.3.6.1.4.1.311.2.1.30";
/// szOID_RFC3161_counterSign: an RFC 3161 time-stamp token as an unsigned attribute.
pub const RFC3161_COUNTER_SIGN: &str = "1.3.6.1.4.1.311.3.3.1";

/// Another whole signature as an unsigned attribute: how a file signed with SHA-1 for old Windows
/// also carries its SHA-256 signature.
pub const NESTED_SIGNATURE: &str = "1.3.6.1.4.1.311.2.4.1";
pub const SHA256_RSA: &str = "1.2.840.113549.1.1.11";
pub const SHA384_RSA: &str = "1.2.840.113549.1.1.12";
pub const SHA512_RSA: &str = "1.2.840.113549.1.1.13";
pub const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
pub const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";

/// The time-stamp policy the local TSA answers with when none is asked for: a UUID arc
/// (`2.25.<uuid as integer>`, ITU-T X.667), so MyDM needs no registered number.
pub const MYDM_TSA_POLICY: &str = "2.25.145317416829113637812092779339596187457";
