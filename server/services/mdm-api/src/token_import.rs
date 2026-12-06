// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Reading hardware OTP token seeds from a vendor file (contract §35.8;
//! docs/design/identity-sso-and-sign-in-security.md, "Add a hardware HOTP or TOTP token"): PSKC
//! (RFC 6030) with plain seeds, seeds encrypted with a pre-shared AES key, or with a key derived
//! from a password (PBKDF2), and a simple CSV. Pure functions, no database.
//!
//! Devices check codes the way authenticator apps make them (HMAC-SHA1, 6 digits, 30-second
//! steps), so a token that uses anything else is refused with its reason rather than imported
//! and failing at every sign-in. Seeds shorter than 128 bits are refused (RFC 4226 §4).

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use base64::Engine;
use hmac::{Hmac, Mac};
use mdm_core::otp;

/// One token read from a file. `secret` is the seed as base32 (what devices check against).
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSeed {
    pub serial: String,
    /// `totp` or `hotp`.
    pub kind: &'static str,
    pub model: String,
    pub secret: String,
    pub counter: i64,
}

impl std::fmt::Debug for TokenSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSeed")
            .field("serial", &self.serial)
            .field("kind", &self.kind)
            .field("model", &self.model)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

/// A token left out of the import, and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Skipped {
    pub serial: String,
    pub reason: String,
}

/// How encrypted PSKC seeds are opened.
#[derive(Default)]
pub struct Keys<'a> {
    /// A pre-shared key, hex.
    pub preshared_key: Option<&'a str>,
    /// A password for PBKDF2.
    pub password: Option<&'a str>,
}

const MIN_SEED: usize = 16;
const MAX_SEED: usize = 64;

fn check_seed(seed: &[u8]) -> Result<(), String> {
    if seed.len() < MIN_SEED {
        return Err(format!(
            "seed of {} bits; at least 128 bits are needed",
            seed.len() * 8
        ));
    }
    if seed.len() > MAX_SEED {
        return Err("seed longer than 512 bits".into());
    }
    Ok(())
}

fn clean_serial(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("no serial number".into());
    }
    if s.chars().count() > 64 || s.chars().any(|c| c.is_control()) {
        return Err("serial number too long or with control characters".into());
    }
    Ok(s.to_string())
}

/// Read a CSV with a header line. Columns (any order, names case-insensitive): `serial`, the seed
/// as `secret` (base32) or `secret_hex`, and optionally `kind` (`hotp`, the default, or `totp`),
/// `counter`, `digits` (6), `period` (30), `algorithm` (`sha1`) and `model`. Fields may be quoted.
pub fn read_csv(text: &str) -> Result<(Vec<TokenSeed>, Vec<Skipped>), String> {
    let mut lines = text
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty());
    let header = lines.next().ok_or("the file is empty")?;
    let cols: Vec<String> = split_csv(header)
        .into_iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect();
    let at = |n: &str| cols.iter().position(|c| c == n);
    let serial_at = at("serial")
        .or_else(|| at("serial_number"))
        .ok_or("the header has no `serial` column")?;
    let b32_at = at("secret").or_else(|| at("secret_base32"));
    let hex_at = at("secret_hex");
    if b32_at.is_none() && hex_at.is_none() {
        return Err("the header has no `secret` or `secret_hex` column".into());
    }
    let (mut ok, mut skipped) = (vec![], vec![]);
    for line in lines {
        let f = split_csv(line);
        let get = |i: Option<usize>| i.and_then(|i| f.get(i)).map(|s| s.trim()).unwrap_or("");
        let serial = get(Some(serial_at)).to_string();
        let row = || -> Result<TokenSeed, String> {
            let serial = clean_serial(&serial)?;
            let seed = if !get(hex_at).is_empty() {
                hex::decode(get(hex_at).replace([' ', ':'], "")).map_err(|_| "seed isn't hex")?
            } else {
                otp::base32_decode(&get(b32_at).replace([' ', '-'], ""))
                    .ok_or("seed isn't base32")?
            };
            check_seed(&seed)?;
            let kind = match get(at("kind")).to_ascii_lowercase().as_str() {
                "" | "hotp" => "hotp",
                "totp" => "totp",
                k => return Err(format!("unknown kind `{k}`")),
            };
            check_params(
                get(at("digits")),
                get(at("period")),
                get(at("algorithm")),
                kind,
            )?;
            let counter = match get(at("counter")) {
                "" => 0,
                c => c
                    .parse::<i64>()
                    .ok()
                    .filter(|c| *c >= 0)
                    .ok_or("bad counter")?,
            };
            Ok(TokenSeed {
                serial,
                kind,
                model: get(at("model")).chars().take(100).collect(),
                secret: otp::base32_encode(&seed),
                counter,
            })
        };
        match row() {
            Ok(t) => ok.push(t),
            Err(reason) => skipped.push(Skipped { serial, reason }),
        }
    }
    Ok((ok, skipped))
}

fn check_params(digits: &str, period: &str, alg: &str, kind: &str) -> Result<(), String> {
    if !digits.is_empty() && digits != "6" {
        return Err(format!(
            "{digits}-digit codes; devices check 6-digit codes only"
        ));
    }
    if kind == "totp" && !period.is_empty() && period != "30" {
        return Err(format!(
            "{period}-second steps; devices check 30-second steps only"
        ));
    }
    let alg = alg.to_ascii_lowercase().replace(['-', '_'], "");
    if !alg.is_empty() && alg != "sha1" && alg != "hmacsha1" {
        return Err(format!("{alg}; devices check HMAC-SHA1 codes only"));
    }
    Ok(())
}

/// Split one CSV line (double quotes, `""` inside quotes).
fn split_csv(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted) = (vec![], String::new(), false);
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                cur.push('"');
                it.next();
            }
            '"' => quoted = !quoted,
            ',' | ';' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// A child element by local name (PSKC files use several namespace prefixes and versions).
fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn path<'a, 'i>(n: roxmltree::Node<'a, 'i>, names: &[&str]) -> Option<roxmltree::Node<'a, 'i>> {
    names.iter().try_fold(n, |n, name| child(n, name))
}

fn text<'a>(n: Option<roxmltree::Node<'a, '_>>) -> Option<&'a str> {
    n.and_then(|n| n.text()).map(str::trim)
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| "bad base64".to_string())
}

/// The key that opens encrypted values: the pre-shared key, or one derived from the password
/// with the file's PBKDF2 parameters.
fn file_key(doc: roxmltree::Node, keys: &Keys) -> Result<Option<Vec<u8>>, String> {
    let Some(ek) = child(doc, "EncryptionKey") else {
        return Ok(keys
            .preshared_key
            .map(|k| hex::decode(k.trim()).map_err(|_| "the pre-shared key isn't hex"))
            .transpose()?);
    };
    if let Some(dk) = child(ek, "DerivedKey") {
        let method = child(dk, "KeyDerivationMethod").ok_or("DerivedKey without a method")?;
        if !method
            .attribute("Algorithm")
            .unwrap_or("")
            .ends_with("#pbkdf2")
        {
            return Err("only PBKDF2 derived keys are supported".into());
        }
        let p = child(method, "PBKDF2-params").ok_or("PBKDF2 without parameters")?;
        let salt = b64(text(path(p, &["Salt", "Specified"])).ok_or("PBKDF2 without a salt")?)?;
        let rounds: u32 = text(child(p, "IterationCount"))
            .and_then(|s| s.parse().ok())
            .filter(|n| (1..=10_000_000).contains(n))
            .ok_or("bad PBKDF2 iteration count")?;
        let len: usize = text(child(p, "KeyLength"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(16);
        if len != 16 && len != 32 {
            return Err("PBKDF2 key length must be 16 or 32 bytes".into());
        }
        if let Some(prf) = child(p, "PRF").and_then(|n| n.attribute("Algorithm")) {
            if !prf.ends_with("hmac-sha1") {
                return Err("only HMAC-SHA1 as the PBKDF2 function is supported".into());
            }
        }
        let pw = keys
            .password
            .ok_or("the file's seeds are encrypted with a password: give it")?;
        let mut key = vec![0u8; len];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(pw.as_bytes(), &salt, rounds, &mut key);
        return Ok(Some(key));
    }
    // `<KeyName>`: a pre-shared key known by name.
    Ok(Some(
        hex::decode(
            keys.preshared_key
                .ok_or("the file's seeds are encrypted with a pre-shared key: give it")?
                .trim(),
        )
        .map_err(|_| "the pre-shared key isn't hex")?,
    ))
}

/// AES-CBC with the IV in front and PKCS#7 padding (xmlenc aes128-cbc / aes256-cbc).
fn aes_cbc_open(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 32 || !data.len().is_multiple_of(16) {
        return Err("encrypted value of the wrong length".into());
    }
    let (iv, ct) = data.split_at(16);
    let mut prev: GenericArray<u8, aes::cipher::consts::U16> = GenericArray::clone_from_slice(iv);
    let mut out = Vec::with_capacity(ct.len());
    macro_rules! run {
        ($c:ty) => {{
            let c = <$c as KeyInit>::new_from_slice(key).map_err(|_| "wrong key length")?;
            for block in ct.chunks(16) {
                let mut b = GenericArray::clone_from_slice(block);
                c.decrypt_block(&mut b);
                out.extend(b.iter().zip(prev.iter()).map(|(x, y)| x ^ y));
                prev = GenericArray::clone_from_slice(block);
            }
        }};
    }
    match key.len() {
        16 => run!(aes::Aes128),
        32 => run!(aes::Aes256),
        _ => return Err("the key must be 16 or 32 bytes".into()),
    }
    let pad = *out.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > 16 || out[out.len() - pad..].iter().any(|b| *b as usize != pad) {
        return Err("wrong key (the decrypted value has no valid padding)".into());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// The value of a PSKC `<Secret>`, `<Counter>` or `<MACKey>`: plain, or encrypted (and checked
/// against its `ValueMAC` when the file has a MAC key).
fn value(
    n: roxmltree::Node,
    key: Option<&[u8]>,
    mac: Option<&(Vec<u8>, bool)>,
) -> Result<Vec<u8>, String> {
    if let Some(p) = text(child(n, "PlainValue")) {
        return b64(p);
    }
    // `<MACKey>` holds the encryption elements itself; the others wrap them in `<EncryptedValue>`.
    let ev = child(n, "EncryptedValue")
        .or_else(|| child(n, "CipherData").map(|_| n))
        .ok_or("value is neither plain nor encrypted")?;
    let alg = child(ev, "EncryptionMethod")
        .and_then(|m| m.attribute("Algorithm"))
        .unwrap_or("");
    if !(alg.ends_with("#aes128-cbc") || alg.ends_with("#aes256-cbc")) {
        return Err(format!("unsupported encryption {alg}"));
    }
    let data = b64(text(path(ev, &["CipherData", "CipherValue"])).ok_or("no CipherValue")?)?;
    if let (Some((mk, sha256)), Some(vm)) = (mac, text(child(n, "ValueMAC"))) {
        let want = b64(vm)?;
        let ok = if *sha256 {
            let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(mk).map_err(|_| "MAC key")?;
            m.update(&data);
            m.verify_slice(&want).is_ok()
        } else {
            let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(mk).map_err(|_| "MAC key")?;
            m.update(&data);
            m.verify_slice(&want).is_ok()
        };
        if !ok {
            return Err("the value's MAC doesn't match (wrong key or damaged file)".into());
        }
    }
    aes_cbc_open(key.ok_or("encrypted value but no key given")?, &data)
}

/// Read a PSKC file (RFC 6030; also the older draft namespace).
pub fn read_pskc(xml: &str, keys: &Keys) -> Result<(Vec<TokenSeed>, Vec<Skipped>), String> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..Default::default()
        },
    )
    .map_err(|e| format!("not a PSKC file: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "KeyContainer" {
        return Err("not a PSKC file (no KeyContainer)".into());
    }
    let key = file_key(root, keys)?;
    let mac = match child(root, "MACMethod") {
        Some(m) => {
            let sha256 = m
                .attribute("Algorithm")
                .unwrap_or("")
                .ends_with("hmac-sha256");
            let mk = child(m, "MACKey").ok_or("MACMethod without a MACKey")?;
            Some((value(mk, key.as_deref(), None)?, sha256))
        }
        None => None,
    };
    let (mut ok, mut skipped) = (vec![], vec![]);
    for kp in root
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == "KeyPackage")
    {
        let info = child(kp, "DeviceInfo");
        let k = child(kp, "Key");
        let serial = text(info.and_then(|i| child(i, "SerialNo")))
            .or_else(|| k.and_then(|k| k.attribute("Id")))
            .unwrap_or("")
            .to_string();
        let row = || -> Result<TokenSeed, String> {
            let serial = clean_serial(&serial)?;
            let k = k.ok_or("KeyPackage without a Key")?;
            let alg = k
                .attribute("Algorithm")
                .or_else(|| k.attribute("KeyAlgorithm"))
                .unwrap_or("")
                .to_ascii_lowercase();
            let kind = if alg.ends_with("#hotp") || alg.ends_with(":hotp") {
                "hotp"
            } else if alg.ends_with("#totp") || alg.ends_with(":totp") {
                "totp"
            } else {
                return Err(format!("algorithm `{alg}` is neither HOTP nor TOTP"));
            };
            let params = child(k, "AlgorithmParameters");
            let digits = params
                .and_then(|p| child(p, "ResponseFormat"))
                .and_then(|r| r.attribute("Length"))
                .unwrap_or("");
            let suite = text(params.and_then(|p| child(p, "Suite"))).unwrap_or("");
            let data = child(k, "Data").ok_or("Key without Data")?;
            let period = text(data.descendants().find(|n| {
                n.tag_name().name() == "PlainValue"
                    && n.parent()
                        .is_some_and(|p| p.tag_name().name() == "TimeInterval")
            }))
            .unwrap_or("");
            check_params(digits, period, suite, kind)?;
            let seed = value(
                child(data, "Secret").ok_or("Key without a Secret")?,
                key.as_deref(),
                mac.as_ref(),
            )?;
            check_seed(&seed)?;
            let counter = match child(data, "Counter") {
                None => 0,
                Some(c) => {
                    let raw = value(c, key.as_deref(), mac.as_ref());
                    // A plain counter is a decimal number; an encrypted one an 8-byte integer.
                    match (text(child(c, "PlainValue")), raw) {
                        (Some(p), _) => p.parse::<i64>().map_err(|_| "bad counter")?,
                        (None, Ok(b)) if b.len() == 8 => {
                            i64::from_be_bytes(b.try_into().expect("8 bytes"))
                        }
                        _ => return Err("bad counter".into()),
                    }
                }
            };
            if counter < 0 {
                return Err("bad counter".into());
            }
            let model = [
                text(info.and_then(|i| child(i, "Manufacturer"))),
                text(info.and_then(|i| child(i, "Model"))),
            ]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
            Ok(TokenSeed {
                serial,
                kind,
                model: model.chars().take(100).collect(),
                secret: otp::base32_encode(&seed),
                counter,
            })
        };
        match row() {
            Ok(t) => ok.push(t),
            Err(reason) => skipped.push(Skipped { serial, reason }),
        }
    }
    if ok.is_empty() && skipped.is_empty() {
        return Err("the file holds no keys".into());
    }
    Ok((ok, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

    const SEED: &[u8] = b"12345678901234567890";

    fn enc(key: &[u8], plain: &[u8]) -> Vec<u8> {
        let iv = [7u8; 16];
        let mut data = plain.to_vec();
        let pad = 16 - data.len() % 16;
        data.extend(std::iter::repeat_n(pad as u8, pad));
        let c = <aes::Aes128 as KeyInit>::new_from_slice(key).unwrap();
        let mut out = iv.to_vec();
        let mut prev = iv;
        for block in data.chunks(16) {
            let mut b = [0u8; 16];
            for i in 0..16 {
                b[i] = block[i] ^ prev[i];
            }
            let mut g = GenericArray::clone_from_slice(&b);
            c.encrypt_block(&mut g);
            prev.copy_from_slice(&g);
            out.extend_from_slice(&g);
        }
        out
    }

    fn b(x: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(x)
    }

    #[test]
    fn csv_reads_and_refuses_with_reasons() {
        let seed_b32 = otp::base32_encode(SEED);
        let text = format!(
            "Serial;Secret_Hex;Kind;Counter;Model\n\
             A1;{};hotp;5;\"Vendor, Inc\"\n\
             A2;{};totp;;\n\
             A3;00ff;hotp;;\n\
             A4;zz;hotp;;\n\
             ;{};hotp;;\n",
            hex::encode(SEED),
            hex::encode(SEED),
            hex::encode(SEED)
        );
        let (ok, skipped) = read_csv(&text).unwrap();
        assert_eq!(ok.len(), 2, "{skipped:?}");
        assert_eq!(ok[0].serial, "A1");
        assert_eq!(ok[0].counter, 5);
        assert_eq!(ok[0].model, "Vendor, Inc");
        assert_eq!(ok[0].secret, seed_b32);
        assert_eq!(ok[1].kind, "totp");
        assert_eq!(skipped.len(), 3);
        assert!(skipped[0].reason.contains("128 bits"), "{skipped:?}");
        // base32 column and the parameter checks.
        let text = format!("serial,secret,kind,digits,period\nB1,{seed_b32},totp,8,30\nB2,{seed_b32},totp,6,60\nB3,{seed_b32},totp,6,30\n");
        let (ok, skipped) = read_csv(&text).unwrap();
        assert_eq!(ok.len(), 1);
        assert!(skipped[0].reason.contains("6-digit"));
        assert!(skipped[1].reason.contains("30-second"));
        assert!(read_csv("serial\nx\n").is_err());
        // Never in Debug.
        assert!(!format!("{:?}", ok[0]).contains(&seed_b32));
    }

    #[test]
    fn pskc_plain() {
        // RFC 6030 figure 2, with our seed.
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<KeyContainer Version="1.0" Id="exampleID1" xmlns="urn:ietf:params:xml:ns:keyprov:pskc">
  <KeyPackage>
    <DeviceInfo><Manufacturer>Manufacturer</Manufacturer><SerialNo>987654321</SerialNo></DeviceInfo>
    <CryptoModuleInfo><Id>CM_ID_001</Id></CryptoModuleInfo>
    <Key Id="12345678" Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
      <Issuer>Issuer</Issuer>
      <AlgorithmParameters><ResponseFormat Length="6" Encoding="DECIMAL"/></AlgorithmParameters>
      <Data>
        <Secret><PlainValue>{}</PlainValue></Secret>
        <Counter><PlainValue>3</PlainValue></Counter>
      </Data>
    </Key>
  </KeyPackage>
  <KeyPackage>
    <DeviceInfo><SerialNo>8DIGITS</SerialNo></DeviceInfo>
    <Key Id="2" Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
      <AlgorithmParameters><ResponseFormat Length="8" Encoding="DECIMAL"/></AlgorithmParameters>
      <Data><Secret><PlainValue>{}</PlainValue></Secret></Data>
    </Key>
  </KeyPackage>
</KeyContainer>"#,
            b(SEED),
            b(SEED)
        );
        let (ok, skipped) = read_pskc(&xml, &Keys::default()).unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].serial, "987654321");
        assert_eq!(ok[0].counter, 3);
        assert_eq!(ok[0].model, "Manufacturer");
        assert_eq!(ok[0].secret, otp::base32_encode(SEED));
        assert_eq!(skipped[0].serial, "8DIGITS");
        // A DTD is refused (no entity expansion).
        assert!(read_pskc(
            "<!DOCTYPE x [<!ENTITY a \"b\">]><KeyContainer/>",
            &Keys::default()
        )
        .is_err());
    }

    #[test]
    fn pskc_preshared_key_with_mac() {
        let key = hex::decode("12345678901234567890123456789012").unwrap();
        let mac_key = b"1122334455667788990011223344556677889900";
        let enc_mac_key = enc(&key, mac_key);
        let enc_seed = enc(&key, SEED);
        let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(mac_key).unwrap();
        m.update(&enc_seed);
        let value_mac = m.finalize().into_bytes();
        let xml = format!(
            r#"<pskc:KeyContainer xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:pskc="urn:ietf:params:xml:ns:keyprov:pskc" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Version="1.0">
  <pskc:EncryptionKey><ds:KeyName>Pre-shared-key</ds:KeyName></pskc:EncryptionKey>
  <pskc:MACMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1">
    <pskc:MACKey>
      <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
      <xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData>
    </pskc:MACKey>
  </pskc:MACMethod>
  <pskc:KeyPackage>
    <pskc:DeviceInfo><pskc:SerialNo>987654321</pskc:SerialNo><pskc:Model>T1</pskc:Model></pskc:DeviceInfo>
    <pskc:Key Id="12345678" Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:totp">
      <pskc:AlgorithmParameters><pskc:ResponseFormat Length="6" Encoding="DECIMAL"/></pskc:AlgorithmParameters>
      <pskc:Data>
        <pskc:Secret>
          <pskc:EncryptedValue>
            <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
            <xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData>
          </pskc:EncryptedValue>
          <pskc:ValueMAC>{}</pskc:ValueMAC>
        </pskc:Secret>
        <pskc:TimeInterval><pskc:PlainValue>30</pskc:PlainValue></pskc:TimeInterval>
      </pskc:Data>
    </pskc:Key>
  </pskc:KeyPackage>
</pskc:KeyContainer>"#,
            b(&enc_mac_key),
            b(&enc_seed),
            b(&value_mac)
        );
        let right = Keys {
            preshared_key: Some("12345678901234567890123456789012"),
            password: None,
        };
        let (ok, skipped) = read_pskc(&xml, &right).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(ok[0].kind, "totp");
        assert_eq!(ok[0].model, "T1");
        assert_eq!(ok[0].secret, otp::base32_encode(SEED));
        // No key, or the wrong one: refused, never a wrong seed.
        assert!(read_pskc(&xml, &Keys::default()).is_err());
        let wrong = Keys {
            preshared_key: Some("00000000000000000000000000000000"),
            password: None,
        };
        match read_pskc(&xml, &wrong) {
            Err(_) => {}
            Ok((ok, skipped)) => assert!(ok.is_empty() && !skipped.is_empty()),
        }
    }

    #[test]
    fn pskc_password() {
        let salt = b"Ej7/PEpyEpw=";
        let salt = base64::engine::general_purpose::STANDARD
            .decode(salt)
            .unwrap();
        let mut key = [0u8; 16];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(b"qwerty", &salt, 1000, &mut key);
        let xml = format!(
            r#"<KeyContainer xmlns="urn:ietf:params:xml:ns:keyprov:pskc" xmlns:pkcs5="http://www.rsasecurity.com/rsalabs/pkcs/schemas/pkcs-5v2-0#" xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Version="1.0">
  <EncryptionKey>
    <xenc11:DerivedKey>
      <xenc11:KeyDerivationMethod Algorithm="http://www.rsasecurity.com/rsalabs/pkcs/schemas/pkcs-5v2-0#pbkdf2">
        <pkcs5:PBKDF2-params>
          <Salt><Specified>Ej7/PEpyEpw=</Specified></Salt>
          <IterationCount>1000</IterationCount>
          <KeyLength>16</KeyLength>
          <PRF/>
        </pkcs5:PBKDF2-params>
      </xenc11:KeyDerivationMethod>
    </xenc11:DerivedKey>
  </EncryptionKey>
  <KeyPackage>
    <DeviceInfo><SerialNo>PW1</SerialNo></DeviceInfo>
    <Key Id="1" Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:hotp">
      <Data><Secret><EncryptedValue>
        <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
        <xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData>
      </EncryptedValue></Secret></Data>
    </Key>
  </KeyPackage>
</KeyContainer>"#,
            b(&enc(&key, SEED))
        );
        let keys = Keys {
            preshared_key: None,
            password: Some("qwerty"),
        };
        let (ok, _) = read_pskc(&xml, &keys).unwrap();
        assert_eq!(ok[0].secret, otp::base32_encode(SEED));
        assert!(read_pskc(&xml, &Keys::default()).is_err());
    }
}
