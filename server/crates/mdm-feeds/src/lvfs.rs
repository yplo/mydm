// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Linux Vendor Firmware Service, where makers publish firmware for fwupd
//! (docs/design/linux-firmware-updates-fwupd.md). Security path: a trusted publisher.
//!
//! Its list is one compressed AppStream file with a `.jcat` file of detached signatures beside
//! it. The list counts only when a PKCS#7 signature in there covers exactly the bytes downloaded
//! and chains to a pinned root ([`roots`]); a checksum alone never does. Everything else (names,
//! versions, file hashes) is then taken from the signed list. An uploaded cabinet is read the same
//! way: its own `.jcat` must sign both its description and its firmware.
//!
//! A layout this reader doesn't know is an error, never an empty list.

use crate::authenticode::{verify_detached, Roots, Verified};
use crate::{FeedError, Result};
use chrono::{DateTime, Utc};
use quick_xml::events::{BytesStart, Event};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Read};

/// Where the list and the files are.
pub const DEFAULT_URL: &str = "https://cdn.fwupd.org/downloads/firmware.xml.zst";
/// The only hosts firmware files come from.
pub const FILE_HOSTS: &[&str] = &["cdn.fwupd.org", "fwupd.org", "www.fwupd.org"];
/// Bounds of the list: as downloaded, unpacked, and the signatures.
pub const MAX_LIST: u64 = 64 << 20;
const MAX_UNPACKED: u64 = 1 << 30;
pub const MAX_JCAT: u64 = 4 << 20;
/// Releases kept per device kind, newest first as the maker lists them.
const RELEASES_PER_COMPONENT: usize = 20;
const MAX_TEXT: usize = 200;
const MAX_NOTES: usize = 8_000;
/// Largest description and largest firmware read from an uploaded cabinet.
const MAX_METAINFO: u64 = 2 << 20;
const MAX_PAYLOAD: u64 = 512 << 20;

/// The LVFS roots built in (`schema/firmware/roots/`, whose README says where they are from). The
/// ML-DSA one there isn't used yet: signatures of that kind can't be checked here.
const LVFS_ROOTS: &[&[u8]] = &[include_bytes!(
    "../../../../schema/firmware/roots/lvfs-ca.cer"
)];

pub fn roots() -> Roots {
    Roots::from_der(LVFS_ROOTS.iter().map(|r| r.to_vec()).collect())
}

fn err(m: impl Into<String>) -> FeedError {
    FeedError::Parse(m.into())
}

// ---- signatures ----

#[derive(Deserialize)]
struct Jcat {
    #[serde(rename = "Items", default)]
    items: Vec<JcatItem>,
}

#[derive(Deserialize)]
struct JcatItem {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "AliasIds", default)]
    aliases: Vec<String>,
    #[serde(rename = "Blobs", default)]
    blobs: Vec<JcatBlob>,
}

#[derive(Deserialize)]
struct JcatBlob {
    #[serde(rename = "Kind", default)]
    kind: u32,
    /// Signs another blob (a checksum) instead of the file; not read here.
    #[serde(rename = "Target", default)]
    target: u32,
    #[serde(rename = "Flags", default)]
    flags: u32,
    #[serde(rename = "Data", default)]
    data: String,
}

const KIND_PKCS7: u32 = 3;
const FLAG_UTF8: u32 = 1;

fn pem_or_der(text: &[u8]) -> Option<Vec<u8>> {
    let Ok(s) = std::str::from_utf8(text) else {
        return Some(text.to_vec());
    };
    if !s.trim_start().starts_with("-----BEGIN") {
        return Some(text.to_vec());
    }
    let b64: String = s
        .lines()
        .map(str::trim)
        .skip_while(|l| !l.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// The signatures in a `.jcat` file.
pub struct Signatures(Vec<JcatItem>);

impl Signatures {
    pub fn parse(gz: &[u8]) -> Result<Signatures> {
        let mut json = Vec::new();
        // The first member only: the LVFS puts a few bytes after it that aren't gzip.
        flate2::read::GzDecoder::new(gz)
            .take(MAX_JCAT * 4)
            .read_to_end(&mut json)
            .map_err(|e| err(format!("signature file: {e}")))?;
        let j: Jcat =
            serde_json::from_slice(&json).map_err(|e| err(format!("signature file: {e}")))?;
        if j.items.is_empty() {
            return Err(err("signature file: nothing signed"));
        }
        Ok(Signatures(j.items))
    }

    /// Check `content`, the file called `name`: one PKCS#7 signature must chain to `roots`.
    pub fn check(
        &self,
        name: &str,
        content: &[u8],
        roots: &Roots,
        now: DateTime<Utc>,
    ) -> Result<Verified> {
        let mut why = format!("{name} isn't signed");
        for i in self
            .0
            .iter()
            .filter(|i| i.id == name || i.aliases.iter().any(|a| a == name))
        {
            for b in i
                .blobs
                .iter()
                .filter(|b| b.kind == KIND_PKCS7 && b.target == 0)
            {
                use base64::Engine;
                let raw = if b.flags & FLAG_UTF8 != 0 {
                    Some(b.data.clone().into_bytes())
                } else {
                    base64::engine::general_purpose::STANDARD
                        .decode(&b.data)
                        .ok()
                };
                let Some(der) = raw.and_then(|r| pem_or_der(&r)) else {
                    why = format!("{name}: the signature can't be read");
                    continue;
                };
                match verify_detached(&der, content, roots, now) {
                    Ok(v) => return Ok(v),
                    Err(e) => why = format!("{name}: {e}"),
                }
            }
        }
        Err(FeedError::Refused(why))
    }
}

// ---- the list ----

/// One firmware file with what the signed list says about it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Release {
    pub component_id: String,
    pub name: String,
    pub vendor: Option<String>,
    pub guids: Vec<String>,
    /// Other parts the PC must have (`<firmware>GUID</firmware>` under `<requires>`).
    pub needs_guids: Vec<String>,
    /// As fwupd shows it on a device, in `version_format`.
    pub version: String,
    pub version_format: String,
    pub protocol: Option<String>,
    pub urgency: Option<String>,
    pub released_at: Option<DateTime<Utc>>,
    pub notes: Option<String>,
    /// CVEs and other issues it fixes.
    pub issues: Vec<String>,
    /// What fwupd asks for before it installs it, in words.
    pub requires: Vec<String>,
    pub url: Option<String>,
    pub sha256: String,
    pub size: u64,
}

impl Release {
    /// Its ID here: the same for the same file, whatever else the list says.
    pub fn id(&self) -> String {
        let clean = |s: &str, n: usize| -> String {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "._+~-".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .take(n)
                .collect()
        };
        format!(
            "{}:{}:{}",
            clean(&self.component_id, 120),
            clean(&self.version, 50),
            &self.sha256[..12.min(self.sha256.len())]
        )
    }
}

/// The releases taken from a list.
#[derive(Debug, Default)]
pub struct List {
    pub releases: Vec<Release>,
    /// Device kinds in the whole list, also those not kept.
    pub components: usize,
    /// The newest release of the whole list: a list whose newest is older than that of the one
    /// held is an old copy.
    pub newest: Option<DateTime<Utc>>,
}

fn attr(e: &BytesStart, name: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.as_ref() == name.as_bytes())
        .and_then(|a| a.unescape_value().ok())
        .map(|v| v.into_owned())
}

fn short(s: &str) -> Option<String> {
    let s: String = s
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect();
    (!s.is_empty()).then_some(s)
}

#[derive(Default)]
struct Component {
    id: String,
    name: String,
    suffix: Option<String>,
    vendor: Option<String>,
    guids: Vec<String>,
    format: Option<String>,
    protocol: Option<String>,
    requires: Vec<String>,
    needs_guids: Vec<String>,
    /// The maker doesn't let the LVFS hand it out.
    withheld: bool,
    releases: Vec<Release>,
}

fn requirement(compare: &str, version: &str, what: &str) -> Option<String> {
    if version.is_empty() {
        return None;
    }
    let how = match compare {
        "ge" => "or newer",
        "gt" => "exceeded",
        "le" => "or older",
        "lt" => "not reached",
        "eq" => "exactly",
        "ne" => "excluded",
        // Patterns (`glob`, `regex`) say nothing to a reader.
        _ => return None,
    };
    short(&format!("{what} {version} {how}"))
}

/// Read a list (`<components>`) or one description (`<component>`); `keep` picks by GUIDs.
pub fn parse(xml: impl Read, keep: impl Fn(&[String]) -> bool) -> Result<List> {
    let mut r = quick_xml::Reader::from_reader(BufReader::new(xml));
    r.config_mut().expand_empty_elements = true;
    read_events(&mut r, keep)
}

fn read_events<B: BufRead>(
    r: &mut quick_xml::Reader<B>,
    keep: impl Fn(&[String]) -> bool,
) -> Result<List> {
    let mut out = List::default();
    let mut buf = Vec::new();
    let mut path: Vec<String> = vec![];
    // Inside an element in another language.
    let mut foreign: Option<usize> = None;
    let mut text = String::new();
    let mut key = String::new();
    let mut rule = (String::new(), String::new());
    let mut c: Option<Component> = None;
    let mut rel: Option<Release> = None;
    let mut notes = String::new();
    let mut root = false;
    loop {
        let ev = r
            .read_event_into(&mut buf)
            .map_err(|e| err(format!("firmware list: {e}")))?;
        match ev {
            Event::Start(e) => {
                let n = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if path.is_empty() {
                    root = n == "components" || n == "component";
                    if !root {
                        return Err(err(format!("firmware list: unexpected <{n}>")));
                    }
                }
                if foreign.is_none() && attr(&e, "xml:lang").is_some() {
                    foreign = Some(path.len());
                }
                text.clear();
                key = attr(&e, "key")
                    .or_else(|| attr(&e, "type"))
                    .unwrap_or_default();
                match n.as_str() {
                    "component" => {
                        out.components += 1;
                        c = Some(Component::default());
                    }
                    "release" if c.is_some() => {
                        notes.clear();
                        rel = Some(Release {
                            version: attr(&e, "version").unwrap_or_default(),
                            urgency: attr(&e, "urgency").and_then(|u| short(&u)),
                            released_at: attr(&e, "timestamp")
                                .and_then(|t| t.parse().ok())
                                .and_then(|t| DateTime::from_timestamp(t, 0)),
                            ..Default::default()
                        });
                    }
                    // Only the checksum of the whole file counts: the one of an `<artifact>`, or
                    // marked `container`. Those of the parts inside are marked `content` or
                    // `device`.
                    "checksum" => {
                        let whole = match attr(&e, "target").as_deref() {
                            Some("container") => true,
                            None => path.last().is_some_and(|p| p == "artifact"),
                            Some(_) => false,
                        };
                        if !whole {
                            key.clear();
                        }
                    }
                    "li" => notes.push_str("- "),
                    "firmware" | "id" if path.last().is_some_and(|p| p == "requires") => {
                        rule = (
                            attr(&e, "compare").unwrap_or_default(),
                            attr(&e, "version").unwrap_or_default(),
                        );
                    }
                    _ => {}
                }
                path.push(n);
                if path.len() > 32 {
                    return Err(err("firmware list: nested too deeply"));
                }
            }
            Event::Text(t) => {
                if text.len() < MAX_NOTES {
                    text.push_str(&t.decode().unwrap_or_default());
                }
            }
            Event::GeneralRef(g) => crate::rpm::push_ref(&mut text, &g),
            Event::End(_) => {
                let n = path.pop().unwrap_or_default();
                let parent = path.last().map(String::as_str).unwrap_or_default();
                let skip = foreign.is_some();
                if foreign == Some(path.len()) {
                    foreign = None;
                }
                let t = text.trim();
                if let (Some(x), false) = (rel.as_mut(), skip) {
                    match n.as_str() {
                        "checksum" if key == "sha256" => x.sha256 = t.to_ascii_lowercase(),
                        "size" if key == "download" => x.size = t.parse().unwrap_or(0),
                        "location" if x.url.is_none() => x.url = Some(t.to_string()),
                        "issue" => {
                            if let Some(i) = short(t).filter(|_| x.issues.len() < 100) {
                                x.issues.push(i);
                            }
                        }
                        "p" | "li" if notes.len() < MAX_NOTES => {
                            let line = t.split_whitespace().collect::<Vec<_>>().join(" ");
                            notes.push_str(&line);
                            notes.push('\n');
                        }
                        _ => {}
                    }
                }
                if let (Some(c), None, false) = (c.as_mut(), rel.as_ref(), skip) {
                    match (parent, n.as_str()) {
                        ("component", "id") => c.id = t.to_string(),
                        ("component", "name") => c.name = short(t).unwrap_or_default(),
                        ("component", "name_variant_suffix") => c.suffix = short(t),
                        ("component", "developer_name") | ("developer", "name") => {
                            c.vendor = short(t)
                        }
                        ("provides", "firmware") => {
                            let g = t.to_ascii_lowercase();
                            if mdm_core::fwupd::is_guid(&g)
                                && c.guids.len() < mdm_core::fwupd::MAX_GUIDS
                            {
                                c.guids.push(g);
                            }
                        }
                        ("requires", "firmware" | "id" | "hardware") => {
                            let g = t.to_ascii_lowercase();
                            let said = match (n.as_str(), t) {
                                ("id", "org.freedesktop.fwupd") => {
                                    requirement(&rule.0, &rule.1, "fwupd")
                                }
                                ("firmware", "") => {
                                    requirement(&rule.0, &rule.1, "Installed version")
                                }
                                ("hardware", _) => Some("Only certain PC models".into()),
                                _ => None,
                            };
                            if n == "firmware"
                                && mdm_core::fwupd::is_guid(&g)
                                && c.needs_guids.len() < 20
                            {
                                c.needs_guids.push(g);
                            }
                            if let Some(q) = said {
                                if c.requires.len() < 20 && !c.requires.contains(&q) {
                                    c.requires.push(q);
                                }
                            }
                        }
                        ("custom", "value") if key == "LVFS::InhibitDownload" => c.withheld = true,
                        // Several: a general one for old releases of fwupd, then the exact one.
                        ("custom", "value") if key == "LVFS::VersionFormat" => c.format = short(t),
                        ("custom", "value") if key == "LVFS::UpdateProtocol" => {
                            c.protocol = short(t)
                        }
                        _ => {}
                    }
                }
                match n.as_str() {
                    "release" => {
                        if let (Some(mut x), Some(c)) = (rel.take(), c.as_mut()) {
                            out.newest = out.newest.max(x.released_at);
                            let n: String = notes.trim().chars().take(MAX_NOTES).collect();
                            x.notes = (!n.is_empty()).then_some(n);
                            if c.releases.len() < RELEASES_PER_COMPONENT {
                                c.releases.push(x);
                            }
                        }
                    }
                    "component" => {
                        if let Some(c) = c
                            .take()
                            .filter(|c| !c.guids.is_empty() && !c.withheld && keep(&c.guids))
                        {
                            finish(c, &mut out.releases);
                        }
                    }
                    _ => {}
                }
                text.clear();
            }
            Event::DocType(_) => return Err(err("firmware list: a DOCTYPE isn't expected")),
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    if !path.is_empty() {
        return Err(err("firmware list: ends early"));
    }
    if !root || out.components == 0 {
        return Err(err("firmware list: no firmware in it"));
    }
    Ok(out)
}

/// The component's own values go into each of its releases.
fn finish(c: Component, out: &mut Vec<Release>) {
    let name = match &c.suffix {
        Some(s) => short(&format!("{} ({s})", c.name)).unwrap_or_default(),
        None => c.name.clone(),
    };
    let name = if name.is_empty() { c.id.clone() } else { name };
    let format = c
        .format
        .unwrap_or_else(|| mdm_core::fwupd::NO_FORMAT.into());
    for mut r in c.releases {
        let hash = r.sha256.is_empty()
            || (r.sha256.len() == 64 && r.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        let version = short(&mdm_core::fwupd::normalize(&r.version, &format));
        let (true, Some(version)) = (hash && !c.id.is_empty(), version) else {
            continue;
        };
        r.version = version;
        r.component_id = c.id.clone();
        r.name = name.clone();
        r.vendor = c.vendor.clone();
        r.guids = c.guids.clone();
        r.needs_guids = c.needs_guids.clone();
        r.version_format = format.clone();
        r.protocol = c.protocol.clone();
        r.requires = c.requires.clone();
        out.push(r);
    }
}

/// Check and read a downloaded list. `name` is the file's name in the signature file.
pub fn read_list(
    zst: &[u8],
    jcat: &[u8],
    name: &str,
    roots: &Roots,
    now: DateTime<Utc>,
    keep: impl Fn(&[String]) -> bool,
) -> Result<List> {
    Signatures::parse(jcat)?.check(name, zst, roots, now)?;
    let d = ruzstd::decoding::StreamingDecoder::new(zst)
        .map_err(|e| err(format!("firmware list: {e}")))?;
    let mut l = parse(d.take(MAX_UNPACKED), keep)?;
    // Without the file's hash there is nothing to check a download against.
    let read = l.releases.len();
    l.releases.retain(|r| !r.sha256.is_empty() && r.size > 0);
    if read > 0 && l.releases.is_empty() {
        // Never "no updates": the list is written differently now.
        return Err(err(
            "firmware list: no entry gives its file's hash and size",
        ));
    }
    // The same file is listed once per requirement of its maker.
    let mut seen = std::collections::HashSet::new();
    l.releases.retain(|r| seen.insert(r.id()));
    Ok(l)
}

/// Where a release's file is: only the LVFS itself, over HTTPS (or the lab host of the list).
pub fn file_url(release: &Release, list_url: &str) -> Option<String> {
    let base = crate::net::parse(list_url)?;
    let u = base.join(release.url.as_deref()?).ok()?;
    let host = u.host_str()?;
    let lab = crate::net::is_lab_url(list_url) && base.host_str() == Some(host);
    let own = base.host_str() == Some(host) && base.scheme() == "https";
    (lab || (u.scheme() == "https" && (own || FILE_HOSTS.contains(&host)))).then(|| u.to_string())
}

/// Read an uploaded cabinet: its description and its firmware must both be signed by the LVFS.
pub fn read_cabinet<F: Read + std::io::Seek>(
    file: F,
    sha256: &str,
    size: u64,
    roots: &Roots,
    now: DateTime<Utc>,
) -> Result<Vec<Release>> {
    let mut cab =
        cab::Cabinet::new(file).map_err(|e| err(format!("not a firmware cabinet: {e}")))?;
    let names: Vec<(String, u64)> = cab
        .folder_entries()
        .flat_map(|f| f.file_entries())
        .map(|f| (f.name().to_string(), f.uncompressed_size() as u64))
        .collect();
    let mut read = |name: &str, max: u64| -> Result<Vec<u8>> {
        let mut b = vec![];
        cab.read_file(name)
            .and_then(|r| r.take(max + 1).read_to_end(&mut b))
            .map_err(|e| err(format!("{name}: {e}")))?;
        if b.len() as u64 > max {
            return Err(FeedError::TooLarge(max));
        }
        Ok(b)
    };
    let one = |end: &str| -> Result<String> {
        let mut m = names
            .iter()
            .filter(|(n, _)| n.to_ascii_lowercase().ends_with(end));
        match (m.next(), m.next()) {
            (Some((n, _)), None) => Ok(n.clone()),
            (None, _) => Err(err(format!("not a firmware cabinet: no *{end} in it"))),
            _ => Err(err(format!(
                "this cabinet holds firmware for several device kinds (*{end})"
            ))),
        }
    };
    let (metainfo, jcat) = (one(".metainfo.xml")?, one(".jcat")?);
    let sigs = Signatures::parse(&read(&jcat, MAX_JCAT)?)?;
    let xml = read(&metainfo, MAX_METAINFO)?;
    sigs.check(&metainfo, &xml, roots, now)?;
    let mut payloads = 0;
    for (n, _) in &names {
        let l = n.to_ascii_lowercase();
        // Older signature files and notes are not firmware.
        if *n == metainfo
            || *n == jcat
            || [".asc", ".p7b", ".p7c", ".txt"]
                .iter()
                .any(|e| l.ends_with(e))
        {
            continue;
        }
        sigs.check(n, &read(n, MAX_PAYLOAD)?, roots, now)?;
        payloads += 1;
    }
    if payloads == 0 {
        return Err(err("not a firmware cabinet: no firmware in it"));
    }
    let mut l = parse(&xml[..], |_| true)?;
    // The newest release is the one in the file; older ones are its history.
    l.releases.truncate(1);
    for r in &mut l.releases {
        r.sha256 = sha256.to_ascii_lowercase();
        r.size = size;
        r.url = None;
    }
    if l.releases.is_empty() {
        return Err(err("the cabinet's description names no device or version"));
    }
    Ok(l.releases)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<components origin="lvfs" version="0.9">
  <component type="firmware">
    <id>com.example.dock.firmware</id>
    <name>Dock &amp; Hub</name>
    <name xml:lang="de">Station</name>
    <name_variant_suffix>USB-C</name_variant_suffix>
    <developer_name>Example</developer_name>
    <description><p>About the device.</p></description>
    <provides><firmware type="flashed">2082B5E0-7a64-478a-b1b2-e3404fab6dad</firmware></provides>
    <requires>
      <id compare="ge" version="1.9.1">org.freedesktop.fwupd</id>
      <firmware compare="regex" version="USB:0x1234">vendor-id</firmware>
      <firmware compare="ge" version="1.0.0"/>
      <firmware>70899466-619D-539a-a2f9-5590f5f8dd4c</firmware>
    </requires>
    <custom><value key="LVFS::VersionFormat">quad</value><value key="LVFS::VersionFormat">triplet</value><value key="LVFS::UpdateProtocol">com.example.dock</value></custom>
    <releases>
      <release version="16908292" timestamp="1700000000" urgency="high">
        <location>aa-dock.cab</location>
        <checksum type="sha1" filename="dock.bin" target="content">00</checksum>
        <checksum type="sha256" filename="dock.bin" target="content">bb</checksum>
        <description><p>Fixes  a
 crash.</p><ul><li>One</li><li>Two</li></ul></description>
        <description xml:lang="de"><p>Behebt</p></description>
        <issues><issue type="cve">CVE-2026-0001</issue></issues>
        <artifacts><artifact type="binary">
          <location>https://fwupd.org/downloads/aa-dock.cab</location>
          <filename>dock.cab</filename>
          <checksum type="sha1">00</checksum>
          <checksum type="sha256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</checksum>
          <size type="installed">900</size><size type="download">1000</size>
          <testing><test_result date="2026-01-01"><vendor_name>Else</vendor_name>
            <custom><value key="FromOEM">x</value></custom></test_result></testing>
        </artifact></artifacts>
      </release>
      <release version="1.2.3" timestamp="1600000000">
        <location>aa-old.cab</location>
        <checksum type="sha256" target="container">cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc</checksum>
        <size type="download">10</size>
      </release>
    </releases>
  </component>
  <component type="firmware">
    <id>com.example.other</id><name>Other</name>
    <provides><firmware type="flashed">11111111-7a64-478a-b1b2-e3404fab6dad</firmware></provides>
    <releases><release version="2" timestamp="1750000000"/></releases>
  </component>
  <component type="firmware">
    <id>com.example.withheld</id><name>Withheld</name>
    <provides><firmware type="flashed">2082b5e0-7a64-478a-b1b2-e3404fab6dad</firmware></provides>
    <custom><value key="LVFS::InhibitDownload"/></custom>
    <releases><release version="2" timestamp="1600000000"/></releases>
  </component>
</components>"#;

    #[test]
    fn reads_what_the_list_says() {
        let l = parse(LIST.as_bytes(), |g| g[0].starts_with("2082")).unwrap();
        assert_eq!(l.components, 3);
        assert_eq!(l.newest.unwrap().timestamp(), 1_750_000_000);
        assert_eq!(l.releases.len(), 2);
        let r = &l.releases[0];
        assert_eq!(r.name, "Dock & Hub (USB-C)");
        assert_eq!(r.version, "1.2.4");
        assert_eq!(r.vendor.as_deref(), Some("Example"));
        assert_eq!(r.sha256, "a".repeat(64));
        assert_eq!(r.size, 1000);
        assert_eq!(r.notes.as_deref(), Some("Fixes a crash.\n- One\n- Two"));
        assert_eq!(r.issues, ["CVE-2026-0001"]);
        assert_eq!(
            r.requires,
            ["fwupd 1.9.1 or newer", "Installed version 1.0.0 or newer"]
        );
        assert_eq!(r.needs_guids, ["70899466-619d-539a-a2f9-5590f5f8dd4c"]);
        assert_eq!(r.version_format, "triplet");
        assert_eq!(r.urgency.as_deref(), Some("high"));
        assert_eq!(r.id(), "com.example.dock.firmware:1.2.4:aaaaaaaaaaaa");
    }

    #[test]
    fn a_changed_layout_is_an_error() {
        for bad in [
            "",
            "<html><body/></html>",
            "<components/>",
            "<components><component>",
        ] {
            assert!(parse(bad.as_bytes(), |_| true).is_err(), "{bad}");
        }
    }

    #[test]
    fn files_come_only_from_the_lvfs() {
        let at = |u: &str| {
            file_url(
                &Release {
                    url: Some(u.into()),
                    ..Default::default()
                },
                DEFAULT_URL,
            )
        };
        assert_eq!(
            at("a.cab").as_deref(),
            Some("https://cdn.fwupd.org/downloads/a.cab")
        );
        assert!(at("https://fwupd.org/downloads/a.cab").is_some());
        assert!(at("http://fwupd.org/downloads/a.cab").is_none());
        assert!(at("https://example.org/a.cab").is_none());
        assert!(at("https://fwupd.org.example.org/a.cab").is_none());
    }
}
