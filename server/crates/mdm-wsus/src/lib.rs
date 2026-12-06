// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Microsoft's offline update catalog, `wsusscn2.cab`, read in Rust on the Linux server (PLAN.md,
//! "Windows updates from the WSUS catalog"; README phase 7 spike; AGENTS.md: no Windows tools on
//! the server).
//!
//! Layout: the outer cabinet holds `index.xml`, `package.cab` and `package2.cab` …
//! `packageN.cab`. `package.cab` holds `package.xml`: every update with its identity, revision,
//! categories (classification, product), prerequisites, supersedence, bundle relations and payload
//! file digests, then the `FileLocations` (digest → download URL). Each update's details live in
//! the numbered cabinets under its catalog `RevisionId`: `c/<rev>` (core: applicability rules),
//! `x/<rev>` (extended: `KBArticleID`, `MsrcSeverity`, `ReleaseVersion`) and `l/<lang>/<rev>`
//! (title, description). `index.xml` says which cabinet holds which revision range.

use quick_xml::events::Event;
use quick_xml::Reader;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Seek};

pub mod cabx;
pub mod import;
pub mod wusp;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cabinet: {0}")]
    Cab(#[from] std::io::Error),
    #[error("xml: {0}")]
    Xml(String),
    #[error("{0} is missing from the catalog")]
    Missing(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Update {
    pub update_id: String,
    pub revision_number: u32,
    /// The catalog's own revision id: names the update's files in the numbered cabinets.
    pub revision_id: u64,
    pub is_bundle: bool,
    pub is_leaf: bool,
    pub deployment_action: Option<String>,
    pub creation_date: Option<String>,
    pub classification: Option<String>,
    pub products: Vec<String>,
    pub prerequisites: Vec<String>,
    /// Revision ids of the updates that supersede this one.
    pub superseded_by: Vec<u64>,
    /// Revision ids of the bundles that contain this one.
    pub bundled_by: Vec<u64>,
    /// Payload file digests (base64 SHA-1, as in `FileLocations`).
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Details {
    pub title: Option<String>,
    pub kb: Option<String>,
    pub msrc_severity: Option<String>,
    pub release_version: Option<String>,
    pub product_name: Option<String>,
}

#[derive(Debug, Default)]
pub struct Package {
    pub creation_date: Option<String>,
    pub package_version: Option<String>,
    pub updates: Vec<Update>,
    /// Payload digest → download URL.
    pub file_locations: BTreeMap<String, String>,
}

/// Well-known classification ids.
pub const SECURITY_UPDATES: &str = "0fa1201d-4330-4fa8-8ae9-b877473b6441";
pub const CRITICAL_UPDATES: &str = "e6cf1350-c01b-414d-a61f-263d14d133b4";
pub const UPDATE_ROLLUPS: &str = "28bc880e-0592-4cbf-8f95-c79b17911d5f";

fn attrs(e: &quick_xml::events::BytesStart) -> BTreeMap<String, String> {
    e.attributes()
        .flatten()
        .filter_map(|a| {
            Some((
                String::from_utf8_lossy(a.key.local_name().as_ref()).into_owned(),
                a.unescape_value().ok()?.into_owned(),
            ))
        })
        .collect()
}

/// Parse `package.xml`.
pub fn parse_package(xml: &[u8]) -> Result<Package, Error> {
    let mut r = Reader::from_reader(xml);
    r.config_mut().trim_text(true);
    let mut buf = vec![];
    let mut pkg = Package::default();
    let mut cur: Option<Update> = None;
    // Which list a <Revision>/<UpdateId> inside an update belongs to.
    let mut section = String::new();
    loop {
        let ev = r
            .read_event_into(&mut buf)
            .map_err(|e| Error::Xml(e.to_string()))?;
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let a = attrs(e);
                match name.as_str() {
                    "OfflineSyncPackage" => {
                        pkg.creation_date = a.get("CreationDate").cloned();
                        pkg.package_version = a.get("PackageVersion").cloned();
                    }
                    "Update" => {
                        let u = Update {
                            update_id: a.get("UpdateId").cloned().unwrap_or_default(),
                            revision_number: a
                                .get("RevisionNumber")
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0),
                            revision_id: a
                                .get("RevisionId")
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0),
                            is_bundle: a.get("IsBundle").is_some_and(|v| v == "true"),
                            is_leaf: a.get("IsLeaf").is_some_and(|v| v == "true"),
                            deployment_action: a.get("DeploymentAction").cloned(),
                            creation_date: a.get("CreationDate").cloned(),
                            ..Default::default()
                        };
                        if matches!(ev, Event::Empty(_)) {
                            pkg.updates.push(u);
                        } else {
                            cur = Some(u);
                        }
                    }
                    "Prerequisites" | "SupersededBy" | "BundledBy" | "PayloadFiles"
                    | "Categories" => {
                        section = name;
                    }
                    "Category" => {
                        if let Some(u) = cur.as_mut() {
                            let id = a.get("Id").cloned().unwrap_or_default();
                            match a.get("Type").map(String::as_str) {
                                Some("UpdateClassification") => u.classification = Some(id),
                                Some("Product") => u.products.push(id),
                                _ => {}
                            }
                        }
                    }
                    "UpdateId" if section == "Prerequisites" => {
                        if let (Some(u), Some(id)) = (cur.as_mut(), a.get("Id")) {
                            u.prerequisites.push(id.clone());
                        }
                    }
                    "Revision" => {
                        if let (Some(u), Some(id)) = (
                            cur.as_mut(),
                            a.get("Id").and_then(|v| v.parse::<u64>().ok()),
                        ) {
                            match section.as_str() {
                                "SupersededBy" => u.superseded_by.push(id),
                                "BundledBy" => u.bundled_by.push(id),
                                _ => {}
                            }
                        }
                    }
                    "File" if section == "PayloadFiles" => {
                        if let (Some(u), Some(id)) = (cur.as_mut(), a.get("Id")) {
                            u.files.push(id.clone());
                        }
                    }
                    "FileLocation" => {
                        if let (Some(id), Some(url)) = (a.get("Id"), a.get("Url")) {
                            pkg.file_locations.insert(id.clone(), url.clone());
                        }
                    }
                    _ => {}
                }
            }
            Event::End(ref e) => {
                let name = e.local_name();
                if name.as_ref() == b"Update" {
                    if let Some(u) = cur.take() {
                        pkg.updates.push(u);
                    }
                    section.clear();
                } else if [
                    b"Prerequisites".as_ref(),
                    b"SupersededBy",
                    b"BundledBy",
                    b"PayloadFiles",
                    b"Categories",
                ]
                .contains(&name.as_ref())
                {
                    section.clear();
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(pkg)
}

/// The text of the first element named `tag` in a small XML document.
fn first_text(xml: &[u8], tag: &[u8]) -> Option<String> {
    let mut r = Reader::from_reader(xml);
    let mut buf = vec![];
    let mut inside = false;
    loop {
        match r.read_event_into(&mut buf).ok()? {
            Event::Start(e) if e.local_name().as_ref() == tag => inside = true,
            Event::Text(t) if inside => return t.decode().ok().map(|s| s.into_owned()),
            Event::Eof => return None,
            _ => {}
        }
        buf.clear();
    }
}

fn first_attr(xml: &[u8], tag: &[u8], attr: &str) -> Option<String> {
    let mut r = Reader::from_reader(xml);
    let mut buf = vec![];
    loop {
        match r.read_event_into(&mut buf).ok()? {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == tag => {
                return attrs(&e).remove(attr);
            }
            Event::Eof => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Details from an update's `x/<rev>` (extended) and `l/<lang>/<rev>` (localized) files.
pub fn parse_details(extended: Option<&[u8]>, localized: Option<&[u8]>) -> Details {
    Details {
        title: localized.and_then(|l| first_text(l, b"Title")),
        kb: extended.and_then(|x| first_text(x, b"KBArticleID")),
        msrc_severity: extended.and_then(|x| first_attr(x, b"ExtendedProperties", "MsrcSeverity")),
        release_version: extended
            .and_then(|x| first_attr(x, b"ExtendedProperties", "ReleaseVersion")),
        product_name: extended.and_then(|x| first_attr(x, b"ExtendedProperties", "ProductName")),
    }
}

/// `index.xml`: (cabinet name, first revision id it holds), in order.
pub fn parse_index(xml: &[u8]) -> Result<Vec<(String, Option<u64>)>, Error> {
    let mut r = Reader::from_reader(xml);
    let mut buf = vec![];
    let mut out = vec![];
    loop {
        match r
            .read_event_into(&mut buf)
            .map_err(|e| Error::Xml(e.to_string()))?
        {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == b"CAB" => {
                let a = attrs(&e);
                if let Some(n) = a.get("NAME") {
                    out.push((n.clone(), a.get("RANGESTART").and_then(|v| v.parse().ok())));
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// The cabinet that holds `revision_id`: the last one whose range starts at or below it.
pub fn cab_for(index: &[(String, Option<u64>)], revision_id: u64) -> Option<&str> {
    index
        .iter()
        .filter_map(|(n, s)| s.map(|s| (n.as_str(), s)))
        .filter(|(_, s)| *s <= revision_id)
        .max_by_key(|(_, s)| *s)
        .map(|(n, _)| n)
}

/// An opened `wsusscn2.cab`. Every read is one front-to-back pass over the outer cabinet
/// ([`cabx::extract`]), so open it from a file that can be read again.
pub struct Catalog<R: Read + Seek> {
    outer: R,
    pub index: Vec<(String, Option<u64>)>,
}

impl<R: Read + Seek> Catalog<R> {
    pub fn open(mut reader: R) -> Result<Self, Error> {
        let got = cabx::extract(&mut reader, |n| n == "index.xml")?;
        let index = parse_index(
            got.get("index.xml")
                .ok_or_else(|| Error::Missing("index.xml".into()))?,
        )?;
        Ok(Catalog {
            outer: reader,
            index,
        })
    }

    fn outer_files(&mut self, names: &[String]) -> Result<BTreeMap<String, Vec<u8>>, Error> {
        self.outer.seek(std::io::SeekFrom::Start(0))?;
        Ok(cabx::extract(&mut self.outer, |n| {
            names.iter().any(|w| w == n)
        })?)
    }

    /// Every update in the catalog (`package.xml`).
    pub fn package(&mut self) -> Result<Package, Error> {
        let mut got = self.outer_files(&["package.cab".to_string()])?;
        let inner = got
            .remove("package.cab")
            .ok_or_else(|| Error::Missing("package.cab".into()))?;
        let mut files = cabx::extract(std::io::Cursor::new(inner), |n| n == "package.xml")?;
        let xml = files
            .remove("package.xml")
            .ok_or_else(|| Error::Missing("package.xml".into()))?;
        parse_package(&xml)
    }

    /// Title, KB and severity for several revisions (one pass over the outer cabinet, each
    /// numbered cabinet read once).
    pub fn details(
        &mut self,
        revisions: &[u64],
        lang: &str,
    ) -> Result<BTreeMap<u64, Details>, Error> {
        let mut by_cab: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for r in revisions {
            if let Some(c) = cab_for(&self.index, *r) {
                by_cab.entry(c.to_string()).or_default().push(*r);
            }
        }
        let names: Vec<String> = by_cab.keys().cloned().collect();
        let mut cabs = self.outer_files(&names)?;
        let mut out = BTreeMap::new();
        for (c, revs) in by_cab {
            let Some(bytes) = cabs.remove(&c) else {
                continue;
            };
            let wanted: std::collections::BTreeSet<String> = revs
                .iter()
                .flat_map(|r| [format!("x\\{r}"), format!("l\\{lang}\\{r}")])
                .collect();
            let files = cabx::extract(std::io::Cursor::new(bytes), |n| wanted.contains(n))?;
            for r in revs {
                out.insert(
                    r,
                    parse_details(
                        files.get(&format!("x\\{r}")).map(Vec::as_slice),
                        files.get(&format!("l\\{lang}\\{r}")).map(Vec::as_slice),
                    ),
                );
            }
        }
        Ok(out)
    }
}

impl<R: Read + Seek> Catalog<R> {
    /// The raw metadata fragments of several revisions, as a WSUS server hands them to Windows
    /// Update: `(core, extended, localized)` per revision, each `None` when the catalog has none.
    /// For the built-in WSUS endpoint (README phase 14), which serves them unchanged.
    pub fn fragments(
        &mut self,
        revisions: &[u64],
        lang: &str,
    ) -> Result<BTreeMap<u64, Fragments>, Error> {
        let mut by_cab: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for r in revisions {
            if let Some(c) = cab_for(&self.index, *r) {
                by_cab.entry(c.to_string()).or_default().push(*r);
            }
        }
        let names: Vec<String> = by_cab.keys().cloned().collect();
        let mut cabs = self.outer_files(&names)?;
        let mut out = BTreeMap::new();
        for (c, revs) in by_cab {
            let Some(bytes) = cabs.remove(&c) else {
                continue;
            };
            let wanted: std::collections::BTreeSet<String> = revs
                .iter()
                .flat_map(|r| {
                    [
                        format!("c\\{r}"),
                        format!("x\\{r}"),
                        format!("l\\{lang}\\{r}"),
                    ]
                })
                .collect();
            let mut files = cabx::extract(std::io::Cursor::new(bytes), |n| wanted.contains(n))?;
            for r in revs {
                out.insert(
                    r,
                    Fragments {
                        core: files.remove(&format!("c\\{r}")),
                        extended: files.remove(&format!("x\\{r}")),
                        localized: files.remove(&format!("l\\{lang}\\{r}")),
                    },
                );
            }
        }
        Ok(out)
    }
}

/// One revision's metadata fragments, bytes as stored in the catalog.
#[derive(Debug, Clone, Default)]
pub struct Fragments {
    pub core: Option<Vec<u8>>,
    pub extended: Option<Vec<u8>>,
    pub localized: Option<Vec<u8>>,
}

impl Package {
    pub fn by_revision(&self) -> BTreeMap<u64, &Update> {
        self.updates.iter().map(|u| (u.revision_id, u)).collect()
    }

    /// Updates nothing in the catalog supersedes.
    pub fn current(&self) -> impl Iterator<Item = &Update> {
        let present = self.by_revision();
        self.updates
            .iter()
            .filter(move |u| !u.superseded_by.iter().any(|s| present.contains_key(s)))
    }

    /// An update's payload files (its own and its bundled children's): catalog digest (base64
    /// SHA-1) and download URL. Staging downloads each and checks it with [`digest_matches`].
    pub fn payload(&self, u: &Update) -> Vec<(String, String)> {
        let mut digests: Vec<&String> = u.files.iter().collect();
        for child in self
            .updates
            .iter()
            .filter(|c| c.bundled_by.contains(&u.revision_id))
        {
            digests.extend(child.files.iter());
        }
        let mut out: Vec<(String, String)> = digests
            .into_iter()
            .filter_map(|d| {
                self.file_locations
                    .get(d)
                    .map(|url| (d.clone(), url.clone()))
            })
            .collect();
        out.sort_by(|a, b| a.1.cmp(&b.1));
        out.dedup();
        out
    }

    /// Download URLs of an update's payload (its own and its bundled children's).
    pub fn urls(&self, u: &Update) -> Vec<&str> {
        let mut out: Vec<&str> = u
            .files
            .iter()
            .filter_map(|f| self.file_locations.get(f).map(String::as_str))
            .collect();
        for child in self
            .updates
            .iter()
            .filter(|c| c.bundled_by.contains(&u.revision_id))
        {
            out.extend(
                child
                    .files
                    .iter()
                    .filter_map(|f| self.file_locations.get(f).map(String::as_str)),
            );
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Whether downloaded bytes match a catalog file digest (base64 SHA-1, the `File Id`).
pub fn digest_matches(bytes: &[u8], digest_b64: &str) -> bool {
    use base64::Engine;
    use sha1::Digest;
    base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(bytes)) == digest_b64
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKG: &str = r#"<?xml version="1.0" encoding="utf-8"?><OfflineSyncPackage CreationDate="2026-11-10T07:08:37Z" PackageVersion="1.1" xmlns="http://schemas.microsoft.com/msus/2004/02/OfflineSync"><Updates>
      <Update UpdateId="aaa" RevisionNumber="201" RevisionId="10" IsLeaf="true" IsBundle="true"><Categories><Category Type="UpdateClassification" Id="0fa1201d-4330-4fa8-8ae9-b877473b6441" /><Category Type="Product" Id="win11" /></Categories><SupersededBy><Revision Id="20" /></SupersededBy></Update>
      <Update UpdateId="bbb" RevisionNumber="100" RevisionId="11" IsLeaf="true" DeploymentAction="Bundle"><PayloadFiles><File Id="digest1" /></PayloadFiles><BundledBy><Revision Id="10" /></BundledBy><Prerequisites><UpdateId Id="ppp" /></Prerequisites></Update>
      <Update UpdateId="ccc" RevisionNumber="100" RevisionId="20" IsBundle="true"><Categories><Category Type="Product" Id="win11" /></Categories></Update>
    </Updates><FileLocations><FileLocation Id="digest1" Url="http://download.windowsupdate.com/x.msu" /></FileLocations></OfflineSyncPackage>"#;

    #[test]
    fn package_xml() {
        let p = parse_package(PKG.as_bytes()).unwrap();
        assert_eq!(p.updates.len(), 3);
        assert_eq!(p.creation_date.as_deref(), Some("2026-11-10T07:08:37Z"));
        let a = &p.updates[0];
        assert_eq!(a.classification.as_deref(), Some(SECURITY_UPDATES));
        assert_eq!(a.products, vec!["win11"]);
        assert_eq!(a.superseded_by, vec![20]);
        assert_eq!(p.updates[1].bundled_by, vec![10]);
        assert_eq!(p.updates[1].prerequisites, vec!["ppp"]);
        assert_eq!(p.urls(a), vec!["http://download.windowsupdate.com/x.msu"]);
        assert_eq!(
            p.payload(a),
            vec![(
                "digest1".to_string(),
                "http://download.windowsupdate.com/x.msu".to_string()
            )]
        );
        // SHA-1 of "abc", base64.
        assert!(digest_matches(b"abc", "qZk+NkcGgWq6PiVxeFDCbJzQ2J0="));
        assert!(!digest_matches(b"abd", "qZk+NkcGgWq6PiVxeFDCbJzQ2J0="));
        let cur: Vec<u64> = p.current().map(|u| u.revision_id).collect();
        assert_eq!(cur, vec![11, 20], "10 is superseded by 20");
    }

    #[test]
    fn details_and_index() {
        let x = br#"<ExtendedProperties ProductName="Client.OS" ReleaseVersion="10.0.22631.5189" MsrcSeverity="Critical"><KBArticleID>5055528</KBArticleID></ExtendedProperties>"#;
        let l = br#"<LocalizedProperties><Language>en</Language><Title>2025-04 Cumulative Update (KB5055528)</Title></LocalizedProperties>"#;
        let d = parse_details(Some(x), Some(l));
        assert_eq!(d.kb.as_deref(), Some("5055528"));
        assert_eq!(d.msrc_severity.as_deref(), Some("Critical"));
        assert_eq!(
            d.title.as_deref(),
            Some("2025-04 Cumulative Update (KB5055528)")
        );
        let idx = parse_index(br#"<INDEX VERSION="1"><CABLIST XOR="0"><CAB NAME="package.cab" /><CAB NAME="package2.cab" RANGESTART="0" FILESDIR="1" /><CAB NAME="package3.cab" RANGESTART="607" /></CABLIST></INDEX>"#).unwrap();
        assert_eq!(cab_for(&idx, 1), Some("package2.cab"));
        assert_eq!(cab_for(&idx, 607), Some("package3.cab"));
        assert_eq!(cab_for(&idx, 99999), Some("package3.cab"));
    }
}
