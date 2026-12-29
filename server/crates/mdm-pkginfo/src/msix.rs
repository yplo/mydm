// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MSIX and APPX packages and bundles (docs/design/msix-apps.md, "What the server checks"). The
//! manifest is believed only when the package's own signature covers it: signature, block map,
//! manifest, in that order, and the signer must be the publisher the manifest names. Windows
//! checks the rest when it installs: whether it trusts the certificate, and every other file.

use crate::Error;
use base64::Engine;
use mdm_core::msix_app::{self, Kind, Need};
use roxmltree::{Document, Node, ParsingOptions};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use zip::{CompressionMethod, ZipArchive};

pub const MANIFEST: &str = "AppxManifest.xml";
pub const BUNDLE_MANIFEST: &str = "AppxMetadata/AppxBundleManifest.xml";
pub const BLOCK_MAP: &str = "AppxBlockMap.xml";
pub const SIGNATURE: &str = "AppxSignature.p7x";
/// The files of a package are cut into blocks of this size, each with its hash.
const BLOCK: usize = 64 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_MANIFEST: u64 = 4 << 20;
/// Enough for a package of some 10 GB.
const MAX_BLOCK_MAP: u64 = 16 << 20;
const MAX_SIGNATURE: u64 = 1 << 20;
const MAX_NODES: u32 = 1_000_000;

/// What an MSIX package or bundle says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Msix {
    pub kind: Kind,
    /// The identity's name, e.g. `Contoso.Terminal`.
    pub name: String,
    /// The identity's publisher: the signing certificate's subject.
    pub publisher: String,
    pub package_family_name: String,
    pub version: String,
    pub display_name: Option<String>,
    pub publisher_display_name: Option<String>,
    /// As `mdm.architectures`; empty: every processor.
    pub architectures: Vec<String>,
    pub min_windows: Option<String>,
    pub needs: Vec<Need>,
    /// The common name of the certificate it is signed with.
    pub signer: String,
}

impl Msix {
    /// The part of a `windows.msix_app@1` value the package decides.
    pub fn spec(&self, name: &str) -> msix_app::Spec {
        msix_app::Spec {
            name: name.to_string(),
            publisher: self.publisher_display_name.clone(),
            version: self.version.clone(),
            action: Some("install".into()),
            kind: self.kind,
            package_family_name: self.package_family_name.clone(),
            min_windows: self.min_windows.clone(),
            needs: self.needs.clone(),
            uninstall_on_removal: false,
        }
    }
}

fn bad(m: impl Into<String>) -> Error {
    Error::Damaged("MSIX package", m.into())
}

fn no(m: impl Into<String>) -> Error {
    Error::Refused(m.into())
}

/// Whether a zip file is an MSIX package or bundle.
pub(crate) fn is_msix<R: Read + Seek>(r: R) -> bool {
    ZipArchive::new(r).is_ok_and(|z| {
        z.index_for_name(MANIFEST).is_some() || z.index_for_name(BUNDLE_MANIFEST).is_some()
    })
}

/// Read and check a package or bundle.
pub fn read<R: Read + Seek>(r: R) -> Result<Msix, Error> {
    let mut z = open(r)?;
    let bundle = z.index_for_name(BUNDLE_MANIFEST).is_some();
    if bundle && z.index_for_name(MANIFEST).is_some() {
        return Err(bad("it is a package and a bundle at once"));
    }
    let file = if bundle { BUNDLE_MANIFEST } else { MANIFEST };
    let manifest = part(&mut z, file, MAX_MANIFEST)?;
    if z.index_for_name(SIGNATURE).is_none() {
        return Err(no(
            "the package isn't signed: Windows installs only signed packages",
        ));
    }
    let signature = part(&mut z, SIGNATURE, MAX_SIGNATURE)?;
    let signature = mdm_codesign::appx::read(&signature)
        .map_err(|e| no(format!("the package's signature: {e}")))?;
    let block_map = part(&mut z, BLOCK_MAP, MAX_BLOCK_MAP)?;
    if signature.block_map[..] != Sha256::digest(&block_map)[..] {
        return Err(no("the package was changed after it was signed"));
    }
    if !listed(&block_map, file, &manifest)? {
        return Err(no("the package's manifest was changed after it was signed"));
    }
    let mut m = if bundle {
        let (mut m, app) = bundle_manifest(&manifest)?;
        // Names, needs and the oldest Windows are only in the packages inside. Taken from one of
        // them for people to see; Windows reads them itself.
        if let Some(inner) = app.and_then(|a| inside(&mut z, &a)) {
            let raw = z.into_inner();
            let i = open(Window::new(raw, inner))
                .and_then(|mut z| part(&mut z, MANIFEST, MAX_MANIFEST))
                .and_then(|x| package_manifest(&x));
            if let Ok(i) = i {
                if i.name == m.name && i.publisher == m.publisher {
                    m.display_name = i.display_name;
                    m.publisher_display_name = i.publisher_display_name;
                    m.min_windows = i.min_windows;
                    m.needs = i.needs;
                }
            }
        }
        m
    } else {
        package_manifest(&manifest)?
    };
    if !mdm_codesign::appx::subject_is(&signature.cert, &m.publisher) {
        return Err(no(format!(
            "the package names the publisher {:?} but is signed by {:?}",
            m.publisher, signature.signer
        )));
    }
    m.signer = signature.signer;
    Ok(m)
}

fn open<R: Read + Seek>(r: R) -> Result<ZipArchive<R>, Error> {
    let z = ZipArchive::new(r).map_err(|e| bad(e.to_string()))?;
    if z.len() > MAX_ENTRIES {
        return Err(bad(format!("more than {MAX_ENTRIES} files")));
    }
    Ok(z)
}

/// One file of the package, its size counted while it is unpacked.
fn part<R: Read + Seek>(z: &mut ZipArchive<R>, name: &str, max: u64) -> Result<Vec<u8>, Error> {
    let mut out = vec![];
    z.by_name(name)
        .map_err(|e| bad(format!("{name}: {e}")))?
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| bad(format!("{name}: {e}")))?;
    if out.len() as u64 > max {
        return Err(bad(format!("{name} is too large")));
    }
    Ok(out)
}

fn xml<'a>(name: &str, bytes: &'a [u8]) -> Result<Document<'a>, Error> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| bad(format!("{name} isn't UTF-8")))?
        .trim_start_matches('\u{feff}');
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        ..Default::default()
    };
    Document::parse_with_options(text, options).map_err(|e| bad(format!("{name}: {e}")))
}

/// The children of an element with this name, in whatever version of the manifest's namespaces.
fn all<'a, 'i>(n: Node<'a, 'i>, name: &'static str) -> impl Iterator<Item = Node<'a, 'i>> {
    n.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}

fn one<'a, 'i>(n: Node<'a, 'i>, name: &'static str) -> Option<Node<'a, 'i>> {
    all(n, name).next()
}

/// Whether the block map lists `name` with exactly these contents.
fn listed(block_map: &[u8], name: &str, contents: &[u8]) -> Result<bool, Error> {
    let doc = xml(BLOCK_MAP, block_map)?;
    let root = doc.root_element();
    if root.attribute("HashMethod") != Some("http://www.w3.org/2001/04/xmlenc#sha256") {
        return Err(no("the package's hashes aren't SHA-256"));
    }
    let name = name.replace('/', "\\");
    let mut files = all(root, "File").filter(|f| f.attribute("Name") == Some(name.as_str()));
    let (Some(file), None) = (files.next(), files.next()) else {
        return Ok(false);
    };
    let hashes: Vec<&str> = all(file, "Block")
        .filter_map(|b| b.attribute("Hash"))
        .collect();
    let wanted: Vec<String> = contents
        .chunks(BLOCK)
        .map(|b| base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b)))
        .collect();
    Ok(!wanted.is_empty() && hashes == wanted)
}

struct Identity {
    name: String,
    publisher: String,
    version: String,
}

fn identity(root: Node) -> Result<(Identity, Vec<String>), Error> {
    let i = one(root, "Identity").ok_or_else(|| bad("the manifest has no identity"))?;
    let get = |k: &str| i.attribute(k).unwrap_or_default().trim().to_string();
    let id = Identity {
        name: get("Name"),
        // Part of the family name to the letter.
        publisher: i.attribute("Publisher").unwrap_or_default().to_string(),
        version: get("Version"),
    };
    if !msix_app::valid_name(&id.name) || id.publisher.is_empty() || id.publisher.len() > 8192 {
        return Err(bad("the manifest's identity isn't valid"));
    }
    if msix_app::version(&id.version).is_none() {
        return Err(bad("the package's version isn't four numbers"));
    }
    let arch = i.attribute("ProcessorArchitecture").unwrap_or("neutral");
    Ok((id, vec![arch.to_string()]))
}

/// Windows' names for processors as `mdm.architectures`; empty when one runs everywhere.
fn architectures(names: &[String]) -> Result<Vec<String>, Error> {
    let mut out: Vec<String> = vec![];
    for n in names {
        match mdm_core::arch::normalise(n) {
            Some("any") => return Ok(vec![]),
            Some(a) if !out.iter().any(|o| o == a) => out.push(a.to_string()),
            _ => {}
        }
    }
    if out.is_empty() {
        return Err(no(format!(
            "the package is for a processor MyDM's agent doesn't run on ({})",
            names.join(", ")
        )));
    }
    Ok(out)
}

/// A text people see; one that only Windows can look up in the package's resources is left out.
fn shown(n: Option<Node>) -> Option<String> {
    let t = n?.text()?.trim();
    let clean: String = t.chars().filter(|c| !c.is_control()).take(100).collect();
    (!clean.is_empty() && !t.to_ascii_lowercase().starts_with("ms-resource:")).then_some(clean)
}

fn package_manifest(bytes: &[u8]) -> Result<Msix, Error> {
    let doc = xml(MANIFEST, bytes)?;
    let root = doc.root_element();
    if root.tag_name().name() != "Package" {
        return Err(bad("the manifest isn't a package's"));
    }
    let (id, arch) = identity(root)?;
    let properties = one(root, "Properties");
    let property = |k: &'static str| properties.and_then(|p| one(p, k));
    let is = |k| {
        property(k)
            .and_then(|n| n.text())
            .is_some_and(|t| matches!(t.trim(), "true" | "1"))
    };
    if is("ResourcePackage") {
        return Err(no(
            "this package only holds resources of another one: add the bundle it belongs to",
        ));
    }
    let deps = one(root, "Dependencies");
    if deps.is_some_and(|d| one(d, "MainPackageDependency").is_some()) {
        return Err(no(
            "this package only adds to another app, which MyDM can't install",
        ));
    }
    let family = |name: &str| {
        deps.and_then(|d| all(d, "TargetDeviceFamily").find(|t| t.attribute("Name") == Some(name)))
    };
    if deps.is_some_and(|d| one(d, "TargetDeviceFamily").is_some())
        && family("Windows.Desktop").is_none()
        && family("Windows.Universal").is_none()
    {
        return Err(no("the package isn't for Windows PCs"));
    }
    let min_windows = family("Windows.Desktop")
        .or(family("Windows.Universal"))
        .and_then(|t| t.attribute("MinVersion"))
        .filter(|v| msix_app::version(v).is_some_and(|v| v[0] >= 10))
        .map(str::to_string);
    let mut needs: Vec<Need> = vec![];
    for d in deps.iter().flat_map(|d| all(*d, "PackageDependency")) {
        let name = d.attribute("Name").unwrap_or_default();
        let publisher = d.attribute("Publisher").unwrap_or_default();
        if !msix_app::valid_name(name) || needs.len() >= msix_app::MAX_NEEDS {
            return Err(bad("the packages it needs aren't readable"));
        }
        needs.push(Need {
            package_family_name: msix_app::family_name(name, publisher),
            min_version: d
                .attribute("MinVersion")
                .filter(|v| msix_app::version(v).is_some())
                .map(str::to_string),
        });
    }
    Ok(Msix {
        kind: if is("Framework") {
            Kind::Framework
        } else {
            Kind::Package
        },
        package_family_name: msix_app::family_name(&id.name, &id.publisher),
        name: id.name,
        publisher: id.publisher,
        version: id.version,
        display_name: shown(property("DisplayName")),
        publisher_display_name: shown(property("PublisherDisplayName")),
        architectures: architectures(&arch)?,
        min_windows,
        needs,
        signer: String::new(),
    })
}

/// The bundle's identity, and the file name of an app package in it.
fn bundle_manifest(bytes: &[u8]) -> Result<(Msix, Option<String>), Error> {
    let doc = xml(BUNDLE_MANIFEST, bytes)?;
    let root = doc.root_element();
    if root.tag_name().name() != "Bundle" {
        return Err(bad("the manifest isn't a bundle's"));
    }
    let (id, _) = identity(root)?;
    let apps: Vec<Node> = one(root, "Packages")
        .into_iter()
        .flat_map(|p| all(p, "Package"))
        // The schema's default is a resource package.
        .filter(|p| p.attribute("Type") == Some("application"))
        .take(64)
        .collect();
    if apps.is_empty() {
        return Err(bad("the bundle has no app in it"));
    }
    let arch = |p: &Node| p.attribute("Architecture").unwrap_or("neutral").to_string();
    let names: Vec<String> = apps.iter().map(arch).collect();
    let file = apps
        .iter()
        .find(|p| arch(p) == "x64")
        .or(apps.first())
        .and_then(|p| p.attribute("FileName"))
        .map(str::to_string);
    let m = Msix {
        kind: Kind::Bundle,
        package_family_name: msix_app::family_name(&id.name, &id.publisher),
        name: id.name,
        publisher: id.publisher,
        version: id.version,
        display_name: None,
        publisher_display_name: None,
        architectures: architectures(&names)?,
        min_windows: None,
        needs: vec![],
        signer: String::new(),
    };
    Ok((m, file))
}

/// Where a package lies in its bundle, which holds it as it is.
fn inside<R: Read + Seek>(z: &mut ZipArchive<R>, name: &str) -> Option<(u64, u64)> {
    let i = z.index_for_name(&name.replace('\\', "/"))?;
    let f = z.by_index_raw(i).ok()?;
    (f.compression() == CompressionMethod::Stored).then(|| (f.data_start(), f.compressed_size()))
}

/// A part of a file, read as a file of its own.
struct Window<R> {
    from: R,
    start: u64,
    len: u64,
    at: u64,
}

impl<R> Window<R> {
    fn new(from: R, (start, len): (u64, u64)) -> Self {
        Window {
            from,
            start,
            len,
            at: 0,
        }
    }
}

impl<R: Read + Seek> Read for Window<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.len.saturating_sub(self.at).min(buf.len() as u64) as usize;
        if left == 0 {
            return Ok(0);
        }
        self.from.seek(SeekFrom::Start(self.start + self.at))?;
        let n = self.from.read(&mut buf[..left])?;
        self.at += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for Window<R> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
        };
        self.at = at.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        Ok(self.at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::{self, App};
    use mdm_codesign::testing::self_signed;
    use std::io::Cursor;

    const PUBLISHER: &str = "CN=Contoso, C=SG";

    fn signer() -> mdm_codesign::Signer {
        self_signed(&[("2.5.4.6", "SG"), ("2.5.4.3", "Contoso")], true)
    }

    fn app<'a>() -> App<'a> {
        App {
            name: "Contoso.Notes",
            publisher: PUBLISHER,
            version: "1.2.3.0",
            arch: "x64",
            display_name: "Contoso Notes",
            needs: &[("Contoso.Runtime", "2.0.0.0")],
            framework: false,
        }
    }

    fn inspect(bytes: &[u8]) -> Result<Msix, String> {
        read(Cursor::new(bytes)).map_err(|e| e.to_string())
    }

    #[test]
    fn a_package_says_what_it_is() {
        let bytes = build::msix(&app(), &signer());
        let m = inspect(&bytes).unwrap();
        assert_eq!(m.kind, Kind::Package);
        assert_eq!(m.version, "1.2.3.0");
        assert_eq!(m.display_name.as_deref(), Some("Contoso Notes"));
        assert_eq!(m.architectures, ["x86_64"]);
        assert_eq!(m.min_windows.as_deref(), Some("10.0.17763.0"));
        assert_eq!(m.signer, "Contoso");
        assert_eq!(
            m.package_family_name,
            msix_app::family_name("Contoso.Notes", PUBLISHER)
        );
        assert_eq!(m.needs.len(), 1);
        let info = crate::inspect(&bytes).unwrap();
        assert_eq!(
            (info.format, info.version.as_deref()),
            ("msix", Some("1.2.3.0"))
        );
        assert_eq!(info.msix, Some(m));
    }

    #[test]
    fn a_bundle_takes_its_names_from_the_app_inside() {
        let s = signer();
        let arm = App {
            arch: "arm64",
            ..app()
        };
        let m = inspect(&build::msixbundle(&[app(), arm], "2024.5.1.0", &s)).unwrap();
        assert_eq!((m.kind, m.version.as_str()), (Kind::Bundle, "2024.5.1.0"));
        assert_eq!(m.architectures, ["x86_64", "aarch64"]);
        assert_eq!(m.display_name.as_deref(), Some("Contoso Notes"));
        assert_eq!(m.needs.len(), 1);
    }

    #[test]
    fn frameworks_are_told_apart() {
        let f = App {
            framework: true,
            needs: &[],
            ..app()
        };
        let m = inspect(&build::msix(&f, &signer())).unwrap();
        assert_eq!(m.kind, Kind::Framework);
    }

    #[test]
    fn only_a_signed_package_of_its_publisher_is_read() {
        let other = self_signed(&[("2.5.4.3", "Somebody")], true);
        let e = inspect(&build::msix(&app(), &other)).unwrap_err();
        assert!(e.contains("is signed by"), "{e}");
        // Taken apart and put together again with one part changed or left out.
        let s = signer();
        let good = build::msix_parts(&app(), &s);
        assert!(inspect(&build::zip(&good)).is_ok());
        let without = |name: &str| {
            build::zip(
                &good
                    .iter()
                    .filter(|(n, _)| n != name)
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        assert!(inspect(&without(SIGNATURE))
            .unwrap_err()
            .contains("isn't signed"));
        assert!(inspect(&without(BLOCK_MAP)).is_err());
        for name in [MANIFEST, BLOCK_MAP] {
            let mut parts = good.clone();
            let p = parts.iter_mut().find(|(n, _)| n == name).unwrap();
            p.1.extend(b"<!-- -->");
            let e = inspect(&build::zip(&parts)).unwrap_err();
            assert!(e.contains("changed after"), "{e}");
        }
    }

    #[test]
    fn a_document_type_is_refused() {
        let x = b"<!DOCTYPE a [<!ENTITY b \"c\">]><Package/>";
        assert!(package_manifest(x).is_err());
    }

    #[test]
    fn other_zip_files_are_not_packages() {
        let z = build::zip(&[("readme.txt".into(), b"x".to_vec())]);
        assert!(matches!(crate::inspect(&z), Err(Error::Unknown)));
    }
}
