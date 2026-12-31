// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! winget sources: the community `winget-pkgs` repository on GitHub (or a fork) and private
//! winget REST sources. Manifests are read as data; the winget client is never needed.
//!
//! GitHub layout: `manifests/<first letter>/<Publisher>/<Name…>/<version>/<id>.installer.yaml`
//! (plus `<id>.yaml` and `<id>.locale.<locale>.yaml`, or a single singleton `<id>.yaml`).
//! Versions come from one tree listing, publish times from the newest commit that touched the
//! version's folder (a later fix to a manifest counts as a new publication, which is the
//! cautious reading), manifests from the raw file host.

use crate::archive::ArchivePlan;
use crate::releases::Release;
use crate::{
    enc, join, Checksum, FeedClient, FeedError, FeedPackage, Format, InstallerPlan, Resolved,
    Result, UpstreamVersion,
};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use mdm_core::archive_app::{Command, Kind};
use serde_json::{json, Map, Value};

/// Which installer to pick from a manifest.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Prefs {
    /// In order of preference.
    #[serde(default = "default_arch")]
    pub architectures: Vec<String>,
    /// Accept installers that only install for the current user (they can't run as SYSTEM in a
    /// useful way, so off by default).
    #[serde(default)]
    pub allow_user_scope: bool,
    /// `msi` or `exe`: the installer type to take where a package has both. Anything else, or
    /// none, takes the MSI. A package with only the other type still gets that one. `portable`
    /// takes the zip or single program before any installer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer: Option<String>,
}

fn default_arch() -> Vec<String> {
    vec!["x64".into(), "x86".into(), "neutral".into()]
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            architectures: default_arch(),
            allow_user_scope: false,
            installer: None,
        }
    }
}

// ---------- YAML to JSON ----------

fn yaml_to_json(y: &yaml_rust2::Yaml) -> Value {
    use yaml_rust2::Yaml;
    match y {
        Yaml::Real(s) => s.parse::<f64>().map(|f| json!(f)).unwrap_or(json!(s)),
        Yaml::Integer(i) => json!(i),
        Yaml::String(s) => json!(s),
        Yaml::Boolean(b) => json!(b),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_json).collect()),
        Yaml::Hash(h) => {
            let mut m = Map::new();
            for (k, v) in h {
                let key = match k {
                    Yaml::String(s) => s.clone(),
                    Yaml::Integer(i) => i.to_string(),
                    Yaml::Real(r) => r.clone(),
                    Yaml::Boolean(b) => b.to_string(),
                    _ => continue,
                };
                m.insert(key, yaml_to_json(v));
            }
            Value::Object(m)
        }
        _ => Value::Null,
    }
}

/// Parse one manifest file into JSON. Versions like `1.10` stay strings as written: winget
/// manifests quote them, and a bare number is turned back into its text.
pub fn parse_yaml(text: &str) -> Result<Value> {
    parse_yaml_up_to(text, 4 << 20)
}

/// [`parse_yaml`] with a limit of its own (a chart repository's index is larger).
pub(crate) fn parse_yaml_up_to(text: &str, max: u64) -> Result<Value> {
    // winget manifests never use anchors and aliases; refuse them so a hostile manifest can't
    // expand into a huge document (alias bombs).
    struct Aliases(bool);
    impl yaml_rust2::parser::EventReceiver for Aliases {
        fn on_event(&mut self, ev: yaml_rust2::parser::Event) {
            if matches!(ev, yaml_rust2::parser::Event::Alias(_)) {
                self.0 = true;
            }
        }
    }
    if text.len() as u64 > max {
        return Err(FeedError::TooLarge(max));
    }
    let mut aliases = Aliases(false);
    yaml_rust2::parser::Parser::new_from_str(text)
        .load(&mut aliases, true)
        .map_err(|e| FeedError::Parse(format!("manifest YAML: {e}")))?;
    if aliases.0 {
        return Err(FeedError::Parse("manifest YAML uses aliases".into()));
    }
    let docs = yaml_rust2::YamlLoader::load_from_str(text)
        .map_err(|e| FeedError::Parse(format!("manifest YAML: {e}")))?;
    Ok(docs.first().map(yaml_to_json).unwrap_or(Value::Null))
}

fn s(v: &Value) -> Option<String> {
    match v {
        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

// ---------- installer selection (shared by GitHub and REST) ----------

/// winget's installer type of a program without an installer, and the value of
/// [`Prefs::installer`] that asks for it.
pub const PORTABLE: &str = "portable";

const INHERITED: &[&str] = &[
    "InstallerType",
    "Scope",
    "InstallerSwitches",
    "ProductCode",
    "PackageFamilyName",
    "AppsAndFeaturesEntries",
    "Dependencies",
    "NestedInstallerType",
    "NestedInstallerFiles",
    "Commands",
    "InstallerLocale",
];

/// The installers of an installer manifest, with root-level defaults copied into each.
pub fn installers(manifest: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for inst in manifest["Installers"].as_array().into_iter().flatten() {
        let mut m = inst.as_object().cloned().unwrap_or_default();
        for k in INHERITED {
            if !m.contains_key(*k) && !manifest[*k].is_null() {
                m.insert((*k).into(), manifest[*k].clone());
            }
        }
        out.push(Value::Object(m));
    }
    out
}

/// The kind of installer that counts: of a zip, the one inside it.
fn effective_type(i: &Value) -> (String, bool) {
    let t = |k: &str| s(&i[k]).unwrap_or_default().to_ascii_lowercase();
    match t("InstallerType").as_str() {
        "zip" => (t("NestedInstallerType"), true),
        other => (other.to_string(), false),
    }
}

/// `zip` with a nested `portable`, or a `portable` program: no installer at all.
fn archive_plan(i: &Value, zipped: bool, review: &mut Vec<String>) -> Option<ArchivePlan> {
    let command = |alias: Option<String>, path: &str| Command {
        name: alias
            .map(|a| crate::archive::stem(&a).to_string())
            .unwrap_or_else(|| crate::archive::stem(path).to_string()),
        path: path.to_string(),
    };
    let named = s(&i["Commands"][0]);
    let commands: Vec<Command> = if zipped {
        nested_files(i)
            .into_iter()
            .map(|(path, alias)| command(alias, &path))
            .collect()
    } else {
        let url = s(&i["InstallerUrl"]).unwrap_or_default();
        let file = url
            .split(['?', '#'])
            .next()
            .and_then(|u| u.rsplit('/').next())
            .unwrap_or_default();
        let name = named.unwrap_or_else(|| crate::archive::stem(file).to_string());
        let name = crate::archive::stem(&name).to_string();
        vec![Command {
            path: format!("{name}.exe"),
            name,
        }]
    };
    if commands.is_empty() {
        review.push("the manifest names no program inside the zip".into());
        return None;
    }
    Some(ArchivePlan {
        kind: if zipped { Kind::Zip } else { Kind::Program },
        commands,
        ..Default::default()
    })
}

/// `NestedInstallerFiles`: (path in the zip with `/`, command name).
fn nested_files(i: &Value) -> Vec<(String, Option<String>)> {
    i["NestedInstallerFiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let p = s(&f["RelativeFilePath"])?.replace('\\', "/");
            let p = p.trim_start_matches("./").to_string();
            Some((p, s(&f["PortableCommandAlias"])))
        })
        .collect()
}

/// The installer [`plan`] takes: the preferred processor first, then MSI before EXE (or the other
/// way round where [`Prefs::installer`] asks for it), then machine scope before none given. A
/// portable program is taken only where no installer fits the same processor, unless `portable`
/// is asked for; an installer for every processor (`neutral`) fits as well.
///
/// With the default processors (no choice of the admin's), a package built only for Arm PCs (the
/// Visual C++ runtime for Arm64) takes its `arm64` installer: the setting then carries
/// `mdm.architectures` and only Arm PCs install it. A list the admin chose is kept as it is.
fn choose<'a>(installers: &'a [Value], prefs: &Prefs) -> Option<&'a Value> {
    choose_in(installers, prefs).or_else(|| {
        if prefs.architectures != default_arch() {
            return None;
        }
        let arm = Prefs {
            architectures: vec!["arm64".into()],
            ..prefs.clone()
        };
        choose_in(installers, &arm)
    })
}

fn choose_in<'a>(installers: &'a [Value], prefs: &Prefs) -> Option<&'a Value> {
    let scope_ok = |i: &Value| match s(&i["Scope"]).as_deref() {
        // Without an installer the agent decides where it goes: Program Files, for everyone. A
        // package is added for everyone whatever the manifest says.
        Some("user") if matches!(effective_type(i).0.as_str(), "portable" | "msix" | "appx") => {
            true
        }
        Some("user") => prefs.allow_user_scope,
        _ => true,
    };
    let scope_rank = |i: &Value| match s(&i["Scope"]).as_deref() {
        Some("machine") => 0,
        None => 1,
        _ => 2,
    };
    let exe_first = prefs.installer.as_deref() == Some("exe");
    let portable_first = prefs.installer.as_deref() == Some(PORTABLE);
    let type_rank = |i: &Value| {
        let (t, _) = effective_type(i);
        if t == PORTABLE {
            if portable_first {
                -1
            } else {
                3
            }
        } else if matches!(t.as_str(), "msi" | "wix") {
            i32::from(exe_first)
        } else if matches!(t.as_str(), "exe" | "inno" | "nullsoft" | "burn") {
            i32::from(!exe_first)
        } else if matches!(t.as_str(), "msix" | "appx") {
            2
        } else {
            4
        }
    };
    let arch_of = |i: &Value| {
        s(&i["Architecture"])
            .unwrap_or_else(|| "neutral".into())
            .to_ascii_lowercase()
    };
    // An installer for every processor goes before a portable program for one.
    let neutral_installer = !portable_first
        && prefs
            .architectures
            .iter()
            .any(|a| a.eq_ignore_ascii_case("neutral"))
        && installers
            .iter()
            .any(|i| scope_ok(i) && arch_of(i) == "neutral" && type_rank(i) < 3);
    let mut best: Option<(usize, i32, i32, &Value)> = None;
    for i in installers.iter().filter(|i| scope_ok(i)) {
        if neutral_installer && type_rank(i) == 3 {
            continue;
        }
        let arch = arch_of(i);
        let Some(ai) = prefs
            .architectures
            .iter()
            .position(|a| a.eq_ignore_ascii_case(&arch))
        else {
            continue;
        };
        let key = (ai, type_rank(i), scope_rank(i), i);
        if best
            .map(|b| (key.0, key.1, key.2) < (b.0, b.1, b.2))
            .unwrap_or(true)
        {
            best = Some(key);
        }
    }
    best.map(|b| b.3)
}

/// Pick an installer and turn it into a plan. `review` collects reasons a person must look.
pub fn plan(
    installers: &[Value],
    prefs: &Prefs,
    review: &mut Vec<String>,
) -> Option<InstallerPlan> {
    let Some(i) = choose(installers, prefs) else {
        review.push(format!(
            "no installer for architectures {:?}{}",
            prefs.architectures,
            if prefs.allow_user_scope {
                ""
            } else {
                " with machine scope"
            }
        ));
        return None;
    };
    let (installer_type, zipped) = effective_type(i);
    let mut nested = None;
    let mut archive = None;
    let format = match installer_type.as_str() {
        "msi" | "wix" => Format::Msi,
        "exe" | "inno" | "nullsoft" | "burn" => Format::Exe,
        "portable" => {
            archive = Some(archive_plan(i, zipped, review)?);
            Format::Archive
        }
        "msix" | "appx" if !zipped => Format::Msix,
        other => {
            review.push(format!(
                "installer type {} is not a single MSI or silent EXE",
                if other.is_empty() { "(none)" } else { other }
            ));
            return None;
        }
    };
    if zipped && format != Format::Archive {
        match nested_files(i).as_slice() {
            [(path, _)] => nested = Some(path.clone()),
            files => {
                review.push(format!("the zip holds {} installers, not one", files.len()));
                return None;
            }
        }
    }
    let sw = &i["InstallerSwitches"];
    let split = |v: Option<String>| -> Vec<String> {
        v.map(|x| x.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default()
    };
    let custom = split(s(&sw["Custom"]));
    let (install_args, msi_properties) = match format {
        // The agent adds a package itself; switches are for winget's own command.
        Format::Archive | Format::Msix => (vec![], vec![]),
        Format::Msi => {
            // The agent runs msiexec /qn itself; custom switches must be PROPERTY=value.
            let (props, other): (Vec<String>, Vec<String>) = custom.into_iter().partition(|c| {
                c.contains('=') && c.starts_with(|ch: char| ch.is_ascii_uppercase())
            });
            if !other.is_empty() {
                review.push(format!(
                    "MSI custom switches that aren't properties: {}",
                    other.join(" ")
                ));
            }
            for p in props.iter().filter(|p| crate::risky_msi_property(p)) {
                review.push(format!("MSI property {p} needs a person to check it"));
            }
            (vec![], props)
        }
        Format::Exe
        | Format::Deb
        | Format::Apk
        | Format::Rpm
        | Format::Alpine
        | Format::Freebsd
        | Format::Chart
        | Format::Image
        | Format::Unknown => {
            let mut a = split(s(&sw["Silent"]));
            if a.is_empty() {
                a = match installer_type.as_str() {
                    "inno" => split(Some("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-".into())),
                    "nullsoft" => vec!["/S".into()],
                    "burn" => split(Some("/quiet /norestart".into())),
                    _ => {
                        review.push("EXE installer without silent switches".into());
                        vec![]
                    }
                };
            }
            for c in custom {
                if !a.iter().any(|x| x.eq_ignore_ascii_case(&c)) {
                    a.push(c);
                }
            }
            (a, vec![])
        }
    };
    let entry = &i["AppsAndFeaturesEntries"][0];
    let product_code = if format == Format::Msix {
        s(&i["PackageFamilyName"])
    } else {
        s(&i["ProductCode"]).or_else(|| s(&entry["ProductCode"]))
    };
    let checksum = s(&i["InstallerSha256"]).map(|h| Checksum {
        algorithm: "sha256".into(),
        hex: h.to_ascii_lowercase(),
    });
    if checksum.is_none() {
        review.push("manifest has no installer SHA-256".into());
    }
    let url = s(&i["InstallerUrl"]);
    if url
        .as_deref()
        .map(|u| !u.starts_with("https://"))
        .unwrap_or(true)
    {
        match &url {
            Some(u) => review.push(format!("{}{u}", crate::choco::INSECURE_URL)),
            None => review.push("installer URL is missing".into()),
        }
    }
    if format == Format::Msi
        && product_code
            .as_deref()
            .map(|p| !p.starts_with('{'))
            .unwrap_or(true)
    {
        review
            .push("MSI without a product code in the manifest (read from the file instead)".into());
    }
    Some(InstallerPlan {
        format,
        url,
        embedded: None,
        nested,
        checksum,
        architecture: s(&i["Architecture"]),
        scope: match format {
            Format::Archive | Format::Msix => Some("machine".into()),
            _ => s(&i["Scope"]),
        },
        archive,
        installer_type: if zipped {
            format!("zip/{installer_type}")
        } else {
            installer_type
        },
        install_args,
        msi_properties,
        product_code,
        display_name: s(&entry["DisplayName"]),
        display_version: s(&entry["DisplayVersion"]),
        display_name_prefix: false,
        android: None,
        alpine: None,
        abi: None,
    })
}

/// What the chosen installer needs (installers for other processors may need other packages); every
/// installer's where none was chosen.
fn dependencies(installers: &[Value], prefs: &Prefs) -> Vec<String> {
    let chosen = choose(installers, prefs);
    let mut out: Vec<String> = installers
        .iter()
        .filter(|i| chosen.is_none_or(|c| std::ptr::eq(c, *i)))
        .flat_map(|i| {
            i["Dependencies"]["PackageDependencies"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|d| {
            let id = s(&d["PackageIdentifier"])?;
            Some(match s(&d["MinimumVersion"]) {
                Some(v) => format!("{id}@>={v}"),
                None => id,
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Build a [`Resolved`] from installer and default-locale manifests (as JSON).
pub fn resolve_manifests(
    id: &str,
    version: &str,
    installer_manifest: &Value,
    locale: &Value,
    prefs: &Prefs,
) -> Resolved {
    let inst = installers(installer_manifest);
    let mut review = Vec::new();
    let mut plan = plan(&inst, prefs, &mut review);
    let name = s(&locale["PackageName"]);
    if let Some(p) = plan.as_mut() {
        if p.format == Format::Exe && p.display_name.is_none() {
            p.display_name = name.clone();
        }
    }
    Resolved {
        image: None,
        chart: None,
        id: id.into(),
        version: version.into(),
        name,
        publisher: s(&locale["Publisher"]),
        description: crate::about::text(
            s(&locale["ShortDescription"]).as_deref(),
            s(&locale["Description"]).as_deref(),
        ),
        installer: plan,
        review,
        script: None,
        dropped: vec![],
        dependencies: dependencies(&inst, prefs),
        // Manifest 1.5+: `Icons: [{IconUrl, IconFileType, ...}]`, often missing.
        icon_url: locale["Icons"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|i| s(&i["IconUrl"])),
        project_url: s(&locale["PackageUrl"]),
        anti_features: vec![],
        package_sets: vec![],
        signer: None,
        license: None,
    }
}

// ---------- GitHub (community repository) ----------

struct Repo {
    api: String,
    raw: String,
    owner_repo: String,
    branch: String,
}

fn repo(c: &FeedClient) -> Result<Repo> {
    let o = &c.cfg.options;
    let owner_repo = c
        .cfg
        .url
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .split("github.com/")
        .nth(1)
        .map(str::to_string)
        .or_else(|| o["repo"].as_str().map(str::to_string))
        .filter(|r| r.split('/').count() == 2)
        .ok_or_else(|| {
            FeedError::Parse("winget_github needs https://github.com/<owner>/<repo>".into())
        })?;
    Ok(Repo {
        api: o["api_url"]
            .as_str()
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/')
            .into(),
        raw: o["raw_url"]
            .as_str()
            .unwrap_or("https://raw.githubusercontent.com")
            .trim_end_matches('/')
            .into(),
        owner_repo,
        branch: o["branch"].as_str().unwrap_or("master").into(),
    })
}

/// Repository folder of a package: `Microsoft.PowerToys` → `manifests/m/Microsoft/PowerToys`.
pub fn package_path(id: &str) -> Result<String> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && id.split('.').count() >= 2
        && id
            .split('.')
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || "-_+".contains(c)));
    if !ok {
        return Err(FeedError::Parse(format!(
            "not a winget package identifier: {id}"
        )));
    }
    let first = id.chars().next().unwrap().to_ascii_lowercase();
    Ok(format!("manifests/{first}/{}", id.replace('.', "/")))
}

/// Version folders from a recursive tree listing of the package folder: a folder directly
/// below that holds `<id>.yaml` or `<id>.installer.yaml` (sub-packages such as
/// `Microsoft.PowerToys.Preview` live in deeper folders and are skipped).
pub fn versions_from_tree(id: &str, tree: &Value) -> Vec<String> {
    let mut out: Vec<String> = tree["tree"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["type"] == "blob")
        .filter_map(|e| {
            let p = e["path"].as_str()?;
            let (dir, file) = p.split_once('/')?;
            if file.contains('/') {
                return None;
            }
            (file.eq_ignore_ascii_case(&format!("{id}.yaml"))
                || file.eq_ignore_ascii_case(&format!("{id}.installer.yaml")))
            .then(|| dir.to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub async fn github_versions(c: &FeedClient, id: &str) -> Result<Vec<UpstreamVersion>> {
    let r = repo(c)?;
    let path = package_path(id)?;
    let url = format!(
        "{}/repos/{}/git/trees/{}:{}?recursive=1",
        r.api,
        r.owner_repo,
        enc(&r.branch),
        path.split('/').map(enc).collect::<Vec<_>>().join("/")
    );
    let tree = c.get_json(&url).await?;
    let v = versions_from_tree(id, &tree);
    if v.is_empty() {
        return Err(FeedError::NotFound(id.into()));
    }
    Ok(v.into_iter()
        .map(|version| UpstreamVersion {
            prerelease: crate::version::is_prerelease(&version),
            version,
            published_at: None,
            listed: true,
            moderated_ok: None,
            download_url: None,
            package_hash: None,
        })
        .collect())
}

pub async fn github_published_at(
    c: &FeedClient,
    id: &str,
    version: &str,
) -> Result<Option<DateTime<Utc>>> {
    let r = repo(c)?;
    let path = format!("{}/{version}", package_path(id)?);
    let url = format!(
        "{}/repos/{}/commits?sha={}&path={}&per_page=1",
        r.api,
        r.owner_repo,
        enc(&r.branch),
        enc(&path)
    );
    let v = c.get_json(&url).await?;
    Ok(v[0]["commit"]["committer"]["date"]
        .as_str()
        .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
        .map(|d| d.with_timezone(&Utc)))
}

/// One manifest file. With a GitHub token on the feed it comes through the API's contents
/// endpoint (authenticated: GitHub's per-token limit instead of the per-address one that
/// raw.githubusercontent.com applies, which answered 429 during conversions); without one from
/// the raw host.
async fn raw_yaml(c: &FeedClient, r: &Repo, path: &str) -> Result<Value> {
    let (url, accept) = manifest_url(r, path, c.cfg.credential.is_some());
    parse_yaml(&c.get_text(&url, accept).await?)
}

/// Where a manifest file is read from, and the Accept header for it.
fn manifest_url(r: &Repo, path: &str, token: bool) -> (String, &'static str) {
    if token {
        (
            format!(
                "{}/repos/{}/contents/{}?ref={}",
                r.api,
                r.owner_repo,
                path,
                enc(&r.branch)
            ),
            "application/vnd.github.raw",
        )
    } else {
        (
            format!("{}/{}/{}/{}", r.raw, r.owner_repo, enc(&r.branch), path),
            "text/plain, application/x-yaml, */*",
        )
    }
}

/// A version's release notes, from its default locale's manifest.
fn release_of(version: &str, locale: &Value) -> Release {
    Release::new(
        version.to_string(),
        None,
        s(&locale["ReleaseNotes"]),
        s(&locale["ReleaseNotesUrl"]),
    )
}

/// The newest `most` versions; each one is two files to read. `known`: versions seen before, for
/// when GitHub's hourly limit for the list is used up; it doesn't apply to the files.
pub async fn github_releases(
    c: &FeedClient,
    id: &str,
    most: usize,
    known: &[String],
) -> Result<Vec<Release>> {
    let r = repo(c)?;
    let mut versions: Vec<String> = match github_versions(c, id).await {
        Ok(v) => v.into_iter().map(|v| v.version).collect(),
        Err(FeedError::RateLimited { .. }) if !known.is_empty() => known.to_vec(),
        Err(e) => return Err(e),
    };
    versions.sort_by(|a, b| crate::version::compare(b, a));
    versions.truncate(most);
    let (r, path) = (&r, &package_path(id)?);
    let read = versions.clone().into_iter().map(|v| async move {
        let dir = format!("{path}/{}", enc(&v));
        let root = raw_yaml(c, r, &format!("{dir}/{id}.yaml")).await?;
        if root["ManifestType"] == "singleton" {
            return Ok(release_of(&v, &root));
        }
        let name = s(&root["DefaultLocale"]).unwrap_or_else(|| "en-US".into());
        let locale = raw_yaml(c, r, &format!("{dir}/{id}.locale.{name}.yaml")).await?;
        Ok(release_of(&v, &locale))
    });
    let read: Vec<Result<Release>> = futures_util::stream::iter(read).buffered(4).collect().await;
    // One bad manifest doesn't hide the rest, but no answer at all is an error.
    let mut failed = None;
    let mut out = Vec::new();
    for (r, v) in read.into_iter().zip(&versions) {
        match r {
            Ok(r) => out.push(r),
            Err(e) => {
                out.push(Release::new(v.clone(), None, None, None));
                failed = Some(e);
            }
        }
    }
    match failed {
        Some(e) if out.iter().all(|r| r.notes.is_none() && r.url.is_none()) => Err(e),
        _ => Ok(out),
    }
}

pub async fn github_resolve(
    c: &FeedClient,
    id: &str,
    version: &str,
    prefs: &Prefs,
) -> Result<Resolved> {
    if version.contains('/') || version.contains("..") {
        return Err(FeedError::Parse("bad version".into()));
    }
    let r = repo(c)?;
    let dir = format!("{}/{}", package_path(id)?, enc(version));
    let root = raw_yaml(c, &r, &format!("{dir}/{id}.yaml")).await?;
    if root["ManifestType"] == "singleton" {
        return Ok(resolve_manifests(id, version, &root, &root, prefs));
    }
    let locale_name = s(&root["DefaultLocale"]).unwrap_or_else(|| "en-US".into());
    let installer = raw_yaml(c, &r, &format!("{dir}/{id}.installer.yaml")).await?;
    let locale = raw_yaml(c, &r, &format!("{dir}/{id}.locale.{locale_name}.yaml"))
        .await
        .unwrap_or(Value::Null);
    Ok(resolve_manifests(id, version, &installer, &locale, prefs))
}

/// The community repository has no search API without a token: accept the exact identifier.
pub async fn github_search(c: &FeedClient, query: &str, _limit: usize) -> Result<Vec<FeedPackage>> {
    let id = query.trim();
    match github_versions(c, id).await {
        Ok(v) => Ok(vec![FeedPackage {
            id: id.into(),
            name: id.into(),
            latest_version: v
                .iter()
                .map(|x| x.version.clone())
                .max_by(|a, b| crate::version::compare(a, b)),
            publisher: id.split('.').next().map(str::to_string),
            description: None,
        }]),
        Err(FeedError::NotFound(_)) | Err(FeedError::Parse(_)) => Ok(vec![]),
        Err(e) => Err(e),
    }
}

// ---------- REST source ----------

async fn rest_manifest(c: &FeedClient, id: &str) -> Result<Value> {
    let v = c
        .get_json(&join(&c.cfg.url, &format!("packageManifests/{}", enc(id))))
        .await?;
    Ok(v["Data"].clone())
}

pub async fn rest_versions(c: &FeedClient, id: &str) -> Result<Vec<UpstreamVersion>> {
    let data = rest_manifest(c, id).await?;
    let out: Vec<UpstreamVersion> = data["Versions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| s(&v["PackageVersion"]))
        .map(|version| UpstreamVersion {
            prerelease: crate::version::is_prerelease(&version),
            version,
            published_at: None,
            listed: true,
            moderated_ok: None,
            download_url: None,
            package_hash: None,
        })
        .collect();
    if out.is_empty() {
        return Err(FeedError::NotFound(id.into()));
    }
    Ok(out)
}

pub async fn rest_releases(c: &FeedClient, id: &str) -> Result<Vec<Release>> {
    let data = rest_manifest(c, id).await?;
    Ok(data["Versions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| Some(release_of(&s(&v["PackageVersion"])?, &v["DefaultLocale"])))
        .collect())
}

pub async fn rest_resolve(
    c: &FeedClient,
    id: &str,
    version: &str,
    prefs: &Prefs,
) -> Result<Resolved> {
    let data = rest_manifest(c, id).await?;
    let v = data["Versions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|v| s(&v["PackageVersion"]).as_deref() == Some(version))
        .cloned()
        .ok_or_else(|| FeedError::NotFound(format!("{id} {version}")))?;
    Ok(resolve_manifests(
        id,
        version,
        &v,
        &v["DefaultLocale"],
        prefs,
    ))
}

pub async fn rest_search(c: &FeedClient, query: &str, limit: usize) -> Result<Vec<FeedPackage>> {
    let body = json!({"Query": {"KeyWord": query, "MatchType": "Substring"}, "MaximumResults": limit.clamp(1, 100)});
    let v = c
        .post_json(&join(&c.cfg.url, "manifestSearch"), &body)
        .await?;
    Ok(v["Data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let id = s(&d["PackageIdentifier"])?;
            Some(FeedPackage {
                name: s(&d["PackageName"]).unwrap_or_else(|| id.clone()),
                latest_version: d["Versions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| s(&x["PackageVersion"]))
                    .max_by(|a, b| crate::version::compare(a, b)),
                publisher: s(&d["Publisher"]),
                description: None,
                id,
            })
        })
        .take(limit)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALLER: &str = r#"
PackageIdentifier: Microsoft.PowerToys
PackageVersion: "0.86.0"
InstallerType: burn
Scope: machine
InstallerSwitches:
  Custom: /norestart
Installers:
- Architecture: x64
  InstallerUrl: https://github.com/microsoft/PowerToys/releases/download/v0.86.0/PowerToysSetup-0.86.0-x64.exe
  InstallerSha256: 0A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9
  ProductCode: '{8D1A3E92-6A55-4E1B-9B8C-2E6E1A5C3F01}'
- Architecture: arm64
  InstallerUrl: https://github.com/microsoft/PowerToys/releases/download/v0.86.0/PowerToysSetup-0.86.0-arm64.exe
  InstallerSha256: 1111111111111111111111111111111111111111111111111111111111111111
- Architecture: x64
  Scope: user
  InstallerUrl: https://github.com/microsoft/PowerToys/releases/download/v0.86.0/PowerToysUserSetup-0.86.0-x64.exe
  InstallerSha256: 2222222222222222222222222222222222222222222222222222222222222222
Dependencies:
  PackageDependencies:
  - PackageIdentifier: Microsoft.DotNet.DesktopRuntime.8
ManifestType: installer
ManifestVersion: 1.6.0
"#;

    #[test]
    fn picks_machine_x64_and_inherits_root_fields() {
        let m = parse_yaml(INSTALLER).unwrap();
        let locale = parse_yaml("PackageName: PowerToys\nPublisher: Microsoft Corporation\nShortDescription: Utilities\n").unwrap();
        let r = resolve_manifests(
            "Microsoft.PowerToys",
            "0.86.0",
            &m,
            &locale,
            &Prefs::default(),
        );
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Exe);
        assert_eq!(p.scope.as_deref(), Some("machine"));
        assert!(p.url.unwrap().contains("PowerToysSetup-0.86.0-x64"));
        assert_eq!(p.install_args, vec!["/quiet", "/norestart"]);
        assert_eq!(
            p.checksum.unwrap().hex,
            "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"
        );
        assert_eq!(p.display_name.as_deref(), Some("PowerToys"));
        assert_eq!(r.dependencies, vec!["Microsoft.DotNet.DesktopRuntime.8"]);
        assert_eq!(r.publisher.as_deref(), Some("Microsoft Corporation"));
        // Each installer names its own: only the chosen one's count.
        let two: Vec<Value> = serde_json::from_value(serde_json::json!([
            {"Architecture": "x64", "InstallerType": "exe", "Dependencies": {"PackageDependencies":
                [{"PackageIdentifier": "Microsoft.VCRedist.2015+.x64", "MinimumVersion": "14.40"}]}},
            {"Architecture": "arm64", "InstallerType": "exe", "Dependencies": {"PackageDependencies":
                [{"PackageIdentifier": "Microsoft.VCRedist.2015+.arm64"}]}}
        ]))
        .unwrap();
        assert_eq!(
            dependencies(&two, &Prefs::default()),
            vec!["Microsoft.VCRedist.2015+.x64@>=14.40"]
        );
        // Only arm64 wanted: that installer.
        let arm = Prefs {
            architectures: vec!["arm64".into()],
            ..Prefs::default()
        };
        let r = resolve_manifests("Microsoft.PowerToys", "0.86.0", &m, &locale, &arm);
        assert!(r.installer.unwrap().url.unwrap().contains("arm64"));
    }

    /// The Visual C++ runtime for Arm64 (`Microsoft.VCRedist.2015+.arm64`) has only an arm64
    /// installer: taken with the default processors, for Arm PCs only; never where the admin
    /// chose the processors, and never in place of an installer for the default ones.
    #[test]
    fn a_package_only_for_arm_pcs_takes_its_arm64_installer() {
        let m = parse_yaml("Installers:\n- Architecture: arm64\n  InstallerType: burn\n  Scope: machine\n  InstallerUrl: https://x/vc_redist.arm64.exe\n  InstallerSha256: AA\n").unwrap();
        let list = m["Installers"].as_array().unwrap();
        let mut review = vec![];
        let p = plan(list, &Prefs::default(), &mut review).expect("arm64 installer taken");
        assert_eq!(p.architecture.as_deref(), Some("arm64"));
        assert!(review.is_empty(), "{review:?}");
        let chosen = Prefs {
            architectures: vec!["x64".into()],
            ..Prefs::default()
        };
        assert!(plan(list, &chosen, &mut review).is_none());
        assert!(review[0].starts_with("no installer for architectures"));
        // Both kinds: the default processors win, as before.
        let both = parse_yaml("Installers:\n- Architecture: arm64\n  InstallerType: burn\n  InstallerUrl: https://x/a.exe\n  InstallerSha256: AA\n- Architecture: x64\n  InstallerType: burn\n  InstallerUrl: https://x/b.exe\n  InstallerSha256: BB\n").unwrap();
        let p = plan(
            both["Installers"].as_array().unwrap(),
            &Prefs::default(),
            &mut vec![],
        )
        .unwrap();
        assert_eq!(p.architecture.as_deref(), Some("x64"));
    }

    /// Notepad++ has an EXE and an MSI for x64, and only an EXE for x86.
    #[test]
    fn the_installer_type_can_be_chosen() {
        let m = parse_yaml("Installers:\n- Architecture: x64\n  InstallerType: nullsoft\n  Scope: machine\n  InstallerUrl: https://x/n.x64.exe\n  InstallerSha256: AA\n- Architecture: x86\n  InstallerType: nullsoft\n  Scope: machine\n  InstallerUrl: https://x/n.exe\n  InstallerSha256: BB\n- Architecture: x64\n  InstallerType: wix\n  Scope: machine\n  ProductCode: '{A23B657D-838B-4C9B-8F9D-386E50C1A76B}'\n  InstallerUrl: https://x/n.x64.msi\n  InstallerSha256: CC\n").unwrap();
        let url = |prefs: Value| {
            let prefs: Prefs = serde_json::from_value(prefs).unwrap();
            resolve_manifests("N.N", "1", &m, &Value::Null, &prefs)
                .installer
                .unwrap()
                .url
                .unwrap()
        };
        assert_eq!(url(json!({})), "https://x/n.x64.msi");
        assert_eq!(url(json!({"installer": "msi"})), "https://x/n.x64.msi");
        assert_eq!(url(json!({"installer": "exe"})), "https://x/n.x64.exe");
        // The processor comes first: no x86 MSI, so its EXE although an MSI is asked for.
        assert_eq!(
            url(json!({"installer": "msi", "architectures": ["x86"]})),
            "https://x/n.exe"
        );
    }

    #[test]
    fn an_installer_goes_before_a_portable_program() {
        let one = |arch: &str, kind: &str| {
            format!("- Architecture: {arch}\n  InstallerType: {kind}\n  Scope: machine\n  InstallerUrl: https://x/{arch}-{kind}\n  InstallerSha256: AA\n")
        };
        let taken = |list: &[(&str, &str)], want: Option<&str>| {
            let y: String = list.iter().map(|(a, k)| one(a, k)).collect();
            let m = parse_yaml(&format!("Commands:\n- x\nInstallers:\n{y}")).unwrap();
            let prefs = Prefs {
                installer: want.map(str::to_string),
                ..Prefs::default()
            };
            choose(m["Installers"].as_array().unwrap(), &prefs)
                .and_then(|i| s(&i["InstallerUrl"]))
                .unwrap_or_default()
        };
        // Whatever the order in the manifest, and before MSIX too.
        for kind in ["inno", "wix", "msix"] {
            let both = [("x64", "portable"), ("x64", kind)];
            assert_eq!(taken(&both, None), format!("https://x/x64-{kind}"));
        }
        assert_eq!(
            taken(&[("x64", "portable"), ("neutral", "wix")], None),
            "https://x/neutral-wix"
        );
        // Only the portable one fits the processor.
        assert_eq!(
            taken(&[("x64", "portable"), ("arm64", "wix")], None),
            "https://x/x64-portable"
        );
        assert_eq!(
            taken(&[("x64", "portable"), ("x86", "wix")], None),
            "https://x/x64-portable"
        );
        // Asked for.
        assert_eq!(
            taken(&[("x64", "wix"), ("x64", "portable")], Some(PORTABLE)),
            "https://x/x64-portable"
        );
        assert_eq!(
            taken(&[("neutral", "wix"), ("x64", "portable")], Some(PORTABLE)),
            "https://x/x64-portable"
        );
    }

    #[test]
    fn switchless_exe_needs_review_and_msix_does_not() {
        let m = parse_yaml("Installers:\n- Architecture: x64\n  InstallerType: msix\n  InstallerUrl: https://x/a.msix\n  InstallerSha256: AA\n").unwrap();
        let r = resolve_manifests("A.B", "1", &m, &Value::Null, &Prefs::default());
        assert!(r.review.is_empty(), "{:?}", r.review);
        // Without a family name in the manifest: staging reads it from the package itself.
        let p = r.installer.unwrap();
        assert_eq!((p.format, p.product_code), (Format::Msix, None));
        let m = parse_yaml("Installers:\n- Architecture: x64\n  InstallerType: exe\n  InstallerUrl: https://x/a.exe\n  InstallerSha256: AA\n").unwrap();
        let r = resolve_manifests("A.B", "1", &m, &Value::Null, &Prefs::default());
        assert!(r.review.iter().any(|x| x.contains("silent")));
        let m = parse_yaml("Installers:\n- Architecture: x64\n  InstallerType: wix\n  ProductCode: '{8D1A3E92-6A55-4E1B-9B8C-2E6E1A5C3F01}'\n  InstallerSwitches:\n    Custom: ALLUSERS=1\n  InstallerUrl: https://x/a.msi\n  InstallerSha256: AA\n").unwrap();
        let r = resolve_manifests("A.B", "1", &m, &Value::Null, &Prefs::default());
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Msi);
        assert_eq!(p.msi_properties, vec!["ALLUSERS=1"]);
    }

    #[test]
    fn zips_and_single_programs_convert() {
        let one = |yaml: &str| {
            let m = parse_yaml(yaml).unwrap();
            resolve_manifests("A.B", "1", &m, &Value::Null, &Prefs::default())
        };
        // An installer inside a zip stays an installer.
        let r = one("InstallerType: zip\nNestedInstallerType: inno\nNestedInstallerFiles:\n- RelativeFilePath: setup\\app.exe\nInstallers:\n- Architecture: x64\n  InstallerUrl: https://x/a.zip\n  InstallerSha256: AA\n");
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Exe);
        assert_eq!(p.nested.as_deref(), Some("setup/app.exe"));
        assert_eq!(p.installer_type, "zip/inno");
        assert_eq!(p.install_args[0], "/VERYSILENT");
        // Programs in a zip.
        let r = one("InstallerType: zip\nNestedInstallerType: portable\nInstallers:\n- Architecture: x64\n  Scope: user\n  NestedInstallerFiles:\n  - RelativeFilePath: rg-15\\rg.exe\n  - RelativeFilePath: rg-15\\x64\\helper.exe\n    PortableCommandAlias: rgh.exe\n  InstallerUrl: https://x/a.zip\n  InstallerSha256: AA\n");
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(
            (p.format, p.scope.as_deref()),
            (Format::Archive, Some("machine"))
        );
        let a = p.archive.unwrap();
        assert_eq!(a.kind, Kind::Zip);
        let c: Vec<(&str, &str)> = a
            .commands
            .iter()
            .map(|c| (c.path.as_str(), c.name.as_str()))
            .collect();
        assert_eq!(c, [("rg-15/rg.exe", "rg"), ("rg-15/x64/helper.exe", "rgh")]);
        // One program.
        let r = one("InstallerType: portable\nCommands:\n- jq\nInstallers:\n- Architecture: x64\n  InstallerUrl: https://x/jq-windows-amd64.exe\n  InstallerSha256: AA\n");
        let a = r.installer.unwrap().archive.unwrap();
        assert_eq!(a.kind, Kind::Program);
        assert_eq!(a.commands[0].path, "jq.exe");
        // MSIX packages.
        let r = one("InstallerType: msix\nPackageFamilyName: A.B_8wekyb3d8bbwe\nInstallers:\n- Architecture: x64\n  Scope: user\n  InstallerUrl: https://x/a.msixbundle\n  InstallerSha256: AA\n");
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Msix);
        assert_eq!(p.product_code.as_deref(), Some("A.B_8wekyb3d8bbwe"));
        // One in a zip, or nothing named, still needs a person.
        let r = one("InstallerType: zip\nNestedInstallerType: msix\nInstallers:\n- Architecture: x64\n  InstallerUrl: https://x/a.zip\n  InstallerSha256: AA\n");
        assert!(r.installer.is_none() && r.review[0].contains("msix"));
        let r = one("InstallerType: zip\nNestedInstallerType: portable\nInstallers:\n- Architecture: x64\n  InstallerUrl: https://x/a.zip\n  InstallerSha256: AA\n");
        assert!(r.installer.is_none() && r.review[0].contains("no program"));
    }

    #[test]
    fn risky_msi_properties_need_review() {
        let m = parse_yaml("Installers:\n- Architecture: x64\n  InstallerType: msi\n  ProductCode: '{8D1A3E92-6A55-4E1B-9B8C-2E6E1A5C3F01}'\n  InstallerSwitches:\n    Custom: TRANSFORMS=evil.mst ALLUSERS=1\n  InstallerUrl: https://x/a.msi\n  InstallerSha256: AA\n").unwrap();
        let r = resolve_manifests("A.B", "1", &m, &Value::Null, &Prefs::default());
        assert_eq!(
            r.review,
            vec!["MSI property TRANSFORMS=evil.mst needs a person to check it"]
        );
        assert!(crate::risky_msi_property("INSTALLDIR=\\\\server\\share"));
        assert!(!crate::risky_msi_property("ALLUSERS=1"));
    }

    #[test]
    fn yaml_aliases_are_refused() {
        let bomb = "a: &a [x, x]
b: &b [*a, *a]
c: [*b, *b]
";
        assert!(parse_yaml(bomb).is_err());
        assert!(parse_yaml(
            "a: [x]
"
        )
        .is_ok());
    }

    #[test]
    fn manifests_through_the_api_with_a_token() {
        let r = Repo {
            api: "https://api.github.com".into(),
            raw: "https://raw.githubusercontent.com".into(),
            owner_repo: "microsoft/winget-pkgs".into(),
            branch: "master".into(),
        };
        let p = "manifests/m/Microsoft/PowerToys/0.86.0/Microsoft.PowerToys.yaml";
        assert_eq!(
            manifest_url(&r, p, false).0,
            format!("https://raw.githubusercontent.com/microsoft/winget-pkgs/master/{p}")
        );
        let (u, accept) = manifest_url(&r, p, true);
        assert_eq!(
            u,
            format!("https://api.github.com/repos/microsoft/winget-pkgs/contents/{p}?ref=master")
        );
        assert_eq!(accept, "application/vnd.github.raw");
    }

    #[test]
    fn paths_and_tree_versions() {
        assert_eq!(
            package_path("Microsoft.PowerToys").unwrap(),
            "manifests/m/Microsoft/PowerToys"
        );
        assert!(package_path("../etc").is_err());
        assert!(package_path("Single").is_err());
        let tree = json!({"tree": [
            {"path": "0.85.1", "type": "tree"},
            {"path": "0.85.1/Microsoft.PowerToys.installer.yaml", "type": "blob"},
            {"path": "0.86.0/Microsoft.PowerToys.yaml", "type": "blob"},
            {"path": "Preview/0.1/Microsoft.PowerToys.Preview.yaml", "type": "blob"},
            {"path": "README.md", "type": "blob"}
        ]});
        assert_eq!(
            versions_from_tree("Microsoft.PowerToys", &tree),
            vec!["0.85.1", "0.86.0"]
        );
    }
}
