// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Builds the Microsoft security baseline templates (`schema/templates/ms-baseline-*.json`) from
//! the data files in `schema/templates/msbaseline/` (docs/design/compliance-configuration.md,
//! Microsoft security baselines).
//!
//! ```text
//! cargo run -p mdm-admx --example msbaseline -- list <SCT zip>
//! cargo run -p mdm-admx --example msbaseline -- extract <SCT zip> <data.json> --id <id> \
//!     --name <name> --release <release> --source <SCT release name> --gpo <GPO name>... [--delta]
//! cargo run -p mdm-admx --example msbaseline -- build [--check]
//! ```
//!
//! A data file holds what each GPO of the baseline sets, in readable form: registry values,
//! `GptTmpl.inf` lines and `audit.csv` lines. `build` turns it back into GPOs and runs the same
//! `mdm_admx::gpo::convert` an admin's import runs, so a generated template is exactly what
//! importing that SCT release gives: the enforced setting and the check of every value come from
//! one place and can't drift. Microsoft's files themselves are never committed.

use mdm_admx::gpo::{self, Gpo, Options};
use mdm_core::regpol::{self, Entry};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("list") if args.len() == 2 => list(&args[1]),
        Some("extract") if args.len() >= 3 => extract(&args[1], &args[2], &args[3..]),
        Some("build") => build(args.iter().any(|a| a == "--check")),
        _ => Err("usage: msbaseline list <zip> | extract <zip> <out.json> --id .. --name .. --release .. --source .. --gpo ..  | build [--check]".into()),
    };
    if let Err(e) = r {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn read_zip(path: &str) -> Result<Vec<Gpo>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    gpo::from_zip(&bytes)
}

fn list(path: &str) -> Result<(), String> {
    for g in read_zip(path)? {
        let parts: Vec<&str> = [
            g.machine_pol.as_ref().map(|_| "machine registry.pol"),
            g.user_pol.as_ref().map(|_| "user registry.pol"),
            g.gpt_tmpl.as_ref().map(|_| "GptTmpl.inf"),
            g.audit_csv.as_ref().map(|_| "audit.csv"),
        ]
        .into_iter()
        .flatten()
        .collect();
        println!("{}: {}", g.name, parts.join(", "));
    }
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("?"), 16).map_err(|e| e.to_string()))
        .collect()
}

fn type_name(ty: u32) -> String {
    match ty {
        regpol::REG_SZ => "REG_SZ".into(),
        regpol::REG_EXPAND_SZ => "REG_EXPAND_SZ".into(),
        regpol::REG_DWORD => "REG_DWORD".into(),
        regpol::REG_MULTI_SZ => "REG_MULTI_SZ".into(),
        regpol::REG_QWORD => "REG_QWORD".into(),
        n => n.to_string(),
    }
}

fn type_num(s: &str) -> Result<u32, String> {
    Ok(match s {
        "REG_SZ" => regpol::REG_SZ,
        "REG_EXPAND_SZ" => regpol::REG_EXPAND_SZ,
        "REG_DWORD" => regpol::REG_DWORD,
        "REG_MULTI_SZ" => regpol::REG_MULTI_SZ,
        "REG_QWORD" => regpol::REG_QWORD,
        n => n
            .parse()
            .map_err(|_| format!("unknown registry type {n}"))?,
    })
}

fn utf16(b: &[u8]) -> Option<String> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let u: Vec<u16> = b
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&u).ok()
}

/// One registry value in readable form; `data_hex` whenever the readable form wouldn't give the
/// same bytes back.
fn entry_json(e: &Entry) -> Value {
    let readable = match e.ty {
        regpol::REG_DWORD if e.data.len() == 4 => {
            Some(json!(u32::from_le_bytes(e.data[..4].try_into().unwrap())))
        }
        regpol::REG_QWORD if e.data.len() == 8 => {
            Some(json!(u64::from_le_bytes(e.data[..8].try_into().unwrap())))
        }
        regpol::REG_SZ | regpol::REG_EXPAND_SZ => utf16(&e.data)
            .and_then(|s| s.strip_suffix('\0').map(str::to_string))
            .map(Value::String),
        regpol::REG_MULTI_SZ => utf16(&e.data).and_then(|s| {
            let s = s.strip_suffix("\0\0")?;
            Some(json!(s.split('\0').collect::<Vec<_>>()))
        }),
        _ => None,
    };
    let mut v = json!({"key": e.key, "value": e.value, "type": type_name(e.ty)});
    match readable {
        Some(d) if entry_data(e.ty, &d).ok().as_deref() == Some(&e.data[..]) => v["data"] = d,
        _ => v["data_hex"] = json!(hex(&e.data)),
    }
    v
}

fn entry_data(ty: u32, d: &Value) -> Result<Vec<u8>, String> {
    Ok(match (ty, d) {
        (regpol::REG_DWORD, Value::Number(n)) => (n.as_u64().ok_or("bad dword")? as u32)
            .to_le_bytes()
            .to_vec(),
        (regpol::REG_QWORD, Value::Number(n)) => {
            n.as_u64().ok_or("bad qword")?.to_le_bytes().to_vec()
        }
        (_, Value::String(s)) => regpol::string_data(s),
        (_, Value::Array(a)) => {
            let items: Vec<String> = a
                .iter()
                .map(|x| x.as_str().unwrap_or_default().to_string())
                .collect();
            regpol::multi_string_data(&items)
        }
        _ => return Err(format!("unexpected data {d}")),
    })
}

fn entry_from(v: &Value) -> Result<Entry, String> {
    let s = |k: &str| {
        v[k].as_str()
            .map(str::to_string)
            .ok_or(format!("missing {k} in {v}"))
    };
    let ty = type_num(&s("type")?)?;
    let data = match v.get("data_hex") {
        Some(h) => unhex(h.as_str().ok_or("data_hex")?)?,
        None => entry_data(ty, &v["data"])?,
    };
    Ok(Entry {
        key: s("key")?,
        value: s("value")?,
        ty,
        data,
    })
}

fn lines(bytes: &[u8]) -> Result<Vec<String>, String> {
    let t = mdm_admx::decode_text(bytes)?;
    Ok(t.lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn extract(zip: &str, out: &str, rest: &[String]) -> Result<(), String> {
    let mut opt = std::collections::BTreeMap::<&str, String>::new();
    let mut wanted = vec![];
    let mut delta = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if a == "--delta" {
            delta = true;
            continue;
        }
        let v = it.next().ok_or(format!("{a} needs a value"))?.clone();
        match a.as_str() {
            "--gpo" => wanted.push(v),
            "--id" | "--name" | "--release" | "--source" => {
                opt.insert(&a[2..], v);
            }
            _ => return Err(format!("unknown option {a}")),
        }
    }
    let all = read_zip(zip)?;
    let mut gpos = vec![];
    for w in &wanted {
        let g = all
            .iter()
            .find(|g| &g.name == w)
            .ok_or(format!("no GPO named {w}"))?;
        let mut v = json!({"name": g.name});
        for (k, pol) in [("machine", &g.machine_pol), ("user", &g.user_pol)] {
            if let Some(p) = pol {
                let entries = regpol::decode(p)?;
                v[k] = entries.iter().map(entry_json).collect();
            }
        }
        if let Some(t) = &g.gpt_tmpl {
            v["security"] = json!(lines(t)?);
        }
        if let Some(a) = &g.audit_csv {
            v["audit"] = json!(lines(a)?);
        }
        gpos.push(v);
    }
    if delta {
        // Microsoft's install script applies this to PCs that are not domain members (it lifts
        // the bans on network and Remote Desktop sign-in for local accounts); it goes last, so it
        // wins like a GPO applied after the others.
        let bytes = std::fs::read(zip).map_err(|e| e.to_string())?;
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
        let name = z
            .file_names()
            .find(|n| {
                n.to_ascii_lowercase()
                    .ends_with("/deltafornondomainjoined.inf")
            })
            .map(str::to_string)
            .ok_or("no DeltaForNonDomainJoined.inf in the zip")?;
        let mut b = vec![];
        std::io::Read::read_to_end(&mut z.by_name(&name).map_err(|e| e.to_string())?, &mut b)
            .map_err(|e| e.to_string())?;
        gpos.push(json!({"name": "DeltaForNonDomainJoined (PCs that are not domain members)", "security": lines(&b)?}));
    }
    let get = |k: &str| opt.get(k).cloned().ok_or(format!("--{k} is required"));
    let data = json!({
        "id": get("id")?,
        "name": get("name")?,
        "release": get("release")?,
        "source": get("source")?,
        "gpos": gpos,
    });
    std::fs::write(out, serde_json::to_string_pretty(&data).unwrap() + "\n")
        .map_err(|e| e.to_string())?;
    println!("wrote {out}");
    Ok(())
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// One data file -> one template.
fn template(data: &Value) -> Result<Value, String> {
    let s = |k: &str| {
        data[k]
            .as_str()
            .map(str::to_string)
            .ok_or(format!("data file: missing {k}"))
    };
    let mut gpos = vec![];
    for g in data["gpos"].as_array().ok_or("data file: missing gpos")? {
        let pol = |k: &str| -> Result<Option<Vec<u8>>, String> {
            match g.get(k) {
                None => Ok(None),
                Some(a) => {
                    let e: Result<Vec<Entry>, String> = a
                        .as_array()
                        .ok_or(k.to_string())?
                        .iter()
                        .map(entry_from)
                        .collect();
                    Ok(Some(regpol::encode(&e?)))
                }
            }
        };
        let text = |k: &str| -> Option<Vec<u8>> {
            g.get(k).and_then(Value::as_array).map(|a| {
                let mut t: String = a
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("\r\n");
                t.push_str("\r\n");
                t.into_bytes()
            })
        };
        gpos.push(Gpo {
            name: g["name"].as_str().unwrap_or_default().to_string(),
            machine_pol: pol("machine")?,
            user_pol: pol("user")?,
            gpt_tmpl: text("security"),
            audit_csv: text("audit"),
        });
    }
    let opts = Options {
        id: s("id")?,
        name: s("name")?,
        release: s("release")?,
    };
    let b = gpo::convert(&gpos, &opts)?;
    let mut t = b.template;
    t["description"] = json!(format!(
        "Microsoft's security baseline for {release}, as published in the Security Compliance Toolkit ({source}: {gpos}). {rules} settings are tested and reported on the Compliance page: {enforced} enforced by the settings of this policy, {report} report-only (MyDM has no setting for them; set them by hand or with your own tools){user}.{skipped} Rule titles and checks are MyDM's own; each rule names the baseline release and the setting it comes from. Not published or endorsed by Microsoft. A baseline can lock people or services out: assign it to a test group first, and turn rules off with tailoring where your site needs them. To follow a newer release before MyDM updates this template, import Microsoft's baseline on the Compliance page.",
        release = opts.release,
        source = s("source")?,
        gpos = b.gpos.join(", "),
        rules = b.rules,
        enforced = b.enforced,
        report = b.report_only,
        user = if b.enforced_unchecked > 0 { format!("; {} per-user values are enforced without a test", b.enforced_unchecked) } else { String::new() },
        skipped = if b.skipped.is_empty() { String::new() } else { format!(" {} {} of the baseline can't be set or tested by MyDM and {} left out.", b.skipped.len(), if b.skipped.len() == 1 { "item" } else { "items" }, if b.skipped.len() == 1 { "is" } else { "are" }) },
    ));
    Ok(t)
}

pub fn build(check: bool) -> Result<(), String> {
    let dir = repo().join("schema/templates/msbaseline");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut stale = vec![];
    for f in files {
        let data: Value = serde_json::from_slice(&std::fs::read(&f).map_err(|e| e.to_string())?)
            .map_err(|e| format!("{}: {e}", f.display()))?;
        let t = template(&data).map_err(|e| format!("{}: {e}", f.display()))?;
        let out = repo()
            .join("schema/templates")
            .join(format!("{}.json", t["id"].as_str().unwrap_or("?")));
        let text = serde_json::to_string_pretty(&t).unwrap() + "\n";
        if check {
            let have = std::fs::read_to_string(&out)
                .unwrap_or_default()
                .replace("\r\n", "\n");
            if have != text {
                stale.push(out.display().to_string());
            }
        } else {
            std::fs::write(&out, text).map_err(|e| e.to_string())?;
            let rules = t["settings"]
                .as_array()
                .and_then(|s| {
                    s.iter()
                        .find(|x| x["type"] == "desktop.compliance_profile@1")
                })
                .and_then(|x| x["value"]["profile"]["rules"].as_array().map(Vec::len))
                .unwrap_or(0);
            println!("{}: {rules} rules", out.display());
        }
    }
    if !stale.is_empty() {
        return Err(format!(
            "Out of date (run cargo run -p mdm-admx --example msbaseline -- build):\n  {}",
            stale.join("\n  ")
        ));
    }
    Ok(())
}
