// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl keys`: signing keys and key manifests (docs/design/key-inventory-and-rotation.md),
//! over `/api/v1/keys` and `/api/v1/key-manifests`. The trust root never comes near this: a draft
//! goes to a file, `mydmctl keytool manifest-sign` signs it on the offline machine, and the signed
//! file is uploaded.

use super::*;

#[derive(Subcommand)]
pub enum KeysCmd {
    /// Every signing key: role, algorithm, key ID and status.
    List,
    /// Make the next key of a role on the server. It signs nothing until a key manifest lists it
    /// and you activate it. Trust roots and release keys are made offline (`mydmctl keytool`).
    Create {
        #[arg(value_parser = ["policy", "command", "vault"])]
        role: String,
        /// Default ed25519 (the vault key is always X25519). An ML-DSA-65 key signs beside the
        /// Ed25519 key of its role.
        #[arg(long, value_parser = ["ed25519", "ml-dsa-65"])]
        algorithm: Option<String>,
        /// 30 to 3650 (default: the server's setting for the role).
        #[arg(long)]
        lifetime_days: Option<u32>,
    },
    /// Key manifests: draft the next one, upload it signed, show the published one.
    #[command(subcommand)]
    Manifest(ManifestCmd),
    /// Switch a role to a next key that the published key manifest lists. A new vault key also
    /// seals every stored password again, in the background.
    Activate { kid: String },
    /// End the overlap of a replaced key, or give up a next one.
    Retire {
        kid: String,
        #[arg(long)]
        yes: bool,
    },
    /// Emergency: stop trusting a key at once.
    Revoke {
        kid: String,
        /// Why (kept with the key and in the audit log).
        #[arg(long)]
        reason: String,
        /// For the role's active key: the next key to activate in the same step. The published key
        /// manifest must list it. For a vault key, activate the new one first instead.
        #[arg(long, value_name = "KID")]
        replacement: Option<String>,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum ManifestCmd {
    /// The published key manifest: its keys, trust roots and revoked keys.
    Show,
    /// The next key manifest, to sign offline with `mydmctl keytool manifest-sign --in`.
    Draft {
        /// New file for the draft (default: standard output). Never overwrites a file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Signatures every device must check besides Ed25519 from this manifest on, or `none`.
        /// Default: as the published manifest says.
        #[arg(long, value_parser = ["ml-dsa-65", "none"])]
        require_algs: Option<String>,
    },
    /// Publish a manifest signed by `mydmctl keytool manifest-sign --out`.
    Upload {
        /// The signed file; `-` reads standard input.
        file: PathBuf,
    },
}

/// Prints a key change that waits for a second admin (an answer with a `request` in place of the
/// result) and how to go on; false when the change is done.
fn waiting(ctx: &Ctx, v: &Value) -> bool {
    let Some(id) = v["request"]["id"].as_str() else {
        return false;
    };
    if ctx.out.format == Format::Json {
        ctx.out.json(v);
    } else {
        println!("{id}");
    }
    let until = v["request"]["expires_at"]
        .as_str()
        .map(|t| format!(" by {t}"))
        .unwrap_or_default();
    eprintln!("nothing has changed yet: another admin must approve request {id}{until}");
    true
}

/// The body that publishes a signed manifest. The files it is easily mistaken for are refused
/// here, above all a private key.
fn manifest_body(v: Value) -> Result<Value> {
    if v.get("seed").is_some() {
        bail!("that is a private key file: keep it offline and upload the signed manifest");
    }
    if v.get("trust_roots").is_some() {
        bail!("that is the draft: sign it first with `mydmctl keytool manifest-sign`");
    }
    if !v["payload"].is_string() {
        bail!("not a signed key manifest (the file `keytool manifest-sign --out` writes)");
    }
    Ok(json!({ "envelope": v }))
}

/// Trust roots and keys of a manifest as rows of one table.
fn manifest_rows(m: &Value) -> Value {
    let roots = m["trust_roots"].as_array().into_iter().flatten().map(|r| {
        let mut r = r.clone();
        r["role"] = json!("trust_root");
        r
    });
    let keys = m["keys"].as_array().into_iter().flatten().cloned();
    let revoked = m["revoked"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|kid| json!({"kid": kid, "status": "revoked"}));
    roots.chain(keys).chain(revoked).collect()
}

pub async fn run(ctx: &Ctx, cmd: KeysCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        KeysCmd::List => {
            let v = c.get("keys", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &["role", "algorithm", "kid", "status", "valid_until"],
            );
        }
        KeysCmd::Create {
            role,
            algorithm,
            lifetime_days,
        } => {
            let body =
                json!({"role": role, "algorithm": algorithm, "lifetime_days": lifetime_days});
            let v = c.post("keys", &body).await?;
            if waiting(ctx, &v) {
                return Ok(());
            }
            ctx.out.object(&v);
            eprintln!(
                "next: draft, sign and upload a key manifest that lists it, then \
                 `mydmctl keys activate {}`",
                v["kid"].as_str().unwrap_or("<kid>")
            );
        }
        KeysCmd::Manifest(m) => manifest(ctx, &c, m).await?,
        KeysCmd::Activate { kid } => {
            let v = c
                .post(&format!("keys/{}/activate", seg(&kid)), &json!({}))
                .await?;
            if waiting(ctx, &v) {
                return Ok(());
            }
            ctx.out.object(&v);
            if v["role"] == "vault" {
                eprintln!("stored passwords are sealed again with it in the background");
            }
            eprintln!(
                "next: draft, sign and upload a key manifest once more, so devices know it is active"
            );
        }
        KeysCmd::Retire { kid, yes } => {
            confirm(
                yes,
                &format!("Retire key {kid}: the next key manifest leaves it out"),
                "retire",
            )?;
            let v = c
                .post(&format!("keys/{}/retire", seg(&kid)), &json!({}))
                .await?;
            if waiting(ctx, &v) {
                return Ok(());
            }
            ctx.out.object(&v);
        }
        KeysCmd::Revoke {
            kid,
            reason,
            replacement,
            yes,
        } => {
            let and = replacement
                .as_ref()
                .map(|r| format!(" and activate {r} in its place"))
                .unwrap_or_default();
            confirm(
                yes,
                &format!("Revoke key {kid}{and}: this can't be undone"),
                "revoke",
            )?;
            let v = c
                .post(
                    &format!("keys/{}/revoke", seg(&kid)),
                    &json!({"reason": reason, "replacement_kid": replacement}),
                )
                .await?;
            if waiting(ctx, &v) {
                return Ok(());
            }
            ctx.out.object(&v);
            eprintln!(
                "now: draft, sign and upload a key manifest; devices trust the key until they have it"
            );
        }
    }
    Ok(())
}

async fn manifest(ctx: &Ctx, c: &Client, cmd: ManifestCmd) -> Result<()> {
    match cmd {
        ManifestCmd::Show => {
            let mut v = c.get("key-manifests", &[]).await?;
            let env: mdm_core::envelope::Envelope =
                serde_json::from_value(v["envelope"].clone()).context("not a key manifest")?;
            let m: Value = mdm_core::envelope::parse_payload(&env.payload_bytes()?)?;
            if ctx.out.format == Format::Json {
                v["manifest"] = m;
                ctx.out.json(&v);
                return Ok(());
            }
            ctx.out.list(
                &manifest_rows(&m),
                None,
                &["role", "alg", "kid", "status", "valid_until"],
            );
            let require = m["require_algs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!(
                "key manifest {} of {}, signed by {}{}",
                v["version"],
                m["issued_at"].as_str().unwrap_or("?"),
                env.kid,
                if require.is_empty() {
                    String::new()
                } else {
                    format!("; devices also require {require}")
                }
            );
        }
        ManifestCmd::Draft { out, require_algs } => {
            let q = params(&[("require_algs", require_algs)]);
            let v = c.get("key-manifests/draft", &q).await?;
            let Some(f) = out else {
                ctx.out.json(&v);
                return Ok(());
            };
            use std::io::Write;
            // A new file only: a mistyped name must never replace a key file.
            std::fs::File::create_new(&f)
                .and_then(|mut file| file.write_all(&serde_json::to_vec_pretty(&v)?))
                .with_context(|| format!("cannot write {}", f.display()))?;
            eprintln!(
                "draft of key manifest {} in {}; sign it on the offline machine: \
                 mydmctl keytool manifest-sign --key <root file> --in <draft> --out <signed>",
                v["version"],
                f.display()
            );
        }
        ManifestCmd::Upload { file } => {
            let v = c
                .post("key-manifests", &manifest_body(json_file(&file)?)?)
                .await?;
            if waiting(ctx, &v) {
                return Ok(());
            }
            ctx.out.object(&v);
            eprintln!("published; devices fetch it at their next sync");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_signed_manifest_is_uploaded() {
        let e = |v: Value| manifest_body(v).unwrap_err().to_string();
        assert!(e(json!({"kid": "trust_root-1-x", "seed": "s"})).contains("private key"));
        assert!(e(json!({"trust_roots": [], "keys": []})).contains("draft"));
        assert!(e(json!({"version": 1})).contains("not a signed"));
        let env = json!({"payload": "e30", "kid": "k", "sig": "s"});
        assert_eq!(
            manifest_body(env.clone()).unwrap(),
            json!({ "envelope": env })
        );
    }

    #[test]
    fn a_change_that_waits_for_a_second_admin_is_recognised() {
        let ctx = Ctx {
            out: Out {
                format: Format::Table,
                columns: None,
                no_headers: false,
            },
            profile_name: "test".into(),
            profile: None,
            server: None,
            token: None,
            ca_cert: None,
        };
        assert!(waiting(&ctx, &json!({"request": {"id": "r1"}})));
        assert!(!waiting(&ctx, &json!({"id": "k1", "kid": "policy-1-x"})));
        assert!(!waiting(&ctx, &Value::Null));
    }

    #[test]
    fn manifest_table() {
        let rows = manifest_rows(&json!({
            "trust_roots": [{"kid": "r"}], "keys": [{"kid": "k", "role": "policy"}],
            "revoked": ["old"]
        }));
        assert_eq!(
            rows,
            json!([
                {"kid": "r", "role": "trust_root"},
                {"kid": "k", "role": "policy"},
                {"kid": "old", "status": "revoked"}
            ])
        );
    }
}
