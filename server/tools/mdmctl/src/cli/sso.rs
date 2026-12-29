// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl sso` (MyDM as the identity provider of web apps: apps, client secrets, sessions,
//! signing keys) and `mydmctl saml` (the console's SAML identity provider and MyDM's SP keys),
//! over the public `/api/v1/sso/*` and `/api/v1/saml*` routes only
//! (docs/design/identity-sso-and-sign-in-security.md, steps 6 and 10). Client secrets are made by
//! the server and shown once; nothing secret is ever taken as an argument.

use super::*;

// ---- mydmctl sso -------------------------------------------------------------------------------

#[derive(Subcommand)]
pub(super) enum SsoCmd {
    /// Whether MyDM signs people in to web apps, its issuer and discovery address.
    Status,
    /// Ready-made app settings (Grafana, GitLab, Nextcloud, …) to start an app from.
    Templates,
    /// Web apps that sign people in with MyDM.
    #[command(subcommand, alias = "app")]
    Apps(Box<SsoAppsCmd>),
    /// People's sign-in sessions in browsers (and on managed devices).
    Sessions {
        /// Only this device user's (ID or username).
        #[arg(long)]
        user: Option<String>,
    },
    /// End one browser session; the person signs in again at the next app.
    EndSession {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Sign a device user out of every app: sessions and tokens end.
    Signout {
        /// Device user (ID or username).
        user: String,
        #[arg(long)]
        yes: bool,
    },
    /// The keys MyDM signs ID tokens with.
    #[command(subcommand, alias = "key")]
    Keys(SsoKeysCmd),
}

#[derive(Subcommand)]
pub(super) enum SsoAppsCmd {
    /// Every app, with its client ID and who may use it.
    List,
    /// One app (ID, client ID or exact name), with its client secrets (never their values).
    Get { app: String },
    /// Add an app. A confidential app gets its first client secret, shown once.
    Create {
        name: String,
        #[command(flatten)]
        fields: SsoAppFields,
    },
    /// Change an app. Options not given keep their value. Narrowing who may use it or pausing
    /// it ends the tokens it was given.
    Update {
        app: String,
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        fields: SsoAppFields,
    },
    /// Delete an app; its tokens stop working at once.
    Delete {
        app: String,
        #[arg(long)]
        yes: bool,
    },
    /// Add a client secret (at most two valid at once), shown once: give it to the app, then
    /// revoke the old one.
    AddSecret { app: String },
    /// Revoke one client secret by its ID (see `mydmctl sso apps get`).
    RevokeSecret {
        app: String,
        secret: String,
        #[arg(long)]
        yes: bool,
    },
    /// End every token the app was given; people sign in to it again.
    RevokeTokens {
        app: String,
        #[arg(long)]
        yes: bool,
    },
}

/// The fields of an app. `--json` gives any field the server knows (claims, token lifetimes);
/// the other options win over it.
#[derive(Args, Default)]
pub(super) struct SsoAppFields {
    /// Start from a template (see `mydmctl sso templates`).
    #[arg(long)]
    template: Option<String>,
    #[arg(long)]
    description: Option<String>,
    /// Where the app's tile in the person's account page leads.
    #[arg(long)]
    launch_url: Option<String>,
    /// confidential (a server with a secret) or public (a browser or phone app, PKCE only).
    #[arg(long)]
    client_type: Option<String>,
    /// client_secret_basic, client_secret_post, private_key_jwt or none.
    #[arg(long)]
    auth_method: Option<String>,
    /// Address of the app's JSON Web Key Set (private_key_jwt).
    #[arg(long)]
    jwks_url: Option<String>,
    /// The app's JSON Web Key Set, from a file (private_key_jwt).
    #[arg(long, value_name = "FILE")]
    jwks_file: Option<PathBuf>,
    /// Redirect address the app may use (exact match; repeat for more). Replaces the list.
    #[arg(long = "redirect-uri", value_name = "URL")]
    redirect_uris: Vec<String>,
    /// Address the app may send people to after signing out (repeat). Replaces the list.
    #[arg(long = "post-logout-uri", value_name = "URL")]
    post_logout_uris: Vec<String>,
    /// Back-channel logout address of the app.
    #[arg(long)]
    backchannel_logout_uri: Option<String>,
    /// Scope the app may ask for (repeat). Replaces the list.
    #[arg(long = "scope")]
    scopes: Vec<String>,
    /// Device group whose users may use the app (ID or name; repeat). Replaces the list.
    #[arg(long = "group")]
    groups: Vec<String>,
    /// Let every device user use the app (true or false).
    #[arg(long)]
    allow_everyone: Option<bool>,
    /// Pause the app: nobody signs in to it, its tokens end (true or false).
    #[arg(long)]
    paused: Option<bool>,
    /// Ask for a second factor at sign-in (true or false).
    #[arg(long)]
    require_second_factor: Option<bool>,
    /// Ask the person before sharing their details: once, always or never.
    #[arg(long)]
    consent: Option<String>,
    /// Further fields as JSON: inline, @file or - for stdin.
    #[arg(long, value_name = "JSON")]
    json: Option<String>,
}

impl SsoAppFields {
    /// Lay the given options over `base` (the app as it is, or `{}` for a new one).
    async fn apply(self, c: &Client, base: &mut Map<String, Value>) -> Result<()> {
        if let Some(j) = &self.json {
            match json_arg(j)? {
                Value::Object(m) => base.extend(m),
                _ => bail!("--json must be a JSON object"),
            }
        }
        let mut set = |k: &str, v: Value| {
            base.insert(k.into(), v);
        };
        for (k, v) in [
            ("template", self.template),
            ("description", self.description),
            ("launch_url", self.launch_url),
            ("client_type", self.client_type),
            ("auth_method", self.auth_method),
            ("jwks_url", self.jwks_url),
            ("backchannel_logout_uri", self.backchannel_logout_uri),
            ("consent", self.consent),
        ] {
            if let Some(v) = v {
                set(k, json!(v));
            }
        }
        if let Some(f) = &self.jwks_file {
            set("jwks", json_file(f)?);
        }
        for (k, v) in [
            ("redirect_uris", self.redirect_uris),
            ("post_logout_uris", self.post_logout_uris),
            ("scopes", self.scopes),
        ] {
            if !v.is_empty() {
                set(k, json!(v));
            }
        }
        for (k, v) in [
            ("allow_everyone", self.allow_everyone),
            ("paused", self.paused),
            ("require_second_factor", self.require_second_factor),
        ] {
            if let Some(v) = v {
                set(k, json!(v));
            }
        }
        if !self.groups.is_empty() {
            let mut ids = Vec::new();
            for g in &self.groups {
                ids.push(group_id(c, g).await?);
            }
            base.insert("allowed_groups".into(), json!(ids));
        }
        Ok(())
    }
}

#[derive(Subcommand)]
pub(super) enum SsoKeysCmd {
    /// Signing keys, their status and when a next key starts to sign.
    List,
    /// Make the next key for an algorithm (RS256 or ES256); it is published before it signs.
    Next { algorithm: String },
    /// Let the next key sign now.
    Activate { kid: String },
    /// Stop publishing a retiring key.
    Retire {
        kid: String,
        #[arg(long)]
        yes: bool,
    },
    /// A leaked key: a new key signs at once, the old ones are no longer published, and every
    /// SSO session and token ends.
    Emergency {
        algorithm: String,
        #[arg(long)]
        yes: bool,
    },
}

/// An app by ID, client ID or exact name.
async fn sso_app_id(c: &Client, x: &str) -> Result<String> {
    if is_uuid(x) {
        return Ok(x.to_string());
    }
    let v = c.get("sso/apps", &[]).await?;
    let rows = output::rows(&v, Some("items")).cloned().unwrap_or_default();
    let hits: Vec<&Value> = rows
        .iter()
        .filter(|a| a["client_id"] == json!(x) || a["name"] == json!(x))
        .collect();
    match hits.as_slice() {
        [one] => Ok(one["id"].as_str().unwrap_or_default().to_string()),
        [] => bail!("no SSO app {x:?}"),
        _ => bail!("several SSO apps are named {x:?}; use the ID or client ID"),
    }
}

/// An app with a client secret made just now: the secret is printed once, below the app.
fn show_client_secret(ctx: &Ctx, v: &Value) {
    if ctx.out.format == Format::Json {
        return ctx.out.json(v);
    }
    let mut rest = v.clone();
    let secret = rest.as_object_mut().and_then(|o| o.remove("client_secret"));
    ctx.out.object(&rest);
    if let Some(s) = secret.as_ref().and_then(Value::as_str) {
        println!();
        println!("Client secret (shown once, keep it secret):");
        println!("{s}");
    }
}

pub(super) async fn sso(ctx: &Ctx, cmd: SsoCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        SsoCmd::Status => {
            let mut v = c.get("sso/status", &[]).await?;
            // The templates have a command of their own.
            if let Some(o) = v.as_object_mut() {
                o.remove("templates");
            }
            ctx.out.object(&v);
        }
        SsoCmd::Templates => {
            let v = c.get("sso/templates", &[]).await?;
            ctx.out
                .list(&v, None, &["id", "name", "client_type", "auth_method"]);
        }
        SsoCmd::Apps(a) => apps(ctx, &c, *a).await?,
        SsoCmd::Sessions { user } => {
            let q = match user {
                Some(u) => vec![("end_user_id".into(), end_user_id(&c, &u).await?)],
                None => vec![],
            };
            let v = c.get("sso/sessions", &q).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "end_user_id",
                    "amr",
                    "created_at",
                    "last_seen_at",
                    "expires_at",
                ],
            );
        }
        SsoCmd::EndSession { id, yes } => {
            confirm(yes, &format!("End SSO session {id}"), "end")?;
            ctx.out
                .object(&c.delete(&format!("sso/sessions/{}", seg(&id))).await?);
        }
        SsoCmd::Signout { user, yes } => {
            let id = end_user_id(&c, &user).await?;
            confirm(yes, &format!("Sign {user} out of every app"), "signout")?;
            ctx.out.object(
                &c.post(&format!("end-users/{}/sso/signout", seg(&id)), &json!({}))
                    .await?,
            );
        }
        SsoCmd::Keys(k) => {
            let v = match k {
                SsoKeysCmd::List => {
                    let v = c.get("sso/keys", &[]).await?;
                    ctx.out.list(
                        &v,
                        Some("items"),
                        &["kid", "algorithm", "status", "sign_from", "signing_since"],
                    );
                    return Ok(());
                }
                SsoKeysCmd::Next { algorithm } => {
                    c.post(&format!("sso/keys/{}/next", seg(&algorithm)), &json!({}))
                        .await?
                }
                SsoKeysCmd::Activate { kid } => {
                    c.post(&format!("sso/keys/{}/activate", seg(&kid)), &json!({}))
                        .await?
                }
                SsoKeysCmd::Retire { kid, yes } => {
                    confirm(yes, &format!("Retire SSO signing key {kid}"), "retire")?;
                    c.post(&format!("sso/keys/{}/retire", seg(&kid)), &json!({}))
                        .await?
                }
                SsoKeysCmd::Emergency { algorithm, yes } => {
                    confirm(
                        yes,
                        "Replace the SSO signing key now and end every SSO session and token",
                        "emergency",
                    )?;
                    c.post(
                        &format!("sso/keys/{}/emergency", seg(&algorithm)),
                        &json!({}),
                    )
                    .await?
                }
            };
            ctx.out.object(&v);
        }
    }
    Ok(())
}

async fn apps(ctx: &Ctx, c: &Client, cmd: SsoAppsCmd) -> Result<()> {
    let path = |id: &str| format!("sso/apps/{}", seg(id));
    match cmd {
        SsoAppsCmd::List => {
            let v = c.get("sso/apps", &[]).await?;
            ctx.out.list(
                &v,
                Some("items"),
                &[
                    "id",
                    "name",
                    "client_id",
                    "client_type",
                    "allow_everyone",
                    "paused",
                ],
            );
        }
        SsoAppsCmd::Get { app } => {
            let id = sso_app_id(c, &app).await?;
            ctx.out.object(&c.get(&path(&id), &[]).await?);
        }
        SsoAppsCmd::Create { name, fields } => {
            let mut body = Map::new();
            body.insert("name".into(), json!(name));
            fields.apply(c, &mut body).await?;
            for k in ["client_type", "auth_method"] {
                if !body.contains_key(k) {
                    bail!("--{} is required", k.replace('_', "-"));
                }
            }
            if !body.contains_key("redirect_uris") {
                bail!("--redirect-uri is required");
            }
            show_client_secret(ctx, &c.post("sso/apps", &Value::Object(body)).await?);
        }
        SsoAppsCmd::Update { app, name, fields } => {
            let id = sso_app_id(c, &app).await?;
            // The server replaces the whole app: start from what it has now.
            let Value::Object(mut body) = c.get(&path(&id), &[]).await? else {
                bail!("unexpected answer for SSO app {app}");
            };
            body.remove("secrets");
            if let Some(n) = name {
                body.insert("name".into(), json!(n));
            }
            fields.apply(c, &mut body).await?;
            let v = c
                .call(Method::PUT, &path(&id), &[], Some(&Value::Object(body)))
                .await?;
            ctx.out.object(&v);
        }
        SsoAppsCmd::Delete { app, yes } => {
            let id = sso_app_id(c, &app).await?;
            confirm(yes, &format!("Delete SSO app {app}"), "delete")?;
            ctx.out.object(&c.delete(&path(&id)).await?);
        }
        SsoAppsCmd::AddSecret { app } => {
            let id = sso_app_id(c, &app).await?;
            let v = c
                .post(&format!("{}/secrets", path(&id)), &json!({}))
                .await?;
            show_client_secret(ctx, &v);
        }
        SsoAppsCmd::RevokeSecret { app, secret, yes } => {
            let id = sso_app_id(c, &app).await?;
            confirm(yes, &format!("Revoke client secret {secret}"), "revoke")?;
            ctx.out.object(
                &c.delete(&format!("{}/secrets/{}", path(&id), seg(&secret)))
                    .await?,
            );
        }
        SsoAppsCmd::RevokeTokens { app, yes } => {
            let id = sso_app_id(c, &app).await?;
            confirm(yes, &format!("End every token of SSO app {app}"), "revoke")?;
            ctx.out.object(
                &c.post(&format!("{}/revoke-tokens", path(&id)), &json!({}))
                    .await?,
            );
        }
    }
    Ok(())
}

// ---- mydmctl saml ------------------------------------------------------------------------------

#[derive(Subcommand)]
pub(super) enum SamlCmd {
    /// The SAML identity provider, MyDM's entity ID and answer address, and its keys.
    Show,
    /// Save the SAML identity provider (replaces an OpenID Connect one). Options not given keep
    /// their saved value; the metadata is read again either way.
    Set(Box<SamlSet>),
    /// Read the identity provider's metadata from its address again now.
    Refresh,
    /// MyDM's own SAML signing keys (in its SP metadata).
    #[command(subcommand, alias = "key")]
    Keys(SamlKeysCmd),
}

#[derive(Args)]
pub(super) struct SamlSet {
    /// HTTPS address of the identity provider's metadata (read now and every day).
    #[arg(long, conflicts_with = "metadata_file")]
    metadata_url: Option<String>,
    /// Or the metadata itself, from a file (- for stdin).
    #[arg(long, value_name = "FILE")]
    metadata_file: Option<PathBuf>,
    /// The identity provider's entity ID, when the metadata describes several.
    #[arg(long)]
    idp_entity_id: Option<String>,
    /// MyDM's entity ID (default from the console's address).
    #[arg(long)]
    sp_entity_id: Option<String>,
    /// MyDM's answer address (default from the console's address).
    #[arg(long)]
    acs_url: Option<String>,
    /// Attribute with the person's groups (default `groups`).
    #[arg(long)]
    groups_attribute: Option<String>,
    /// Attribute with the person's app roles (default `roles`).
    #[arg(long)]
    roles_attribute: Option<String>,
    /// sub (the user ID attribute or NameID) or entra_oid.
    #[arg(long)]
    subject_mode: Option<String>,
    /// Attribute with the person's ID; empty: the NameID.
    #[arg(long)]
    user_id_attribute: Option<String>,
    #[arg(long)]
    email_attribute: Option<String>,
    #[arg(long)]
    name_attribute: Option<String>,
    /// Encrypted assertions: accept them, offer MyDM's certificate for them in its metadata, or
    /// require them (plain ones are then refused).
    #[arg(long, value_parser = ["accept", "offer", "require"])]
    assertion_encryption: Option<String>,
    /// GROUP=ROLE: members of the group (or holders of the app role) get the console role
    /// (repeat). Replaces the saved mappings.
    #[arg(long = "role-mapping", value_name = "GROUP=ROLE")]
    role_mappings: Vec<String>,
    /// Role mappings as JSON (with device group scopes): inline, @file or -. Replaces the saved ones.
    #[arg(long, value_name = "JSON", conflicts_with = "role_mappings")]
    role_mappings_json: Option<String>,
    /// An extra identity provider certificate (PEM or base64 DER file), e.g. the next one
    /// during a change (repeat). Added to the ones added before.
    #[arg(long = "certificate-file", value_name = "FILE")]
    certificate_files: Vec<PathBuf>,
    /// Forget the certificates added by hand (the metadata's stay).
    #[arg(long)]
    clear_certificates: bool,
}

#[derive(Subcommand)]
pub(super) enum SamlKeysCmd {
    /// MyDM's SAML signing keys and certificates.
    List,
    /// Make the next key; it is published in the metadata before it is used.
    Next,
    /// Sign with the next key from now on.
    Activate { kid: String },
    /// Take a retiring key out of the metadata.
    Retire {
        kid: String,
        #[arg(long)]
        yes: bool,
    },
}

/// `GROUP=ROLE` as a role mapping.
fn role_mapping(s: &str) -> Result<Value> {
    let (g, r) = s
        .rsplit_once('=')
        .filter(|(g, r)| !g.trim().is_empty() && !r.trim().is_empty())
        .ok_or_else(|| anyhow!("--role-mapping wants GROUP=ROLE, got {s:?}"))?;
    Ok(json!({"group": g.trim(), "role": role_key(r.trim()).map_err(|e| anyhow!(e))?}))
}

/// The body of `PUT /api/v1/saml`: the options given over the saved provider (`saved`, the
/// `provider` of `GET /api/v1/saml`, or null).
fn saml_body(s: SamlSet, saved: &Value) -> Result<Value> {
    let keep = |k: &str| saved[k].as_str().map(str::to_string);
    let metadata_xml = match &s.metadata_file {
        Some(f) => Some(read_text(&f.to_string_lossy())?),
        None => None,
    };
    // The saved issuer only picks the entity in the same metadata: a new address or a file may
    // describe another identity provider, which the server then finds by itself.
    let same_source = metadata_xml.is_none()
        && s.metadata_url
            .as_deref()
            .is_none_or(|u| Some(u) == saved["saml_metadata_url"].as_str());
    let metadata_url = match (&s.metadata_url, &metadata_xml) {
        (Some(u), _) => Some(u.clone()),
        (None, Some(_)) => None,
        (None, None) => Some(keep("saml_metadata_url").ok_or_else(|| {
            if saved.is_null() {
                anyhow!("give --metadata-url or --metadata-file")
            } else {
                anyhow!("the saved metadata was pasted, not fetched: give --metadata-file again")
            }
        })?),
    };
    let role_mappings = if let Some(j) = &s.role_mappings_json {
        match json_arg(j)? {
            v @ Value::Array(_) => v,
            _ => bail!("--role-mappings-json must be a JSON array"),
        }
    } else if !s.role_mappings.is_empty() {
        Value::Array(
            s.role_mappings
                .iter()
                .map(|m| role_mapping(m))
                .collect::<Result<_>>()?,
        )
    } else if saved["role_mappings"].is_array() {
        saved["role_mappings"].clone()
    } else {
        json!([])
    };
    // Certificates added by hand before stay unless cleared; the metadata's come with it.
    let mut certificates: Vec<String> = if s.clear_certificates {
        vec![]
    } else {
        saved["saml_idp_certs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["source"] == json!("manual"))
            .filter_map(|c| c["der"].as_str().map(str::to_string))
            .collect()
    };
    for f in &s.certificate_files {
        certificates.push(read_text(&f.to_string_lossy())?);
    }
    let mut body = Map::new();
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            body.insert(k.into(), json!(v));
        }
    };
    put("metadata_url", metadata_url);
    put("metadata_xml", metadata_xml);
    put(
        "idp_entity_id",
        s.idp_entity_id
            .or_else(|| same_source.then(|| keep("issuer")).flatten()),
    );
    put(
        "sp_entity_id",
        s.sp_entity_id.or_else(|| keep("sp_entity_id")),
    );
    put("acs_url", s.acs_url.or_else(|| keep("acs_url")));
    put(
        "groups_attribute",
        s.groups_attribute.or_else(|| keep("groups_attribute")),
    );
    put(
        "roles_attribute",
        s.roles_attribute.or_else(|| keep("roles_attribute")),
    );
    put(
        "subject_mode",
        s.subject_mode.or_else(|| keep("subject_mode")),
    );
    put(
        "user_id_attribute",
        s.user_id_attribute.or_else(|| keep("user_id_attribute")),
    );
    put(
        "email_attribute",
        s.email_attribute.or_else(|| keep("email_attribute")),
    );
    put(
        "name_attribute",
        s.name_attribute.or_else(|| keep("name_attribute")),
    );
    put(
        "assertion_encryption",
        s.assertion_encryption
            .or_else(|| keep("assertion_encryption")),
    );
    body.insert("role_mappings".into(), role_mappings);
    body.insert("certificates".into(), json!(certificates));
    Ok(Value::Object(body))
}

pub(super) async fn saml(ctx: &Ctx, cmd: SamlCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        SamlCmd::Show => ctx.out.object(&c.get("saml", &[]).await?),
        SamlCmd::Set(s) => {
            let saved = c.get("saml", &[]).await?;
            let body = saml_body(*s, &saved["provider"])?;
            let v = c.call(Method::PUT, "saml", &[], Some(&body)).await?;
            ctx.out.object(&v);
        }
        SamlCmd::Refresh => ctx.out.object(&c.post("saml/refresh", &json!({})).await?),
        SamlCmd::Keys(k) => match k {
            SamlKeysCmd::List => {
                let v = c.get("saml/sp-keys", &[]).await?;
                ctx.out.list(
                    &v,
                    Some("items"),
                    &["kid", "status", "certificate_sha256", "not_after"],
                );
            }
            SamlKeysCmd::Next => ctx
                .out
                .object(&c.post("saml/sp-keys/next", &json!({})).await?),
            SamlKeysCmd::Activate { kid } => {
                let v = c
                    .post(&format!("saml/sp-keys/{}/activate", seg(&kid)), &json!({}))
                    .await?;
                ctx.out
                    .list(&v, Some("items"), &["kid", "status", "not_after"]);
            }
            SamlKeysCmd::Retire { kid, yes } => {
                confirm(yes, &format!("Retire SAML signing key {kid}"), "retire")?;
                let v = c
                    .post(&format!("saml/sp-keys/{}/retire", seg(&kid)), &json!({}))
                    .await?;
                ctx.out
                    .list(&v, Some("items"), &["kid", "status", "not_after"]);
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(args: &[&str]) -> SamlSet {
        #[derive(Parser)]
        struct T {
            #[command(flatten)]
            s: SamlSet,
        }
        let mut a = vec!["t"];
        a.extend_from_slice(args);
        T::parse_from(a).s
    }

    #[test]
    fn saml_set_keeps_what_is_not_given() {
        let saved = json!({
            "issuer": "https://idp.example/", "sp_entity_id": "https://mdm.example/api/v1/saml/metadata",
            "acs_url": "https://mdm.example/api/v1/saml/acs", "groups_attribute": "memberOf",
            "roles_attribute": "roles", "subject_mode": "sub", "user_id_attribute": "",
            "email_attribute": "mail", "name_attribute": "cn", "assertion_encryption": "offer",
            "saml_metadata_url": "https://idp.example/metadata",
            "role_mappings": [{"group": "it", "role": "admin", "device_group_ids": ["g1"]}],
            "saml_idp_certs": [{"der": "AAA", "source": "metadata"}, {"der": "BBB", "source": "manual"}]
        });
        let b = saml_body(set(&["--email-attribute", "email"]), &saved).unwrap();
        assert_eq!(b["metadata_url"], "https://idp.example/metadata");
        assert_eq!(b["idp_entity_id"], "https://idp.example/");
        assert_eq!(b["groups_attribute"], "memberOf");
        assert_eq!(b["email_attribute"], "email");
        assert_eq!(b["user_id_attribute"], "");
        assert_eq!(b["assertion_encryption"], "offer");
        let r = saml_body(set(&["--assertion-encryption", "require"]), &saved).unwrap();
        assert_eq!(r["assertion_encryption"], "require");
        // Mappings with their device group scopes, and the certificate added by hand, stay.
        assert_eq!(b["role_mappings"], saved["role_mappings"]);
        assert_eq!(b["certificates"], json!(["BBB"]));

        let b = saml_body(
            set(&[
                "--role-mapping",
                "helpdesk=helpdesk",
                "--clear-certificates",
            ]),
            &saved,
        )
        .unwrap();
        assert_eq!(
            b["role_mappings"],
            json!([{"group": "helpdesk", "role": "helpdesk"}])
        );
        assert_eq!(b["certificates"], json!([]));
    }

    #[test]
    fn saml_set_forgets_the_issuer_for_other_metadata() {
        let saved = json!({"issuer": "https://old-idp.example/",
                           "saml_metadata_url": "https://old-idp.example/metadata"});
        // Same address (given again or not): the saved entity is still asked for.
        let b = saml_body(set(&[]), &saved).unwrap();
        assert_eq!(b["idp_entity_id"], "https://old-idp.example/");
        let b = saml_body(
            set(&["--metadata-url", "https://old-idp.example/metadata"]),
            &saved,
        )
        .unwrap();
        assert_eq!(b["idp_entity_id"], "https://old-idp.example/");
        // Another address or a file: the server finds the entity in the new metadata.
        let b = saml_body(
            set(&["--metadata-url", "https://new-idp.example/metadata"]),
            &saved,
        )
        .unwrap();
        assert!(b.get("idp_entity_id").is_none(), "{b}");
        let f = std::env::temp_dir().join(format!("mdmctl-md-{}.xml", std::process::id()));
        std::fs::write(&f, "<EntityDescriptor/>").unwrap();
        let b = saml_body(set(&["--metadata-file", &f.display().to_string()]), &saved).unwrap();
        std::fs::remove_file(&f).ok();
        assert!(b.get("idp_entity_id").is_none(), "{b}");
        assert!(b.get("metadata_url").is_none(), "{b}");
        // Named explicitly: always sent.
        let b = saml_body(
            set(&[
                "--metadata-url",
                "https://new-idp.example/metadata",
                "--idp-entity-id",
                "https://new-idp.example/",
            ]),
            &saved,
        )
        .unwrap();
        assert_eq!(b["idp_entity_id"], "https://new-idp.example/");
    }

    #[test]
    fn saml_set_needs_metadata_the_first_time() {
        let e = saml_body(set(&[]), &Value::Null).unwrap_err();
        assert!(e.to_string().contains("--metadata-url"), "{e}");
        // Pasted metadata isn't returned by the server, so it must be given again.
        let e = saml_body(set(&[]), &json!({"issuer": "x"})).unwrap_err();
        assert!(e.to_string().contains("--metadata-file"), "{e}");
        assert!(saml_body(set(&["--role-mapping", "nope"]), &Value::Null).is_err());
    }
}
