// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux sign-in with directory accounts (contract §39; docs/design/identity-sso-and-sign-in-security.md,
//! "Linux sign-in"): the setting `linux.directory_signin@1`, its checks, and the configuration
//! files the agent writes for each provider (Himmelblau, authd, SSSD's `idp` provider). Pure
//! functions, so the agent and the server's tests share them; the agent does the installing.
//!
//! MyDM doesn't talk to the directory itself: it installs and configures a maintained client.
//! Only accounts the provider resolves are directory accounts; local accounts keep working first
//! (`files` stays first in NSS), so a provider that can't reach its directory never locks out
//! a local account.

use serde::{Deserialize, Serialize};

pub const SETTING_TYPE: &str = "linux.directory_signin@1";
/// Inventory section: which accounts the device knows and which provider made them.
pub const SECTION: &str = "directory_accounts";
/// Marker of the PAM blocks that keep directory accounts out of sign-in paths the setting
/// doesn't allow (sshd unless `ssh`, greeters not listed).
pub const BLOCK_BEGIN: &str =
    "# BEGIN MyDM directory sign-in (managed by the MyDM agent; do not edit)";
pub const BLOCK_END: &str = "# END MyDM directory sign-in";
/// Lines of that block: local accounts (in /etc/passwd) pass, everyone else is refused.
pub const BLOCK_LINES: &[&str] = &[
    "account [success=1 default=ignore] pam_localuser.so",
    "account requisite pam_deny.so",
];
/// The sudoers rule for `admin_groups`.
pub const SUDOERS_FILE: &str = "/etc/sudoers.d/mydm-directory-signin";
/// Header of every file the agent writes.
pub const HEADER: &str =
    "# Written by the MyDM agent (linux.directory_signin@1); changes here are put back.";
/// Most entries in a list field, and the longest value.
pub const MAX_LIST: usize = 200;
pub const MAX_VALUE: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    #[default]
    Himmelblau,
    Authd,
    SssdIdp,
    #[serde(other)]
    Unknown,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Himmelblau => "himmelblau",
            Provider::Authd => "authd",
            Provider::SssdIdp => "sssd_idp",
            Provider::Unknown => "unknown",
        }
    }
    /// The NSS module the provider answers through (`/etc/nsswitch.conf`).
    pub fn nss_module(self) -> &'static str {
        match self {
            Provider::Himmelblau => "himmelblau",
            Provider::Authd => "authd",
            Provider::SssdIdp | Provider::Unknown => "sss",
        }
    }
    /// The PAM module, as it appears in pam-auth-update profiles.
    pub fn pam_module(self) -> &'static str {
        match self {
            Provider::Himmelblau => "pam_himmelblau.so",
            Provider::Authd => "pam_authd",
            Provider::SssdIdp | Provider::Unknown => "pam_sss.so",
        }
    }
    /// systemd units restarted after the configuration changes.
    pub fn services(self) -> &'static [&'static str] {
        match self {
            Provider::Himmelblau => &["himmelblaud", "himmelblaud-tasks"],
            Provider::Authd => &["authd"],
            Provider::SssdIdp | Provider::Unknown => &["sssd"],
        }
    }
}

/// Who the directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Idp {
    /// Microsoft Entra ID: `tenant`.
    #[default]
    Entra,
    /// Any OpenID Connect provider (Keycloak and others): `issuer`. For `sssd_idp` only Keycloak.
    Oidc,
    #[serde(other)]
    Unknown,
}

/// Sign-in paths a directory account may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Greeter {
    Gdm,
    Sddm,
    Lightdm,
    /// The text console (`login`).
    Console,
    #[serde(other)]
    Unknown,
}

impl Greeter {
    /// The PAM services of this sign-in path.
    pub fn pam_services(self) -> &'static [&'static str] {
        match self {
            Greeter::Gdm => &["gdm-password"],
            Greeter::Sddm => &["sddm"],
            Greeter::Lightdm => &["lightdm"],
            Greeter::Console => &["login"],
            Greeter::Unknown => &[],
        }
    }
}

pub const ALL_GREETERS: &[Greeter] = &[
    Greeter::Gdm,
    Greeter::Sddm,
    Greeter::Lightdm,
    Greeter::Console,
];

/// A package from the content store (cached by the agent, which adds `local_path`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct File {
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
}

fn yes() -> bool {
    true
}
fn default_home() -> String {
    "/home/%u".into()
}
fn default_shell() -> String {
    "/bin/bash".into()
}
fn default_greeters() -> Vec<Greeter> {
    ALL_GREETERS.to_vec()
}

/// `linux.directory_signin@1` (schema `schema/settings/linux.directory_signin@1.schema.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default)]
    pub provider: Provider,
    #[serde(default)]
    pub idp: Idp,
    /// Entra: the tenant's domain (`contoso.com`) or tenant ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// OIDC: the issuer URL exactly as the provider announces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The app registration (client ID) the provider signs in with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `sssd_idp` only: the client secret SSSD uses to look accounts up. It travels in the
    /// signed policy (visible to policy readers) and lands in `/etc/sssd/sssd.conf` (mode 0600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Who may sign in: user names (UPNs). Empty with `allowed_groups` empty = everyone the
    /// directory knows (Himmelblau, SSSD) or only the first person (authd's `OWNER`).
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// Who may sign in: groups (Entra: object IDs). Not for `authd`.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Groups whose members get sudo rights (as NSS names them).
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Home directory, `<directory>/%u` (`%u` = the account name).
    #[serde(default = "default_home")]
    pub home_template: String,
    #[serde(default = "default_shell")]
    pub shell: String,
    /// How long a person can sign in without reaching the directory (0 = the provider's own
    /// default). SSSD: `offline_credentials_expiration`; Himmelblau: offline break-glass TTL.
    #[serde(default)]
    pub offline_days: u32,
    #[serde(default = "default_greeters")]
    pub greeters: Vec<Greeter>,
    /// Allow directory accounts over SSH. Off: sshd lets only local accounts in.
    #[serde(default)]
    pub ssh: bool,
    /// Himmelblau: Hello-style PIN after the first sign-in.
    #[serde(default = "yes")]
    pub hello_pin: bool,
    /// An account looked up after configuring (`getent passwd`), to check the provider works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_user: Option<String>,
    /// Packages from the content store installed before the distribution's own.
    #[serde(default)]
    pub files: Vec<File>,
    /// Remove the packages the agent installed when the setting is dropped.
    #[serde(default = "yes")]
    pub remove_packages: bool,
}

impl Default for Setting {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

/// A value that goes into a configuration line: no line breaks, no control characters, no `#`
/// or `;` (comment starters in these INI files), not too long.
fn plain(field: &str, v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > MAX_VALUE {
        return Err(format!("`{field}` must be 1 to {MAX_VALUE} characters"));
    }
    if v.chars()
        .any(|c| c.is_control() || matches!(c, '#' | ';' | '\\' | '"'))
    {
        return Err(format!(
            "`{field}` contains a character that isn't allowed (line breaks, #, ;, \\ or \")"
        ));
    }
    Ok(())
}

/// A user or group name for allow lists and sudoers: letters, digits and `. _ - @ ' '`, the
/// characters UPNs, Entra object IDs and group names use. No `,` (list separator), `%` or `:`.
pub fn valid_name(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_VALUE
        && !v.starts_with(['-', ' '])
        && !v.ends_with(' ')
        && v.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ' '))
}

/// The directory part of `home_template` (`/home` for `/home/%u`).
pub fn home_base(template: &str) -> Option<&str> {
    let base = template.strip_suffix("/%u")?;
    (base.starts_with('/')
        && !base.contains('%')
        && !base.contains("..")
        && base.len() > 1
        && plain("home_template", base).is_ok())
    .then_some(base)
}

fn https_url(v: &str) -> bool {
    v.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
}

/// Check a setting the way the agent does before it touches anything.
pub fn validate(s: &Setting) -> Result<(), String> {
    if s.provider == Provider::Unknown {
        return Err("unknown `provider`".into());
    }
    match s.idp {
        Idp::Entra => {
            let t = s.tenant.as_deref().unwrap_or("");
            plain("tenant", t).map_err(|_| "`tenant` is required for Entra ID".to_string())?;
            if t.contains(['/', ' ']) {
                return Err("`tenant` is a domain or a tenant ID".into());
            }
        }
        Idp::Oidc => {
            let i = s.issuer.as_deref().unwrap_or("");
            plain("issuer", i)?;
            if !https_url(i) {
                return Err("`issuer` must be an https:// URL".into());
            }
            if s.provider == Provider::SssdIdp && keycloak_admin_base(i).is_none() {
                return Err(
                    "SSSD's idp provider supports Keycloak only: `issuer` must end in /realms/<realm>"
                        .into(),
                );
            }
        }
        Idp::Unknown => return Err("unknown `idp`".into()),
    }
    if let Some(c) = &s.client_id {
        plain("client_id", c)?;
    }
    if s.provider != Provider::Himmelblau && s.client_id.is_none() {
        return Err("`client_id` is required for authd and SSSD".into());
    }
    match (&s.client_secret, s.provider) {
        (Some(_), p) if p != Provider::SssdIdp => {
            return Err("`client_secret` is only for sssd_idp".into())
        }
        (Some(c), _) => plain("client_secret", c)?,
        (None, Provider::SssdIdp) => {
            return Err("`client_secret` is required for sssd_idp (account lookups)".into())
        }
        _ => {}
    }
    for (field, list) in [
        ("allowed_users", &s.allowed_users),
        ("allowed_groups", &s.allowed_groups),
        ("admin_groups", &s.admin_groups),
    ] {
        if list.len() > MAX_LIST {
            return Err(format!("`{field}` has more than {MAX_LIST} entries"));
        }
        if let Some(bad) = list.iter().find(|v| !valid_name(v)) {
            return Err(format!("`{field}`: `{bad}` is not a valid name"));
        }
    }
    if s.provider == Provider::Authd && !s.allowed_groups.is_empty() {
        return Err("authd allows users only: use `allowed_users`".into());
    }
    if home_base(&s.home_template).is_none() {
        return Err("`home_template` must be an absolute directory followed by /%u".into());
    }
    plain("shell", &s.shell)?;
    if !s.shell.starts_with('/') || s.shell.contains(' ') {
        return Err("`shell` must be an absolute path".into());
    }
    if s.offline_days > 365 {
        return Err("`offline_days` is at most 365".into());
    }
    if s.greeters.contains(&Greeter::Unknown) {
        return Err("unknown entry in `greeters`".into());
    }
    if let Some(u) = &s.verify_user {
        if !valid_name(u) || u.contains(' ') {
            return Err("`verify_user` is not a valid account name".into());
        }
    }
    for f in &s.files {
        if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("`files`: each package needs its sha256".into());
        }
        let ext = f.name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("deb" | "rpm")) {
            return Err(format!("`files`: {} is not a .deb or .rpm", f.name));
        }
    }
    Ok(())
}

/// Keycloak's admin REST base for SSSD (`keycloak:https://host/admin/realms/<realm>`) from the
/// realm's issuer (`https://host/realms/<realm>`).
pub fn keycloak_admin_base(issuer: &str) -> Option<String> {
    let i = issuer.trim_end_matches('/');
    let (host, realm) = i.rsplit_once("/realms/")?;
    (!realm.is_empty() && !realm.contains('/') && https_url(host))
        .then(|| format!("{host}/admin/realms/{realm}"))
}

fn joined(a: &[String], b: &[String]) -> String {
    a.iter().chain(b).cloned().collect::<Vec<_>>().join(",")
}

/// `/etc/himmelblau/himmelblau.conf`.
pub fn himmelblau_conf(s: &Setting) -> String {
    let mut out = vec![HEADER.to_string(), "[global]".to_string()];
    match s.idp {
        Idp::Oidc => {
            if let Some(i) = &s.issuer {
                out.push(format!("oidc_issuer_url = {i}"));
            }
            // People sign in with their UPN (as `allowed_users` names them). Without this
            // Himmelblau names the account from userinfo's `preferred_username`, which a password
            // grant without the `profile` scope lacks: it then falls back to the subject ID and
            // refuses the sign-in ("does not match requested user").
            out.push("oidc_account_id_claims = upn,email,preferred_username".into());
        }
        _ => {
            if let Some(t) = &s.tenant {
                out.push(format!("domain = {t}"));
            }
        }
    }
    if let Some(c) = &s.client_id {
        out.push(format!("app_id = {c}"));
    }
    let allow = joined(&s.allowed_users, &s.allowed_groups);
    if !allow.is_empty() {
        out.push(format!("pam_allow_groups = {allow}"));
    }
    let base = home_base(&s.home_template).unwrap_or("/home");
    out.push(format!("home_prefix = {base}/"));
    out.push("home_attr = SPN".into());
    out.push("home_alias = SPN".into());
    out.push(format!("shell = {}", s.shell));
    out.push("use_etc_skel = true".into());
    out.push(format!("enable_hello = {}", s.hello_pin));
    if s.offline_days > 0 {
        out.push(String::new());
        out.push("[offline_breakglass]".into());
        out.push("enabled = true".into());
        out.push(format!("ttl = {}d", s.offline_days));
    }
    out.join("\n") + "\n"
}

/// The authd broker for this setting: snap name and its config file name.
pub fn authd_broker(s: &Setting) -> (&'static str, &'static str) {
    match s.idp {
        Idp::Oidc => ("authd-oidc", "oidc"),
        _ => ("authd-msentraid", "msentraid"),
    }
}

/// authd's broker file (`/var/snap/<broker>/current/broker.conf`).
pub fn authd_broker_conf(s: &Setting) -> String {
    let issuer = match s.idp {
        Idp::Oidc => s.issuer.clone().unwrap_or_default(),
        _ => format!(
            "https://login.microsoftonline.com/{}/v2.0",
            s.tenant.as_deref().unwrap_or_default()
        ),
    };
    let allowed = if s.allowed_users.is_empty() {
        "OWNER".to_string()
    } else {
        s.allowed_users.join(",")
    };
    let mut out = vec![
        HEADER.to_string(),
        "[oidc]".into(),
        format!("issuer = {issuer}"),
        format!("client_id = {}", s.client_id.as_deref().unwrap_or_default()),
        String::new(),
        "[users]".into(),
        format!("allowed_users = {allowed}"),
        format!(
            "home_base_dir = {}",
            home_base(&s.home_template).unwrap_or("/home")
        ),
    ];
    if s.idp == Idp::Entra {
        out.push(String::new());
        out.push("[msentraid]".into());
        out.push("register_device = false".into());
    }
    out.join("\n") + "\n"
}

/// `/etc/sssd/sssd.conf` (mode 0600) for SSSD's `idp` provider.
/// Seconds SSSD's `oidc_child` may take for one request, the device code poll included.
pub const IDP_REQUEST_TIMEOUT: u32 = 60;

pub fn sssd_conf(s: &Setting) -> String {
    let secret = s.client_secret.as_deref().unwrap_or_default();
    let client = s.client_id.as_deref().unwrap_or_default();
    let mut out = vec![
        HEADER.to_string(),
        "[sssd]".into(),
        "services = nss, pam".into(),
        "domains = mydm".into(),
        String::new(),
        "[domain/mydm]".into(),
        "id_provider = idp".into(),
        "auth_provider = idp".into(),
    ];
    match s.idp {
        Idp::Oidc => {
            let issuer = s
                .issuer
                .as_deref()
                .unwrap_or_default()
                .trim_end_matches('/');
            let base = keycloak_admin_base(issuer).unwrap_or_default();
            out.push(format!("idp_type = keycloak:{base}"));
            out.push(format!(
                "idp_token_endpoint = {issuer}/protocol/openid-connect/token"
            ));
            out.push(format!(
                "idp_device_auth_endpoint = {issuer}/protocol/openid-connect/auth/device"
            ));
            out.push(format!(
                "idp_userinfo_endpoint = {issuer}/protocol/openid-connect/userinfo"
            ));
            out.push("idp_id_scope = profile".into());
        }
        _ => {
            let t = s.tenant.as_deref().unwrap_or_default();
            out.push("idp_type = entra_id".into());
            out.push(format!(
                "idp_token_endpoint = https://login.microsoftonline.com/{t}/oauth2/v2.0/token"
            ));
            out.push(format!(
                "idp_device_auth_endpoint = https://login.microsoftonline.com/{t}/oauth2/v2.0/devicecode"
            ));
            out.push("idp_userinfo_endpoint = https://graph.microsoft.com/v1.0/me".into());
            out.push("idp_id_scope = https://graph.microsoft.com/.default".into());
        }
    }
    out.push("idp_auth_scope = openid profile email".into());
    out.push(format!("idp_client_id = {client}"));
    out.push(format!("idp_client_secret = {secret}"));
    out.push("cache_credentials = true".into());
    // SSSD's default of 10 s ends the device code sign-in while it still polls the token
    // endpoint, and the person sees an authentication failure.
    out.push(format!("idp_request_timeout = {IDP_REQUEST_TIMEOUT}"));
    out.push(format!("override_homedir = {}", s.home_template));
    out.push(format!("default_shell = {}", s.shell));
    if !s.allowed_users.is_empty() || !s.allowed_groups.is_empty() {
        out.push("access_provider = simple".into());
        if !s.allowed_users.is_empty() {
            out.push(format!(
                "simple_allow_users = {}",
                s.allowed_users.join(", ")
            ));
        }
        if !s.allowed_groups.is_empty() {
            out.push(format!(
                "simple_allow_groups = {}",
                s.allowed_groups.join(", ")
            ));
        }
    }
    if s.offline_days > 0 {
        out.push(String::new());
        out.push("[pam]".into());
        out.push(format!(
            "offline_credentials_expiration = {}",
            s.offline_days
        ));
    }
    out.join("\n") + "\n"
}

/// The sudoers rule for `admin_groups`, or `None` when there are none. Names are quoted
/// as a whole (`"%Linux admins"`; visudo refuses `%"…"`), so spaces work; [`valid_name`] keeps quotes and backslashes out.
pub fn sudoers_rule(s: &Setting) -> Option<String> {
    if s.admin_groups.is_empty() {
        return None;
    }
    let mut out = vec![HEADER.to_string()];
    for g in &s.admin_groups {
        out.push(format!("\"%{g}\" ALL=(ALL:ALL) ALL"));
    }
    Some(out.join("\n") + "\n")
}

/// The PAM services directory accounts must stay out of: sshd unless `ssh`, and the greeters
/// not listed.
pub fn blocked_services(s: &Setting) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = ALL_GREETERS
        .iter()
        .filter(|g| !s.greeters.contains(g))
        .flat_map(|g| g.pam_services().iter().copied())
        .collect();
    if !s.ssh {
        out.push("sshd");
    }
    out
}

/// Linux families the agent knows how to install and switch PAM on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// Debian, Ubuntu: apt, pam-auth-update, nsswitch.conf.
    Debian,
    /// Fedora, RHEL, Rocky, Alma: dnf, authselect.
    Rhel,
    /// openSUSE, SLES: zypper, pam-config, nsswitch.conf.
    Suse,
    #[serde(other)]
    Other,
}

/// The family from `/etc/os-release` (`ID` and `ID_LIKE`).
pub fn family(os_release: &str) -> Family {
    let mut words = vec![];
    for l in os_release.lines() {
        if let Some(v) = l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")) {
            words.extend(
                v.trim_matches('"')
                    .split_whitespace()
                    .map(|w| w.to_ascii_lowercase()),
            );
        }
    }
    let has = |w: &str| words.iter().any(|x| x == w || x.starts_with(w));
    if has("debian") || has("ubuntu") {
        Family::Debian
    } else if has("suse") || has("opensuse") || has("sles") || has("sled") {
        Family::Suse
    } else if has("rhel") || has("fedora") || has("centos") || has("rocky") || has("almalinux") {
        Family::Rhel
    } else {
        Family::Other
    }
}

/// Distribution packages of a provider.
pub fn packages(p: Provider, f: Family, ssh: bool) -> Vec<&'static str> {
    match p {
        Provider::Himmelblau => {
            let mut v = vec!["himmelblau", "nss-himmelblau", "pam-himmelblau"];
            if ssh && f != Family::Suse {
                v.push("himmelblau-sshd-config");
            }
            v
        }
        // authd checks the local password it asks for with libpwquality, whose dictionary is in
        // cracklib-runtime; minimal Ubuntu servers lack it and every password then fails.
        Provider::Authd => vec!["authd", "cracklib-runtime"],
        Provider::SssdIdp => match f {
            Family::Debian => vec!["sssd", "sssd-idp", "libpam-sss", "libnss-sss"],
            // authselect's with-mkhomedir calls pam_oddjob_mkhomedir, which this package brings.
            Family::Rhel => vec!["sssd", "sssd-idp", "oddjob-mkhomedir"],
            _ => vec!["sssd", "sssd-idp"],
        },
        Provider::Unknown => vec![],
    }
}

/// The file with `module` added to the `passwd`, `group` (and for Himmelblau `shadow`) lines of
/// `/etc/nsswitch.conf`, after what is there (so `files` stays first). Returns the databases it
/// changed.
pub fn nsswitch_with(text: &str, module: &str, dbs: &[&str]) -> (String, Vec<String>) {
    let mut changed = vec![];
    let mut seen = vec![];
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            let Some((db, rest)) = l.split_once(':') else {
                return l.to_string();
            };
            let db_t = db.trim();
            if l.trim_start().starts_with('#') || !dbs.contains(&db_t) {
                return l.to_string();
            }
            seen.push(db_t.to_string());
            if rest.split_whitespace().any(|w| w == module) {
                return l.to_string();
            }
            changed.push(db_t.to_string());
            format!("{}: {} {module}", db_t, rest.trim())
        })
        .collect();
    for db in dbs {
        if !seen.iter().any(|s| s == db) {
            lines.push(format!("{db}: files {module}"));
            changed.push(db.to_string());
        }
    }
    let mut s = lines.join("\n");
    s.push('\n');
    (s, changed)
}

/// The file with `module` taken out of the given databases again (only those MyDM added it to).
pub fn nsswitch_without(text: &str, module: &str, dbs: &[String]) -> String {
    let mut s = text
        .lines()
        .map(|l| {
            let Some((db, rest)) = l.split_once(':') else {
                return l.to_string();
            };
            let db_t = db.trim();
            if l.trim_start().starts_with('#') || !dbs.iter().any(|d| d == db_t) {
                return l.to_string();
            }
            let words: Vec<&str> = rest.split_whitespace().filter(|w| *w != module).collect();
            format!("{db_t}: {}", words.join(" "))
        })
        .collect::<Vec<_>>()
        .join("\n");
    s.push('\n');
    s
}

/// The PAM file with the block that refuses non-local accounts, before its first `account`
/// line (or include of the account stack), or at the end.
pub fn pam_with_block(text: &str) -> String {
    let clean = pam_without_block(text);
    let block = std::iter::once(BLOCK_BEGIN)
        .chain(BLOCK_LINES.iter().copied())
        .chain(std::iter::once(BLOCK_END))
        .collect::<Vec<_>>()
        .join("\n");
    let lines: Vec<&str> = clean.lines().collect();
    let at = lines
        .iter()
        .position(|l| {
            let t = l.trim_start();
            t.starts_with("account")
                || t.starts_with("@include common-account")
                || t.starts_with("-account")
        })
        .unwrap_or(lines.len());
    let mut out: Vec<String> = lines[..at].iter().map(|s| s.to_string()).collect();
    out.push(block);
    out.extend(lines[at..].iter().map(|s| s.to_string()));
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// The PAM file without that block.
pub fn pam_without_block(text: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for l in text.lines() {
        if l.trim() == BLOCK_BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if l.trim() == BLOCK_END {
                inside = false;
            }
            continue;
        }
        out.push(l);
    }
    let mut s = out.join("\n");
    if text.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// One account in the inventory section [`SECTION`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<String>,
    /// `local` (in /etc/passwd), `mydm` (made by MyDM sign-in), or the provider that resolves
    /// it (`himmelblau`, `authd`, `sssd_idp`).
    pub source: String,
}

/// The inventory section [`SECTION`] (added 6 Dec 2026; older agents leave it out).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Section {
    /// The provider the setting configured, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Its package version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Its service is running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    /// People's accounts (uid 1000 and up), local and from the directory.
    #[serde(default)]
    pub accounts: Vec<Account>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entra() -> Setting {
        serde_json::from_value(json!({
            "provider": "himmelblau",
            "tenant": "contoso.com",
            "client_id": "11111111-2222-3333-4444-555555555555",
            "allowed_groups": ["aaaaaaaa-0000-0000-0000-000000000001"],
            "admin_groups": ["Linux admins"],
        }))
        .unwrap()
    }

    #[test]
    fn defaults_and_unknown_values() {
        let s: Setting = serde_json::from_value(json!({"tenant": "x.com"})).unwrap();
        assert_eq!(s.provider, Provider::Himmelblau);
        assert_eq!(s.home_template, "/home/%u");
        assert_eq!(s.greeters.len(), 4);
        assert!(!s.ssh && s.hello_pin && s.remove_packages);
        let u: Setting = serde_json::from_value(
            json!({"provider": "future", "idp": "saml", "greeters": ["xdm"], "new": 1}),
        )
        .unwrap();
        assert_eq!(u.provider, Provider::Unknown);
        assert_eq!(u.idp, Idp::Unknown);
        assert_eq!(u.greeters, vec![Greeter::Unknown]);
        assert!(validate(&u).is_err());
    }

    #[test]
    fn validation() {
        assert!(validate(&entra()).is_ok());
        let mut s = entra();
        s.tenant = None;
        assert!(validate(&s).unwrap_err().contains("tenant"));
        let mut s = entra();
        s.tenant = Some("contoso.com\n[global]".into());
        assert!(validate(&s).is_err());
        let mut s = entra();
        s.admin_groups = vec!["evil\" ALL=(ALL) NOPASSWD: ALL".into()];
        assert!(validate(&s).is_err());
        let mut s = entra();
        s.home_template = "/home/%u/../x".into();
        assert!(validate(&s).is_err());
        s.home_template = "relative/%u".into();
        assert!(validate(&s).is_err());
        s.home_template = "/srv/people/%u".into();
        assert!(validate(&s).is_ok());
        let mut s = entra();
        s.provider = Provider::Authd;
        assert!(validate(&s).unwrap_err().contains("users only"));
        s.allowed_groups.clear();
        assert!(validate(&s).is_ok());
        s.client_secret = Some("x".into());
        assert!(validate(&s).is_err());
        let mut s = entra();
        s.provider = Provider::SssdIdp;
        assert!(validate(&s).unwrap_err().contains("client_secret"));
        s.client_secret = Some("sec".into());
        assert!(validate(&s).is_ok());
        s.idp = Idp::Oidc;
        s.issuer = Some("https://sso.example/oidc".into());
        assert!(validate(&s).unwrap_err().contains("Keycloak"));
        s.issuer = Some("https://kc.example/realms/lab".into());
        assert!(validate(&s).is_ok());
        s.issuer = Some("http://kc.example/realms/lab".into());
        assert!(validate(&s).is_err());
        let mut s = entra();
        s.files = vec![File {
            sha256: "a".repeat(64),
            size: 1,
            name: "himmelblau.exe".into(),
            local_path: None,
        }];
        assert!(validate(&s).is_err());
        s.files[0].name = "himmelblau_3.0_amd64.deb".into();
        assert!(validate(&s).is_ok());
    }

    #[test]
    fn himmelblau_file() {
        let mut s = entra();
        s.offline_days = 7;
        let c = himmelblau_conf(&s);
        assert!(c.starts_with(HEADER));
        assert!(c.contains("[global]\ndomain = contoso.com\n"));
        assert!(!c.contains("oidc_account_id_claims"));
        assert!(c.contains("app_id = 11111111-2222-3333-4444-555555555555"));
        assert!(c.contains("pam_allow_groups = aaaaaaaa-0000-0000-0000-000000000001\n"));
        assert!(c.contains("home_prefix = /home/\n"));
        assert!(c.contains("shell = /bin/bash\n"));
        assert!(c.contains("enable_hello = true\n"));
        assert!(c.contains("[offline_breakglass]\nenabled = true\nttl = 7d\n"));
        s.idp = Idp::Oidc;
        s.issuer = Some("https://kc.example/realms/lab".into());
        let c = himmelblau_conf(&s);
        assert!(c.contains("oidc_issuer_url = https://kc.example/realms/lab\n"));
        assert!(c.contains("oidc_account_id_claims = upn,email,preferred_username\n"));
        assert!(!c.contains("domain ="));
    }

    #[test]
    fn authd_file() {
        let mut s = entra();
        s.provider = Provider::Authd;
        s.allowed_groups.clear();
        assert_eq!(authd_broker(&s), ("authd-msentraid", "msentraid"));
        let c = authd_broker_conf(&s);
        assert!(c.contains("issuer = https://login.microsoftonline.com/contoso.com/v2.0\n"));
        assert!(c.contains("allowed_users = OWNER\n"));
        assert!(c.contains("home_base_dir = /home\n"));
        s.allowed_users = vec!["ann@contoso.com".into(), "bo@contoso.com".into()];
        assert!(authd_broker_conf(&s).contains("allowed_users = ann@contoso.com,bo@contoso.com\n"));
        s.idp = Idp::Oidc;
        s.issuer = Some("https://kc.example/realms/lab".into());
        assert_eq!(authd_broker(&s).0, "authd-oidc");
        assert!(!authd_broker_conf(&s).contains("[msentraid]"));
    }

    #[test]
    fn sssd_file() {
        let mut s = entra();
        s.provider = Provider::SssdIdp;
        s.client_secret = Some("sec".into());
        s.offline_days = 3;
        let c = sssd_conf(&s);
        assert!(c.contains("domains = mydm\n"));
        assert!(c.contains("idp_type = entra_id\n"));
        assert!(c.contains("/contoso.com/oauth2/v2.0/devicecode\n"));
        assert!(c.contains("simple_allow_groups = aaaaaaaa-0000-0000-0000-000000000001\n"));
        assert!(c.contains("override_homedir = /home/%u\n"));
        assert!(c.contains("[pam]\noffline_credentials_expiration = 3\n"));
        s.idp = Idp::Oidc;
        s.issuer = Some("https://kc.example/realms/lab/".into());
        let c = sssd_conf(&s);
        assert!(c.contains("idp_type = keycloak:https://kc.example/admin/realms/lab\n"));
        assert!(c.contains(
            "idp_device_auth_endpoint = https://kc.example/realms/lab/protocol/openid-connect/auth/device\n"
        ));
    }

    #[test]
    fn sudoers_and_blocks() {
        let s = entra();
        assert_eq!(
            sudoers_rule(&s).unwrap(),
            format!("{HEADER}\n\"%Linux admins\" ALL=(ALL:ALL) ALL\n")
        );
        let mut n = entra();
        n.admin_groups.clear();
        assert!(sudoers_rule(&n).is_none());
        assert_eq!(blocked_services(&s), vec!["sshd"]);
        let mut g = entra();
        g.greeters = vec![Greeter::Gdm];
        g.ssh = true;
        assert_eq!(blocked_services(&g), vec!["sddm", "lightdm", "login"]);
    }

    #[test]
    fn families() {
        assert_eq!(family("ID=ubuntu\nID_LIKE=debian\n"), Family::Debian);
        assert_eq!(
            family("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"),
            Family::Rhel
        );
        assert_eq!(family("ID=fedora\n"), Family::Rhel);
        assert_eq!(
            family("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n"),
            Family::Suse
        );
        assert_eq!(family("ID=arch\n"), Family::Other);
        assert!(packages(Provider::Himmelblau, Family::Debian, true)
            .contains(&"himmelblau-sshd-config"));
        assert!(!packages(Provider::Himmelblau, Family::Debian, false)
            .contains(&"himmelblau-sshd-config"));
    }

    #[test]
    fn nsswitch_round_trip() {
        let orig = "# comment\npasswd:         files systemd\ngroup:          files systemd\nhosts: files dns\n";
        let (with, changed) = nsswitch_with(orig, "himmelblau", &["passwd", "group", "shadow"]);
        assert_eq!(changed, vec!["passwd", "group", "shadow"]);
        assert!(with.contains("passwd: files systemd himmelblau\n"));
        assert!(with.contains("shadow: files himmelblau\n"));
        let (again, none) = nsswitch_with(&with, "himmelblau", &["passwd", "group", "shadow"]);
        assert!(none.is_empty());
        assert_eq!(again, with);
        let back = nsswitch_without(&with, "himmelblau", &changed);
        assert!(back.contains("passwd: files systemd\n"));
        assert!(back.contains("hosts: files dns\n"));
        assert!(back.contains("shadow: files\n"));
    }

    #[test]
    fn pam_block_round_trip() {
        let sshd = "#%PAM-1.0\n@include common-auth\naccount required pam_nologin.so\n@include common-account\n";
        let with = pam_with_block(sshd);
        let i = with.find(BLOCK_BEGIN).unwrap();
        assert!(i < with.find("account required pam_nologin.so").unwrap());
        assert!(with.find("@include common-auth").unwrap() < i);
        assert_eq!(pam_with_block(&with), with);
        assert_eq!(pam_without_block(&with), sshd);
    }
}
