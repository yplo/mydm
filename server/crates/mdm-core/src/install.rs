// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One-line enrollment for Windows and Linux (PLAN.md, "One-line enrollment
//! scripts for Windows and Linux").
//!
//! The bootstrap scripts live at short, readable, fixed paths, the same file
//! for every tenant and group: `/mdm/install.sh` and `/mdm/install.ps1`
//! (current release), with versioned copies at `/mdm/v1/install.*` for pinned
//! automation. The console's one-liner downloads the script, checks its
//! SHA-256 (embedded in the command), and only then runs it. The enrollment
//! token and CA hash are passed only as arguments, never in a URL.

use crate::secrets::sha256_hex;
use serde::{Deserialize, Serialize};

pub const LINUX_SCRIPT: &str = include_str!("../scripts/install.sh");
pub const WINDOWS_SCRIPT: &str = include_str!("../scripts/install.ps1");

pub const LINUX_PATH: &str = "/mdm/install.sh";
pub const WINDOWS_PATH: &str = "/mdm/install.ps1";
pub const LINUX_PATH_V1: &str = "/mdm/v1/install.sh";
pub const WINDOWS_PATH_V1: &str = "/mdm/v1/install.ps1";
/// The scripts for commands that name the console where devices use `mydm-device.<console name>`
/// ([`Scripts::for_device_name`]). Paths of their own, so that commands copied before these
/// existed still find the script whose hash they carry.
pub const LINUX_PATH_V2: &str = "/mdm/v2/install.sh";
pub const WINDOWS_PATH_V2: &str = "/mdm/v2/install.ps1";

const LINUX_SLOT: &str = "MDM_PACKAGES=\"\"";
const WINDOWS_SLOT: &str = "$Packages = @{}";
/// Where [`Scripts::for_device_name`] adds its line: after the address was used as the default for
/// where packages come from.
const LINUX_SERVER_SLOT: &str = "[ -n \"$FROM\" ] || FROM=\"$SERVER\"\n";
const WINDOWS_SERVER_SLOT: &str = "if (-not $From) { $From = $Server }\n";
const WINDOWS_UNSIGNED_SLOT: &str = "$AllowUnsigned = $false";

/// The scripts as served, with the SHA-256 of every current agent package written in, so a
/// script only ever installs a package it knows by hash (PLAN.md, One-line enrollment scripts).
/// A new release changes the scripts, so an older copied one-liner fails its hash check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scripts {
    pub linux: String,
    pub windows: String,
}

impl Scripts {
    pub fn linux_sha256(&self) -> String {
        sha256_hex(self.linux.as_bytes())
    }
    pub fn windows_sha256(&self) -> String {
        sha256_hex(self.windows.as_bytes())
    }
    /// The same scripts for a `--server` that is the console's address: they put
    /// `mydm-device.` back for the agent, which needs it to check the server's certificate and
    /// finds the way through the console's name (docs/REVERSE-PROXY.md "With one DNS name").
    pub fn for_device_name(&self) -> Scripts {
        use crate::device_address::LABEL;
        let why = "# The agent gets the devices' own name, which needs no DNS record.\n";
        Scripts {
            linux: self.linux.replacen(
                LINUX_SERVER_SLOT,
                &format!(
                    "{LINUX_SERVER_SLOT}{why}SERVER=\"${{SERVER%%://*}}://{LABEL}.${{SERVER#*://}}\"\n"
                ),
                1,
            ),
            windows: self.windows.replacen(
                WINDOWS_SERVER_SLOT,
                &format!(
                    "{WINDOWS_SERVER_SLOT}{why}$Server = $Server -replace '://', '://{LABEL}.'\n"
                ),
                1,
            ),
        }
    }
}

/// A package key the scripts understand: `deb|rpm|suse|static|msi|pkg` `-` `x86_64|aarch64|i686`
/// (`pkg` = the FreeBSD package, docs/design/freebsd-agent.md)
/// (`i686` = 32-bit x86, the name `uname -m` and rpm use; Debian calls it `i386`), or the Linux
/// desktop add-on (`mdm-agent-desktop`: tray, status window) as `deb|rpm|suse` `-desktop-` arch.
pub fn is_package_key(k: &str) -> bool {
    // The agent for Windows 7, 8 and 8.1 (`msi-win7_x86_64`, `msi-win7_i686`): one token after
    // `msi-`, so servers from before it still accept agent indexes that list it (their check
    // wants `<kind>-<letters, digits, _>`) and simply leave it out of the script.
    if matches!(k, "msi-win7_x86_64" | "msi-win7_i686") {
        return true;
    }
    let Some((kind, arch)) = k.rsplit_once('-') else {
        return false;
    };
    matches!(arch, "x86_64" | "aarch64" | "i686")
        && matches!(
            kind,
            "deb"
                | "rpm"
                | "suse"
                | "static"
                | "msi"
                | "pkg"
                | "deb-desktop"
                | "rpm-desktop"
                | "suse-desktop"
        )
}

/// Whether a package key names the Linux desktop add-on rather than the agent itself.
pub fn is_desktop_addon(k: &str) -> bool {
    k.contains("-desktop-")
}

/// The desktops with an app of their own (docs/design/native-linux-apps.md).
pub const DESKTOP_APPS: [&str; 3] = ["gnome", "kde", "xfce"];

/// A package key of a desktop's own app: `<deb|rpm>-desktop-<gnome|kde|xfce>_<x86_64|aarch64>`.
/// The install scripts leave these out: the agent installs them once it runs. One token after
/// `desktop-`, so servers and release tools from before them accept an agent index that lists them
/// and don't take them for an agent without its desktop add-on.
pub fn is_desktop_app(k: &str) -> bool {
    let rest = k
        .strip_prefix("deb-desktop-")
        .or_else(|| k.strip_prefix("rpm-desktop-"));
    rest.and_then(|r| r.split_once('_'))
        .is_some_and(|(d, arch)| DESKTOP_APPS.contains(&d) && matches!(arch, "x86_64" | "aarch64"))
}

/// Render both scripts for `packages` (package key → SHA-256 hex). Invalid entries are skipped.
/// `allow_unsigned_msi`: install.ps1 takes an MSI without an Authenticode signature, with a
/// warning; its hash must match in any case, and a signature that isn't valid is always refused.
/// Services don't call this themselves but `mdm_db::apps::install_scripts`: the one-liner's hash
/// (mdm-api) and the served script (mdm-device) must come from the same inputs.
pub fn render(
    packages: &std::collections::BTreeMap<String, String>,
    allow_unsigned_msi: bool,
) -> Scripts {
    let ok = |k: &String, v: &String| {
        is_package_key(k) && v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())
    };
    let linux: Vec<String> = packages
        .iter()
        .filter(|(k, v)| ok(k, v) && !k.starts_with("msi-"))
        .map(|(k, v)| format!("{k}={}", v.to_ascii_lowercase()))
        .collect();
    let windows: Vec<String> = packages
        .iter()
        .filter(|(k, v)| ok(k, v) && k.starts_with("msi-"))
        .map(|(k, v)| format!("'{k}' = '{}'", v.to_ascii_lowercase()))
        .collect();
    Scripts {
        linux: LINUX_SCRIPT.replacen(
            LINUX_SLOT,
            &format!("MDM_PACKAGES=\"{}\"", linux.join(" ")),
            1,
        ),
        windows: WINDOWS_SCRIPT
            .replacen(
                WINDOWS_SLOT,
                &format!("$Packages = @{{ {} }}", windows.join("; ")),
                1,
            )
            .replacen(
                WINDOWS_UNSIGNED_SLOT,
                if allow_unsigned_msi {
                    "$AllowUnsigned = $true"
                } else {
                    WINDOWS_UNSIGNED_SLOT
                },
                1,
            ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallCommands {
    /// Paste into a shell on Linux (uses sudo for the install step).
    pub linux_bash: String,
    /// Paste into an elevated PowerShell 5.1 or 7 on Windows.
    pub windows_powershell: String,
    /// Paste into a root shell on FreeBSD (sh or csh): the same script, fetched and checked with
    /// the base system's fetch(1) and sha256(1). Added for FreeBSD; older clients ignore it.
    #[serde(default)]
    pub freebsd_sh: String,
    pub linux_script_sha256: String,
    pub windows_script_sha256: String,
}

/// Check a URL is http(s) and safe to paste into a shell: no quotes, spaces
/// or shell metacharacters.
pub fn validate_url(url: &str) -> Result<String, String> {
    let url = url.trim_end_matches('/');
    let ok_scheme = url.starts_with("https://") || url.starts_with("http://");
    let ok_chars = url
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._:/[]".contains(c));
    if !ok_scheme || !ok_chars || url.len() > 255 {
        return Err(format!(
            "`{url}` is not a usable URL (expected http(s)://host[:port])"
        ));
    }
    Ok(url.to_string())
}

fn safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Build both one-liners.
/// - `bootstrap_url`: where devices fetch the script; plain HTTP on the LAN is
///   fine because the hash is checked before anything runs.
/// - `server_url`: the HTTPS address the agent enrolls with. For `mydm-device.<console name>`,
///   which need not be in DNS, the commands name the console and fetch the script that puts the
///   label back (owner, 24 Dec 2026: never show a name that doesn't resolve).
pub fn install_commands(
    bootstrap_url: &str,
    server_url: &str,
    token: &str,
    ca_sha256: Option<&str>,
    scripts: &Scripts,
) -> Result<InstallCommands, String> {
    let boot = validate_url(bootstrap_url)?;
    let server = validate_url(server_url)?;
    if !safe_token(token) {
        return Err("token contains characters that are unsafe in a shell".into());
    }
    let ca = match ca_sha256 {
        Some(h) if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) => {
            Some(h.to_ascii_lowercase())
        }
        Some(_) => return Err("ca_sha256 must be 64 hex characters".into()),
        None => None,
    };
    let (sh_ca, ps_ca) = match &ca {
        Some(h) => (format!(" --ca-sha256 {h}"), format!(" -CaSha256 {h}")),
        None => (String::new(), String::new()),
    };
    let for_device_name = scripts.for_device_name();
    let (server, scripts, linux_path, windows_path) =
        match crate::device_address::console_address(&server) {
            Some(console) => (console, &for_device_name, LINUX_PATH_V2, WINDOWS_PATH_V2),
            None => (server, scripts, LINUX_PATH, WINDOWS_PATH),
        };
    let sh_hash = scripts.linux_sha256();
    let ps_hash = scripts.windows_sha256();
    let linux_bash = format!(
        "curl -fsSL {boot}{linux_path} -o /tmp/mdm-install.sh && echo \"{sh_hash}  /tmp/mdm-install.sh\" | sha256sum -c - && printf '%s\\n' {token} | sudo sh /tmp/mdm-install.sh --from {boot} --server {server}{sh_ca} --token-stdin"
    );
    let freebsd_sh = format!(
        "fetch -q -o /tmp/mdm-install.sh {boot}{linux_path} && sha256 -q -c {sh_hash} /tmp/mdm-install.sh && printf '%s\\n' {token} | sh /tmp/mdm-install.sh --from {boot} --server {server}{sh_ca} --token-stdin"
    );
    // TLS 1.2 first (3072): Windows PowerShell 5.1 on Windows 7 and 8.1 offers only TLS 1.0 by
    // default, which an HTTPS bootstrap address refuses. Then the elevation check, before anything
    // is downloaded. The script is downloaded into memory, its bytes hashed, and the same bytes run
    // as a script block: nothing on disk to swap between the check and the run (the user's
    // unelevated processes can write to the elevated user's TEMP), and no execution policy applies
    // (it covers script files only, and `-ExecutionPolicy Bypass` loses to a Group Policy setting
    // such as AllSigned). The token stays inside this PowerShell process: no child process gets it
    // as an argument. `$LASTEXITCODE` ends 0 on success and 1 on any failure, so scripts that run
    // the line (network-boot first boot) can retry.
    let windows_powershell = format!(
        "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; \
         if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){{ Write-Error 'mydm: run this in an elevated PowerShell (Run as administrator)'; $global:LASTEXITCODE=1 }} \
         else {{ try {{ $mydm=(iwr {boot}{windows_path} -UseBasicParsing).RawContentStream.ToArray(); \
         if(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($mydm)) -replace '-','') -eq '{}'){{ \
         & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString($mydm).TrimStart([char]0xFEFF))) -From {boot} -Server {server}{ps_ca} -Token {token}; $global:LASTEXITCODE=0 }} \
         else {{ Write-Error 'MDM install script hash mismatch'; $global:LASTEXITCODE=1 }} }} \
         catch {{ Write-Error $_; $global:LASTEXITCODE=1 }} }}",
        ps_hash.to_ascii_uppercase()
    );
    Ok(InstallCommands {
        linux_bash,
        windows_powershell,
        freebsd_sh,
        linux_script_sha256: sh_hash,
        windows_script_sha256: ps_hash,
    })
}

/// What the bootstrap script detected on the device, sent by the agent at
/// enrollment as `os=linux;distro=ubuntu;version=24.04;arch=x86_64;package=deb`.
/// Unknown keys are kept (must-ignore applies to meaning, not storage).
pub fn parse_detected(s: &str) -> serde_json::Map<String, serde_json::Value> {
    s.split(';')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| !k.trim().is_empty() && k.len() <= 32)
        .take(16)
        .map(|(k, v)| {
            (
                k.trim().to_string(),
                serde_json::Value::String(v.trim().chars().take(128).collect()),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_hash_checked_one_liners() {
        let scripts = render(&Default::default(), false);
        let c = install_commands(
            "http://mdm.lan/",
            "https://mdm.lan",
            "mdmenr_abc123",
            Some(&"A".repeat(64)),
            &scripts,
        )
        .unwrap();
        assert!(c.linux_bash.starts_with(
            "curl -fsSL http://mdm.lan/mdm/install.sh -o /tmp/mdm-install.sh && echo \""
        ));
        assert!(c.linux_bash.contains(&scripts.linux_sha256()));
        assert!(c.linux_bash.ends_with(&format!(
            "printf '%s\\n' mdmenr_abc123 | sudo sh /tmp/mdm-install.sh --from http://mdm.lan --server https://mdm.lan --ca-sha256 {} --token-stdin",
            "a".repeat(64)
        )));
        // The token reaches the script on standard input: never as an argument of sudo or sh.
        assert!(!c.linux_bash.contains("--token ") && !c.freebsd_sh.contains("--token "));
        assert!(c
            .windows_powershell
            .contains("iwr http://mdm.lan/mdm/install.ps1"));
        assert!(c
            .windows_powershell
            .contains(&scripts.windows_sha256().to_ascii_uppercase()));
        assert!(c
            .windows_powershell
            .contains("-Token mdmenr_abc123; $global:LASTEXITCODE=0 }"));
        // Checked and run from memory: no file, no child PowerShell, no execution policy switch.
        assert!(c.windows_powershell.contains("[scriptblock]::Create("));
        assert!(
            !c.windows_powershell.contains("-File") && !c.windows_powershell.contains("$env:TEMP")
        );
        assert!(!c.windows_powershell.contains("powershell -"));
        // Elevation is checked before anything is downloaded.
        assert!(
            c.windows_powershell
                .find("WindowsBuiltInRole]::Administrator")
                .unwrap()
                < c.windows_powershell.find("iwr ").unwrap()
        );
        assert_eq!(
            c.freebsd_sh,
            format!(
                "fetch -q -o /tmp/mdm-install.sh http://mdm.lan/mdm/install.sh && sha256 -q -c {} /tmp/mdm-install.sh && printf '%s\\n' mdmenr_abc123 | sh /tmp/mdm-install.sh --from http://mdm.lan --server https://mdm.lan --ca-sha256 {} --token-stdin",
                scripts.linux_sha256(),
                "a".repeat(64)
            )
        );
    }

    #[test]
    fn commands_name_only_an_address_that_resolves() {
        let scripts = render(&Default::default(), false);
        let build = |server: &str| {
            install_commands("https://mdm.example.org", server, "t", None, &scripts).unwrap()
        };
        let c = build("https://mydm-device.mdm.example.org:8443");
        for line in [&c.linux_bash, &c.freebsd_sh] {
            assert!(line.contains("https://mdm.example.org/mdm/v2/install.sh"));
            assert!(line.contains(" --server https://mdm.example.org:8443 --token-stdin"));
            assert!(line.contains(&c.linux_script_sha256) && !line.contains("mydm-device"));
        }
        assert!(c
            .windows_powershell
            .contains("iwr https://mdm.example.org/mdm/v2/install.ps1"));
        assert!(c
            .windows_powershell
            .contains("-Server https://mdm.example.org:8443 -Token t"));
        assert!(!c.windows_powershell.contains("mydm-device"));
        let v2 = scripts.for_device_name();
        assert_eq!(c.linux_script_sha256, v2.linux_sha256());
        assert_eq!(c.windows_script_sha256, v2.windows_sha256());
        assert!(v2
            .linux
            .contains("\nSERVER=\"${SERVER%%://*}://mydm-device.${SERVER#*://}\"\n"));
        assert!(v2
            .windows
            .contains("\n$Server = $Server -replace '://', '://mydm-device.'\n"));
        // Any other address is used as it is, with the script that copied commands know.
        let c = build("https://mdm-device.example.org");
        assert!(c
            .linux_bash
            .contains("--server https://mdm-device.example.org --token-stdin"));
        assert!(c
            .linux_bash
            .contains("https://mdm.example.org/mdm/install.sh"));
        assert_eq!(c.linux_script_sha256, scripts.linux_sha256());
    }

    #[test]
    fn refuses_unsafe_input() {
        assert!(install_commands(
            "https://x.lan; rm -rf /",
            "https://x.lan",
            "t",
            None,
            &render(&Default::default(), false)
        )
        .is_err());
        assert!(install_commands(
            "ftp://x.lan",
            "https://x.lan",
            "t",
            None,
            &render(&Default::default(), false)
        )
        .is_err());
        assert!(install_commands(
            "https://x.lan",
            "https://x.lan",
            "t'; evil",
            None,
            &render(&Default::default(), false)
        )
        .is_err());
        assert!(install_commands(
            "https://x.lan",
            "https://x.lan",
            "t",
            Some("zz"),
            &render(&Default::default(), false)
        )
        .is_err());
    }

    #[test]
    fn package_keys_cover_three_architectures() {
        for kind in ["deb", "rpm", "suse", "static", "msi", "pkg"] {
            for arch in ["x86_64", "aarch64", "i686"] {
                assert!(is_package_key(&format!("{kind}-{arch}")), "{kind}-{arch}");
            }
        }
        for kind in ["deb-desktop", "rpm-desktop", "suse-desktop"] {
            for arch in ["x86_64", "aarch64", "i686"] {
                let k = format!("{kind}-{arch}");
                assert!(is_package_key(&k) && is_desktop_addon(&k), "{k}");
            }
        }
        for bad in [
            "msi-x86",
            "deb-amd64",
            "deb-i386",
            "msi-arm64",
            "exe-x86_64",
            "msi",
            "msi-desktop-x86_64",
            "static-desktop-x86_64",
            "pkg-desktop-x86_64",
            "desktop-x86_64",
            "deb-desktop",
        ] {
            assert!(!is_package_key(bad), "{bad}");
        }
        for (k, app) in [
            ("deb-desktop-gnome_x86_64", true),
            ("rpm-desktop-kde_aarch64", true),
            ("deb-desktop-xfce_i686", false),
            ("suse-desktop-gnome_x86_64", false),
            ("deb-desktop-lxqt_x86_64", false),
            ("deb-desktop-x86_64", false),
        ] {
            assert_eq!(is_desktop_app(k), app, "{k}");
            assert!(!(app && is_package_key(k)), "{k}");
        }
        assert!(!is_desktop_addon("deb-x86_64"));
        assert!(is_package_key("msi-win7_x86_64") && is_package_key("msi-win7_i686"));
        assert!(!is_package_key("msi-win7_aarch64") && !is_package_key("deb-win7_x86_64"));
        assert!(crate::updates::valid_flavour("msi-win7_x86_64"));
        let mut p = std::collections::BTreeMap::new();
        p.insert("msi-i686".to_string(), "c".repeat(64));
        p.insert("msi-aarch64".to_string(), "d".repeat(64));
        p.insert("deb-i686".to_string(), "e".repeat(64));
        p.insert("deb-desktop-i686".to_string(), "f".repeat(64));
        let s = render(&p, false);
        assert!(s
            .windows
            .contains(&format!("'msi-i686' = '{}'", "c".repeat(64))));
        assert!(s
            .windows
            .contains(&format!("'msi-aarch64' = '{}'", "d".repeat(64))));
        assert!(s.linux.contains(&format!("deb-i686={}", "e".repeat(64))));
        assert!(s
            .linux
            .contains(&format!("deb-desktop-i686={}", "f".repeat(64))));
        assert!(!s.windows.contains("desktop"));
    }

    #[test]
    fn scripts_carry_package_hashes() {
        let empty = render(&Default::default(), false);
        assert!(empty.linux.contains("\nMDM_PACKAGES=\"\"\n"));
        assert!(empty.windows.contains("\n$Packages = @{  }\n"));
        let mut p = std::collections::BTreeMap::new();
        p.insert("deb-x86_64".to_string(), "A".repeat(64));
        p.insert("msi-x86_64".to_string(), "b".repeat(64));
        p.insert("exe-x86_64".to_string(), "c".repeat(64)); // unknown package type: skipped
        p.insert("rpm-x86_64".to_string(), "nothex".into());
        let s = render(&p, false);
        assert!(s.linux.contains(&format!(
            "\nMDM_PACKAGES=\"deb-x86_64={}\"\n",
            "a".repeat(64)
        )));
        assert!(s.windows.contains(&format!(
            "\n$Packages = @{{ 'msi-x86_64' = '{}' }}\n",
            "b".repeat(64)
        )));
        assert_ne!(
            s.linux_sha256(),
            empty.linux_sha256(),
            "a new release changes the script hash"
        );
        // An unsigned MSI only where the server says so, and that changes the script's hash.
        assert!(s.windows.contains("\n$AllowUnsigned = $false\n"));
        let u = render(&p, true);
        assert!(u.windows.contains("\n$AllowUnsigned = $true\n"));
        assert_ne!(u.windows_sha256(), s.windows_sha256());
        assert_eq!(u.linux, s.linux);
        // Exactly one slot in each template.
        assert_eq!(WINDOWS_SCRIPT.matches(WINDOWS_UNSIGNED_SLOT).count(), 1);
        assert_eq!(LINUX_SCRIPT.matches(LINUX_SLOT).count(), 1);
        assert_eq!(WINDOWS_SCRIPT.matches(WINDOWS_SLOT).count(), 1);
    }

    #[test]
    fn parses_detected() {
        let d = parse_detected("os=linux;distro=ubuntu;version=24.04;arch=x86_64;package=deb;junk");
        assert_eq!(d["distro"], "ubuntu");
        assert_eq!(d.len(), 5);
    }
}
