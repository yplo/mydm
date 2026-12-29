// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! iPXE scripts and installer answer files for network installs
//! (PLAN.md, Network boot installs and recovery: Boot chain, What the MDM menu decides, Answer
//! files per OS).
//!
//! Everything here is pure text generation from validated inputs. Values that end up in iPXE
//! scripts, kernel command lines or YAML are restricted to safe character sets by
//! [`ProfileSettings::validate`] and the `safe_*` helpers, so an admin-entered host name can't
//! inject commands.

use serde::{Deserialize, Serialize};

/// `boot_profile@1`: what a network install sets up. Unknown fields are ignored (must-ignore);
/// every field has a default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProfileSettings {
    pub locale: String,
    pub keyboard: String,
    pub timezone: String,
    /// `{serial}`, `{prefix}-{n}` style rules are resolved by the server; a literal name is used
    /// as is. Empty: keep the installer's default.
    pub hostname: String,
    /// Ubuntu storage layout: `lvm` or `direct`.
    pub disk_layout: String,
    /// Local accounts made by the installer (no passwords; see PLAN.md).
    pub accounts: Vec<Account>,
    /// Install the SSH server (Linux).
    pub ssh_server: bool,
    /// SSH public keys for the first administrator account (lab and server installs).
    pub ssh_keys: Vec<String>,
    /// Windows: image name or index inside install.wim (e.g. `Windows 11 Pro`).
    pub windows_edition: String,
    /// Windows time zone ID (e.g. `UTC`, `GMT Standard Time`).
    pub windows_timezone: String,
    /// Windows: certificates (base64 DER) the first boot adds to the machine's Trusted Root and
    /// Trusted Publishers stores before installing the agent, for sites whose agent MSI is signed
    /// by an internal code-signing CA.
    pub windows_trusted_certs: Vec<String>,
    /// Windows 7, 8 and 8.1: the updates the agent needs, installed at first boot before
    /// enrolling (PLAN.md "Windows 7, 8 and 8.1 agent"): files the admin uploaded to the content
    /// store, by name and SHA-256 (the servicing stack KB4490628 and SHA-2 support KB4474419 as
    /// .msu, .NET Framework 4.8 as its offline .exe, WMF 5.1 as its .msu). Ignored for newer
    /// Windows; older servers ignore the field.
    pub windows_prereqs: Vec<PrereqFile>,
    /// Windows: the product key Setup is given in the answer file (`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`).
    /// Empty: none. Windows 8 and 8.1 stop at first-run setup without one (Windows 7, 10 and 11
    /// let the page be skipped); a generic setup key from Microsoft installs without activating.
    /// Older servers ignore the field.
    pub windows_product_key: String,
    /// Image-based Linux (bootc / Fedora Atomic, e.g. Bazzite): the container image Anaconda
    /// deploys instead of packages, as a registry reference such as
    /// `ghcr.io/ublue-os/bazzite:stable` (docs/NETBOOT.md, "Bazzite and other bootc images").
    /// Required for profiles on a Fedora installer image; optional on Rocky/Alma/RHEL (image
    /// mode). Empty: a package install. Older servers ignore the field.
    pub bootc_image: String,
    /// Linux: the installer and the installed system use the first serial port as a console
    /// beside the screen (docs/NETBOOT.md, "Serial console"), e.g. for Proxmox VE. Windows gets
    /// it from a policy (`desktop.serial_console@1`). Older servers ignore the field.
    pub serial_console: bool,
    /// Make the administrator of the group's policies (`mdm_core::company_admin`) as well: the
    /// agent then keeps its password in the vault. Older servers ignore the field.
    pub managed_admin: bool,
    /// Its name, filled in while the answer files are written ([`ProfileSettings::add_managed`]),
    /// never stored.
    #[serde(skip)]
    pub managed_account: Option<String>,
}

/// One prerequisite file for a Windows 7, 8 or 8.1 install.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrereqFile {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Account {
    pub name: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub admin: bool,
}

impl Default for ProfileSettings {
    fn default() -> Self {
        ProfileSettings {
            locale: "en_US.UTF-8".into(),
            keyboard: "us".into(),
            timezone: "UTC".into(),
            hostname: String::new(),
            disk_layout: "lvm".into(),
            accounts: vec![],
            ssh_server: false,
            ssh_keys: vec![],
            windows_edition: String::new(),
            windows_timezone: "UTC".into(),
            windows_trusted_certs: vec![],
            windows_prereqs: vec![],
            windows_product_key: String::new(),
            bootc_image: String::new(),
            serial_console: false,
            managed_admin: false,
            managed_account: None,
        }
    }
}

fn safe(s: &str, extra: &str, max: usize) -> bool {
    s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// A Windows product key: five groups of five letters or digits.
pub fn valid_product_key(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .all(|p| p.len() == 5 && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// A container image reference for a bootc install: `registry/path[:tag][@sha256:digest]`, lower
/// case, with a registry host (a dot, a port or `localhost`) so the installer never guesses one.
/// Restricted to characters that are safe unquoted in a kickstart line and a shell command.
pub fn valid_container_ref(s: &str) -> bool {
    let Some((host, rest)) = s.split_once('/') else {
        return false;
    };
    let host_ok = !host.is_empty()
        && (host.contains('.') || host.contains(':') || host == "localhost")
        && safe(host, ".-:", 253)
        && !host.starts_with(['.', '-', ':']);
    let (name, digest) = match rest.split_once('@') {
        Some((n, d)) => (n, Some(d)),
        None => (rest, None),
    };
    let (path, tag) = match name.rsplit_once(':') {
        Some((p, t)) => (p, Some(t)),
        None => (name, None),
    };
    let path_ok = !path.is_empty()
        && path.split('/').all(|c| {
            !c.is_empty()
                && c.chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || "._-".contains(ch))
                && c.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        });
    let tag_ok = tag.is_none_or(|t| {
        !t.is_empty()
            && t.len() <= 128
            && safe(t, "._-", 128)
            && t.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
    });
    let digest_ok = digest.is_none_or(|d| {
        d.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    });
    s.len() <= 255 && host_ok && path_ok && tag_ok && digest_ok
}

/// What a bootc image is called on screens: "Bazzite" for Universal Blue's Bazzite images
/// (`bazzite`, `bazzite-gnome-nvidia`, `bazzite-deck`, ...), otherwise the image's name, e.g.
/// `fedora-bootc`.
pub fn bootc_label(image: &str) -> String {
    let name = image.split('@').next().unwrap_or(image);
    let last = name.rsplit('/').next().unwrap_or(name);
    let last = last.split(':').next().unwrap_or(last);
    if last == "bazzite" || last.starts_with("bazzite-") {
        let variant = last.trim_start_matches("bazzite").trim_start_matches('-');
        return if variant.is_empty() {
            "Bazzite".into()
        } else {
            format!("Bazzite ({variant})")
        };
    }
    last.to_string()
}

/// A host name (RFC 1123 label, up to 63 characters; Windows allows 15).
pub fn valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && safe(s, "-", 63)
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.chars().all(|c| c.is_ascii_digit())
}

impl ProfileSettings {
    /// Adds the policies' administrator to the accounts the installer makes, and has the first
    /// boot note that MyDM made it, so the agent may set its password.
    pub fn add_managed(&mut self, name: &str) {
        match self.accounts.iter_mut().find(|a| a.name == name) {
            Some(a) => a.admin = true,
            None => self.accounts.push(Account {
                name: name.into(),
                full_name: String::new(),
                admin: true,
            }),
        }
        self.managed_account = Some(name.into());
    }

    /// The first boot's note on Windows: the registry value the agent reads.
    fn windows_note(&self) -> String {
        match &self.managed_account {
            Some(n) => format!(
                "if (-not (Test-Path 'HKLM:\\SOFTWARE\\MyDM')) {{ New-Item -Path 'HKLM:\\SOFTWARE\\MyDM' | Out-Null }}; New-ItemProperty -Path 'HKLM:\\SOFTWARE\\MyDM' -Name InstalledAccounts -PropertyType MultiString -Value @('{n}') -Force | Out-Null\r\n"
            ),
            None => String::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !safe(&self.locale, "_.-@", 40) || self.locale.is_empty() {
            return Err("`locale` must look like en_US.UTF-8".into());
        }
        if !safe(&self.keyboard, "-_", 32) || self.keyboard.is_empty() {
            return Err("`keyboard` must be a layout name such as us or gb".into());
        }
        if !safe(&self.timezone, "/_-+", 64) || self.timezone.is_empty() {
            return Err("`timezone` must be a zone name such as Europe/London".into());
        }
        if !self.hostname.is_empty() && !valid_hostname(&expand_hostname(&self.hostname, "SERIAL1"))
        {
            return Err("`hostname` must be a host name, optionally with {serial}".into());
        }
        if !matches!(self.disk_layout.as_str(), "lvm" | "direct") {
            return Err("`disk_layout` must be lvm or direct".into());
        }
        if self.accounts.len() > 20 {
            return Err("at most 20 accounts".into());
        }
        for a in &self.accounts {
            let ok_name = !a.name.is_empty()
                && safe(&a.name, "-_", 32)
                && a.name.starts_with(|c: char| c.is_ascii_lowercase())
                && a.name.chars().all(|c| !c.is_ascii_uppercase());
            if !ok_name || matches!(a.name.as_str(), "root" | "administrator" | "guest") {
                return Err(format!(
                    "account `{}`: use a lower-case name (letters, digits, - and _), not a built-in account",
                    a.name
                ));
            }
            if !safe(&a.full_name, " -_.'", 64) {
                return Err(format!(
                    "account `{}`: full name has unusual characters",
                    a.name
                ));
            }
        }
        if self.ssh_keys.len() > 10
            || self.ssh_keys.iter().any(|k| {
                !k.starts_with("ssh-") && !k.starts_with("ecdsa-") || !safe(k, " +/=@.-_:", 1000)
            })
        {
            return Err("`ssh_keys` must be OpenSSH public keys".into());
        }
        if !safe(&self.windows_timezone, " ()-.+", 64) || self.windows_timezone.is_empty() {
            return Err("`windows_timezone` must be a Windows time zone ID such as UTC".into());
        }
        if self.windows_trusted_certs.len() > 5
            || self
                .windows_trusted_certs
                .iter()
                .any(|c| c.len() < 100 || !safe(c, "+/=", 16384))
        {
            return Err("`windows_trusted_certs` must be up to 5 base64 DER certificates".into());
        }
        if self.windows_prereqs.len() > 10
            || self.windows_prereqs.iter().any(|f| {
                f.name.is_empty()
                    || f.name.starts_with('.')
                    || !safe(&f.name, "-_.", 100)
                    || !(f.name.ends_with(".msu") || f.name.ends_with(".exe"))
                    || f.sha256.len() != 64
                    || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err(
                "`windows_prereqs` must be up to 10 {name, sha256} files ending in .msu or .exe"
                    .into(),
            );
        }
        if !self.windows_product_key.is_empty() && !valid_product_key(&self.windows_product_key) {
            return Err(
                "`windows_product_key` must look like XXXXX-XXXXX-XXXXX-XXXXX-XXXXX".into(),
            );
        }
        if !safe(&self.windows_edition, " ()-.", 64) {
            return Err("`windows_edition` has unusual characters".into());
        }
        if !self.bootc_image.is_empty() && !valid_container_ref(&self.bootc_image) {
            return Err(
                "`bootc_image` must be a container image such as ghcr.io/ublue-os/bazzite:stable"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Resolve a host name rule: `{serial}` becomes the cleaned serial (letters and digits, last 15).
pub fn expand_hostname(rule: &str, serial: &str) -> String {
    let clean: String = serial
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let tail = &clean[clean.len().saturating_sub(15)..];
    rule.replace("{serial}", tail).to_ascii_lowercase()
}

// ---- iPXE ---------------------------------------------------------------------------------------

/// The facts the MDM menu asks iPXE for, as a query string (iPXE expands the settings).
/// Machine facts iPXE sends with the menu request: identity, then the IP configuration (IPv4 with
/// the DHCP-assigned address to tell DHCP from static, IPv6 from SLAAC or DHCPv6, DNS, domain).
/// Settings a loader doesn't have (an IPv4-only build has no `ip6`) expand to nothing.
const FACTS: &str = "mac=${mac:hexhyp}&uuid=${uuid}&serial=${serial:uristring}&asset=${asset:uristring}&manufacturer=${manufacturer:uristring}&product=${product:uristring}&platform=${platform}&arch=${mdm_arch}&ip=${net0/ip}&mask=${net0/netmask}&gw=${net0/gateway}&dhcp=${net0.dhcp/ip}&ip6=${net0/ip6}&len6=${net0/len6}&gw6=${net0/gateway6}&dhcp6=${net0.dhcpv6/ip6}&slaac=${net0.ndp/ip6}&dns=${dns}&dns6=${dns6}&domain=${domain:uristring}";

/// Colours and screen helpers every MyDM script starts with: ANSI escapes for `echo` lines and
/// iPXE colour pairs for menus (normal, selected, separator). `cpair` is optional in iPXE builds,
/// so a loader without it keeps its own colours.
pub const STYLE: &str = "set esc:hex 1b\n\
set cls ${esc:string}[2J${esc:string}[H\n\
set hi ${esc:string}[1;36m\n\
set warn ${esc:string}[1;33m\n\
set bad ${esc:string}[1;31m\n\
set good ${esc:string}[1;32m\n\
set off ${esc:string}[0m\n\
cpair --foreground 7 --background 9 1 ||\n\
cpair --foreground 0 --background 6 2 ||\n\
cpair --foreground 6 --background 9 3 ||\n";

/// Sets `mdm_v4`, `mdm_src`, `mdm_gw4`, `mdm_dns4`, `mdm_v6`, `mdm_src6`, `mdm_gw6` and `mdm_dns6` for
/// display: the
/// address with its mask or prefix, how it was configured (IPv4: DHCP or static; IPv6: DHCPv6, SLAAC,
/// link-local or static, by which of iPXE's settings blocks holds the address in use), or
/// "not configured".
pub const NET_VARS: &str =
    "isset ${net0/ip} && set mdm_v4 ${net0/ip} / ${net0/netmask} || set mdm_v4 not configured\n\
iseq ${net0.dhcp/ip} ${net0/ip} && set mdm_src DHCP || set mdm_src static\n\
isset ${net0/ip} || set mdm_src none\n\
isset ${net0/gateway} && set mdm_gw4 ${net0/gateway} || set mdm_gw4 none\n\
isset ${net0/ip6} && set mdm_v6 ${net0/ip6}/${net0/len6} || set mdm_v6 not configured\n\
set mdm_src6 static\n\
iseq ${net0.link/ip6} ${net0/ip6} && set mdm_src6 link-local ||\n\
iseq ${net0.ndp/ip6} ${net0/ip6} && set mdm_src6 SLAAC ||\n\
iseq ${net0.dhcpv6/ip6} ${net0/ip6} && set mdm_src6 DHCPv6 ||\n\
isset ${net0/ip6} || set mdm_src6 none\n\
isset ${net0/gateway6} && set mdm_gw6 ${net0/gateway6} || set mdm_gw6 none\n\
isset ${dns} && set mdm_dns4 ${dns} || set mdm_dns4 none\n\
isset ${dns6} && set mdm_dns6 ${dns6} || set mdm_dns6 none\n";

/// `menu.ipxe` served over TFTP: netboot.xyz's loader loads it from the TFTP server it came from;
/// it works out the machine's architecture (`crate::arch::DETECT`) and hands over to the MDM's
/// own menu over HTTP. A machine that booted over IPv6 only has no `ip`, so the network is configured only when neither family is up.
pub fn tftp_menu(base: &str) -> String {
    use crate::arch::DETECT;
    format!(
        "#!ipxe\n\
         # Generated by MyDM (mdm-netboot): hands over to the MDM boot menu.\n\
         isset ${{ip}} || isset ${{net0/ip6}} || ifconf || dhcp ||\n\
         {DETECT}\
         chain --autofree {base}/boot/v1/menu.ipxe?{FACTS} || goto failed\n\
         exit\n\
         :failed\n\
         echo The MDM boot menu at {base} could not be reached. Booting from the local disk.\n\
         sleep 10\n\
         exit\n"
    )
}

/// `local-vars.ipxe` for netboot.xyz: local live assets and a short menu timeout. The loader asks
/// for four seconds which server to use when both the DHCP server and a proxyDHCP server named
/// one; where both name the same one (`crate::proxydhcp`) this answers for it.
pub fn tftp_local_vars(base: &str) -> String {
    format!(
        "#!ipxe\n\
         # Generated by MyDM (mdm-netboot).\n\
         set live_endpoint {base}/boot/v1/live\n\
         set boot_timeout 30000\n\
         isset ${{proxydhcp/next-server}} && iseq ${{next-server}} ${{proxydhcp/next-server}} && \
         set use_proxydhcp_settings true ||\n"
    )
}

/// Leave iPXE so the firmware boots the next device (the local disk).
pub fn local_disk(message: &str) -> String {
    format!(
        "#!ipxe\n{STYLE}echo ${{hi}}{}${{off}}\necho Booting from the local disk...\nsleep 3\nexit\n",
        ipxe_text(message)
    )
}

/// Show a message and stop at a prompt (errors the person at the machine must read).
pub fn message(text: &str) -> String {
    format!(
        "#!ipxe\n{STYLE}echo\necho ${{warn}}{}${{off}}\necho\nprompt --timeout 60000 Press any key to boot from the local disk ||\nexit\n",
        ipxe_text(text)
    )
}

/// Text safe to `echo` in iPXE: no `$` expansions, no line breaks.
pub fn ipxe_text(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '$' => 'S',
            '\n' | '\r' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .take(300)
        .collect()
}

/// Product name and version of an image's OS for screens, e.g. "Windows 11" or "Ubuntu 24.04".
pub fn os_label(os_family: &str, version: Option<&str>) -> String {
    let family = match os_family {
        "ubuntu" => "Ubuntu",
        "rocky" => "Rocky Linux",
        "fedora" => "Fedora",
        "debian" => "Debian",
        "windows" => "Windows",
        other => other,
    };
    let version = version.map(str::trim).filter(|v| !v.is_empty());
    // A file version read from a Windows ISO's setup.exe: say which Windows it is.
    if os_family == "windows" {
        let name = match version.map(|v| v.split(' ').next().unwrap_or(v)) {
            Some(v) if v.starts_with("6.1.") => Some("Windows 7"),
            Some(v) if v.starts_with("6.2.") => Some("Windows 8"),
            Some(v) if v.starts_with("6.3.") => Some("Windows 8.1"),
            _ => None,
        };
        if let Some(n) = name {
            return n.to_string();
        }
    }
    match version {
        Some(v) => format!("{family} {v}"),
        None => family.to_string(),
    }
}

/// What an unknown (or known, not armed) machine sees.
pub struct MenuChoices<'a> {
    pub base: &'a str,
    /// Shown above the menu, e.g. "Unknown machine VMware7,1 (serial ...)".
    pub title: &'a str,
    /// Known device: the reinstall request entry instead of new-device entries.
    pub known_device: Option<&'a str>,
    /// Seconds before the default (local disk).
    pub timeout_secs: u32,
    /// netboot.xyz's upstream menu is allowed (site has internet).
    pub upstream: bool,
    /// Host ID, so the pairing request knows which machine asks.
    pub host_id: &'a str,
}

/// The MyDM menu: the machine and its network on top, then numbered choices. Each choice is picked
/// with the arrow keys and Enter or by pressing its number.
pub fn choice_menu(c: &MenuChoices) -> String {
    let base = c.base;
    let host = c.host_id;
    let mut items: Vec<(&str, String)> = vec![("disk", "Boot from the local disk".into())];
    match c.known_device {
        Some(name) => items.push((
            "pair",
            format!(
                "Request a reinstall of {} (an admin approves it)",
                ipxe_text(name)
            ),
        )),
        None => {
            items.push((
                "pair",
                "Install: get a pairing number for an admin to approve".into(),
            ));
            items.push(("code", "Install: enter an enrolment code".into()));
        }
    }
    items.push(("net", "Show network details".into()));
    if c.upstream {
        items.push(("tools", "netboot.xyz tools (internet)".into()));
    }
    let mut s = String::from("#!ipxe\n");
    s.push_str(STYLE);
    s.push_str(NET_VARS);
    s.push_str(":mdm_menu\n");
    s.push_str("menu MyDM network boot\n");
    s.push_str(&format!("item --gap {}\n", ipxe_text(c.title)));
    s.push_str("item --gap Network   IPv4 ${mdm_v4} (${mdm_src}), gateway ${mdm_gw4}\n");
    s.push_str("item --gap           IPv6 ${mdm_v6} (${mdm_src6})\n");
    s.push_str("item --gap\n");
    s.push_str("item --gap Press a number, or choose with the arrow keys and Enter:\n");
    for (n, (label, text)) in items.iter().enumerate() {
        let key = n + 1;
        s.push_str(&format!("item --key {key} {label}   {key}.  {text}\n"));
    }
    s.push_str(&format!(
        "choose --default disk --timeout {} target || goto disk\ngoto ${{target}}\n",
        c.timeout_secs * 1000
    ));
    s.push_str(":disk\nexit\n");
    s.push_str(&format!(
        ":net\n\
         echo ${{cls}}${{hi}}MyDM network details${{off}}\n\
         echo\n\
         echo   Interface${{esc:string}}[3;22Hnet0, MAC ${{net0/mac}}\n\
         echo   IPv4${{esc:string}}[4;22H${{mdm_v4}} (${{mdm_src}})\n\
         echo   IPv4 gateway${{esc:string}}[5;22H${{mdm_gw4}}\n\
         echo   IPv4 DNS${{esc:string}}[6;22H${{mdm_dns4}}\n\
         echo   IPv6${{esc:string}}[7;22H${{mdm_v6}} (${{mdm_src6}})\n\
         echo   IPv6 gateway${{esc:string}}[8;22H${{mdm_gw6}}\n\
         echo   IPv6 DNS${{esc:string}}[9;22H${{mdm_dns6}}\n\
         echo   Domain${{esc:string}}[10;22H${{domain}}\n\
         echo   MDM server${{esc:string}}[11;22H{base}\n\
         echo\n\
         prompt Press any key to go back to the menu ||\n\
         goto mdm_menu\n"
    ));
    s.push_str(&format!(
        ":pair\nchain --autofree {base}/boot/v1/pair?host={host}&kind={} || goto failed\nexit\n",
        if c.known_device.is_some() {
            "reinstall"
        } else {
            "new"
        }
    ));
    s.push_str(&format!(
        ":code\n\
         echo ${{cls}}${{hi}}MyDM network install with an enrolment code${{off}}\n\
         echo\n\
         echo Type the code from the MDM console and press Enter.\n\
         echo Letters and digits; dashes are optional. The code decides which OS\n\
         echo is installed. Press Enter on an empty line to go back to the menu.\n\
         echo\n\
         echo -n ${{warn}}  Code: ${{off}}\n\
         read code\n\
         isset ${{code}} || goto mdm_menu\n\
         params || goto noparams\n\
         param host {host}\n\
         param code ${{code}}\n\
         chain --autofree {base}/boot/v1/code##params || goto failed\n\
         exit\n\
         :noparams\n\
         echo This boot loader can't send the code safely (no POST support). Use pairing instead.\n\
         sleep 5\n\
         chain --autofree {base}/boot/v1/pair?host={host}&kind=new || goto failed\n\
         exit\n"
    ));
    if c.upstream {
        s.push_str(
            ":tools\nchain --autofree https://boot.netboot.xyz/menu.ipxe || goto failed\nexit\n",
        );
    }
    s.push_str(":failed\necho ${bad}The request failed.${off} Booting from the local disk.\nsleep 5\nexit\n");
    s
}

/// While a pairing waits: show the number large and poll every 5 s.
pub fn pairing_wait(base: &str, key: &str, number: &str, facts: &str) -> String {
    let spaced: String = ipxe_text(number)
        .chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "#!ipxe\n\
         {STYLE}{NET_VARS}\
         echo ${{cls}}${{hi}}MyDM network boot: waiting for approval${{off}}\n\
         echo\n\
         echo   Pairing number${{esc:string}}[3;22H${{warn}}{spaced}${{off}}\n\
         echo\n\
         echo   IPv4${{esc:string}}[5;22H${{mdm_v4}} (${{mdm_src}})\n\
         echo   IPv6${{esc:string}}[6;22H${{mdm_v6}} (${{mdm_src6}})\n\
         echo   Machine${{esc:string}}[7;22H{}\n\
         echo\n\
         echo Approve this number in the MDM console: Network boot, Machines.\n\
         echo Waiting for approval... (Ctrl-C boots from the local disk)\n\
         sleep 5 || exit\n\
         chain --autofree {base}/boot/v1/pair/{key} || goto failed\n\
         exit\n\
         :failed\n\
         echo ${{bad}}Lost contact with the MDM.${{off}} Booting from the local disk.\n\
         sleep 5\n\
         exit\n",
        ipxe_text(facts)
    )
}

/// What the installer of an image needs from the boot script.
pub struct BootTarget<'a> {
    pub base: &'a str,
    pub os_family: &'a str,
    /// The image's architecture (`None`: not recorded, taken as x86_64): Windows PE gets the
    /// agent built for it.
    pub arch: Option<&'a str>,
    /// The image's `version`: Windows 7, 8 and 8.1 ([`crate::arch::windows_legacy`]) get the
    /// Windows 7 agent build in Windows PE.
    pub windows_version: Option<&'a str>,
    pub image_id: &'a str,
    pub kernel_path: &'a str,
    pub initrd_path: &'a str,
    /// Session URL key (128-bit, base64url).
    pub session_key: &'a str,
    /// Shown while loading.
    pub title: &'a str,
    /// The boot profile's name and the OS it installs (`os_label`), shown before the disk is
    /// erased.
    pub profile: &'a str,
    pub os_label: &'a str,
    /// The host name the machine gets; empty when the profile's rule or the installer decides.
    pub hostname: &'a str,
    /// The machine booted over IPv6: installers that can configure IPv6 do so instead of IPv4 DHCP.
    pub ipv6: bool,
    /// Seconds to cancel before the disk is wiped (0 = none).
    pub countdown_secs: u32,
    /// The profile's [`ProfileSettings::serial_console`] (Linux).
    pub serial_console: bool,
    /// Debian: where the ISO has its loop driver ([`crate::debian::loop_udeb`]).
    pub loop_udeb: Option<&'a str>,
}

/// The kernel's `console=` arguments for the first serial port beside the screen, the serial port
/// last (it also gets the installer); what `desktop.serial_console@1` sets by default.
fn console_args(arch: Option<&str>) -> String {
    let arm = arch.and_then(crate::arch::normalise) == Some("aarch64");
    mdm_core::serial_console::SerialConsole::default()
        .kernel_args(arm, true)
        .join(" ")
}

/// The loader name of MyDM's Windows PE boot configuration with `onecpu` for Windows 7, 8 and
/// 8.1 (served by `mdm-device` from [`BCD_ONECPU_BYTES`], not from `MDM_NETBOOT_DIR`).
pub const BCD_ONECPU: &str = "bcd-onecpu";

/// The store itself: a fresh BCD made by `assets/make-bcd-onecpu.ps1` (bcdedit, Microsoft's
/// documented RAM-disk entries plus `onecpu`); no file from a Windows image.
pub const BCD_ONECPU_BYTES: &[u8] = include_bytes!("../assets/bcd-onecpu");

/// Default kernel and initrd paths inside an OS family's ISO for an architecture (`None`:
/// x86_64, the layout of images added before architectures were recorded).
pub fn default_boot_files(
    os_family: &str,
    arch: Option<&str>,
) -> Option<(&'static str, &'static str)> {
    match os_family {
        "ubuntu" => Some(("casper/vmlinuz", "casper/initrd")),
        "rocky" | "fedora" => Some(("images/pxeboot/vmlinuz", "images/pxeboot/initrd.img")),
        "debian" => Some(match arch.and_then(crate::arch::normalise) {
            Some("aarch64") => ("install.a64/vmlinuz", "install.a64/initrd.gz"),
            Some("i686") => ("install.386/vmlinuz", "install.386/initrd.gz"),
            _ => ("install.amd/vmlinuz", "install.amd/initrd.gz"),
        }),
        // Windows boots wimboot with the ISO's boot.wim; these are checked to exist.
        "windows" => Some(("sources/boot.wim", "boot/bcd")),
        _ => None,
    }
}

/// The kernel options that start a Linux installer with its answers, for the boot menu and for a
/// computer that erases itself (`mdm_core::erase`).
pub fn installer_cmdline(t: &BootTarget) -> Result<String, String> {
    let base = t.base;
    let img = format!("{base}/boot/v1/images/{}", t.image_id);
    let s = format!("{base}/boot/v1/s/{}", t.session_key);
    let cmdline = match t.os_family {
        "ubuntu" => format!(
            "ip=dhcp url={base}/boot/v1/iso/{}/image.iso autoinstall ds=nocloud-net;s={s}/ cloud-config-url=/dev/null fsck.mode=skip ---",
            t.image_id
        ),
        // Ubuntu's initramfs only does IPv4 DHCP here, so Ubuntu needs IPv4 (dual-stack is fine);
        // dracut configures IPv6 with dhcp6.
        "rocky" => format!(
            "ip={} inst.repo={img} inst.ks={s}/ks.cfg inst.text",
            if t.ipv6 { "dhcp6" } else { "dhcp" }
        ),
        // Fedora's netinstall ISO only carries the installer (no packages): it is the installer's
        // runtime (stage 2), and the kickstart deploys a container image (bootc, e.g. Bazzite).
        "fedora" => format!(
            "ip={} inst.stage2={img} inst.ks={s}/ks.cfg inst.text",
            if t.ipv6 { "dhcp6" } else { "dhcp" }
        ),
        _ => return Err(format!("network install of `{}` images is not supported yet", t.os_family)),
    };
    // Ubuntu's installer carries what follows its `---` over to the installed system; the
    // kickstart says it for the others.
    Ok(if t.serial_console {
        format!("{cmdline} {}", console_args(t.arch))
    } else {
        cmdline
    })
}

/// The install's boot script: a countdown with a way out, then kernel and initrd.
pub fn install_boot(t: &BootTarget) -> Result<String, String> {
    let base = t.base;
    let img = format!("{base}/boot/v1/images/{}", t.image_id);
    let s = format!("{base}/boot/v1/s/{}", t.session_key);
    let mut out = String::from("#!ipxe\n");
    out.push_str(STYLE);
    let hostname = if t.hostname.is_empty() {
        "set by the boot profile".to_string()
    } else {
        ipxe_text(t.hostname)
    };
    out.push_str(&format!(
        "echo ${{cls}}${{hi}}MyDM network install${{off}}\n\
         echo {}\n\
         echo\n\
         echo   Boot profile${{esc:string}}[4;22H${{hi}}{}${{off}}\n\
         echo   Installs${{esc:string}}[5;22H${{hi}}{}${{off}}\n\
         echo   Host name${{esc:string}}[6;22H{hostname}\n\
         echo\n",
        ipxe_text(t.title),
        ipxe_text(t.profile),
        ipxe_text(t.os_label),
    ));
    if t.countdown_secs > 0 {
        out.push_str(&format!(
            "echo ${{bad}}This machine's disk will be ERASED and the OS installed.${{off}}\n\
             prompt --timeout {} Press any key within {} seconds to cancel and boot from the local disk && exit ||\n",
            t.countdown_secs * 1000,
            t.countdown_secs
        ));
    }
    out.push_str("echo Starting the installer...\n");
    if t.os_family == "windows" {
        // wimboot (iPXE's Windows PE loader) runs on x86 only.
        let arch = t.arch.and_then(crate::arch::normalise).unwrap_or("x86_64");
        if arch == "aarch64" {
            return Err("network installs of Windows on Arm64 are not supported yet".into());
        }
        // Windows PE 3.0 of Windows 7 runs on the Windows 7 kernel: it gets the Windows 7 build.
        let legacy = crate::arch::windows_legacy(t.windows_version);
        let variant = if legacy { "&variant=win7" } else { "" };
        // Windows PE 3.0 started by wimboot crashes early (PAGE_FAULT_IN_NONPAGED_AREA) on machines
        // with more than one processor: these Windows boot PE with MyDM's BCD, which sets
        // `onecpu` (assets/bcd-onecpu, made by make-bcd-onecpu.ps1). The installed Windows gets its
        // own BCD and its first boot clears `onecpu` (win7-firstboot.ps1). Lab, 4 Dec 2026.
        let bcd = if legacy {
            format!("{base}/boot/v1/loader/{BCD_ONECPU}")
        } else {
            format!("{img}/boot/bcd")
        };
        // wimboot starts Windows PE from the ISO's boot.wim and adds our files to X:\Windows\System32.
        out.push_str(&format!(
            "imgfree\n\
             kernel {base}/boot/v1/loader/wimboot || goto failed\n\
             initrd -n winpeshl.ini {s}/winpeshl.ini winpeshl.ini || goto failed\n\
             initrd -n mdmpe.cmd {s}/mdmpe.cmd mdmpe.cmd || goto failed\n\
             initrd -n mdm-agent.exe {base}/boot/v1/agent/mdm-agent.exe?arch={arch}{variant} mdm-agent.exe || goto failed\n\
             iseq ${{platform}} pcbios && initrd -n bootmgr {img}/bootmgr bootmgr ||\n\
             initrd -n BCD {bcd} BCD || goto failed\n\
             initrd -n boot.sdi {img}/boot/boot.sdi boot.sdi || goto failed\n\
             initrd -n boot.wim {img}/sources/boot.wim boot.wim || goto failed\n\
             boot || goto failed\n\
             :failed\n\
             echo Windows PE could not be loaded. Booting from the local disk.\n\
             sleep 10\n\
             exit\n"
        ));
        return Ok(out);
    }
    if t.os_family == "debian" {
        let udeb = t
            .loop_udeb
            .ok_or("the boot image is not a Debian installation ISO (it has no loop-modules)")?;
        let args = if t.serial_console {
            console_args(t.arch)
        } else {
            String::new()
        };
        out.push_str(&crate::debian::boot_lines(
            base,
            t.image_id,
            &s,
            t.kernel_path,
            t.initrd_path,
            udeb,
            &args,
        ));
        return Ok(out);
    }
    let cmdline = installer_cmdline(t)?;
    out.push_str(&format!(
        "imgfree\n\
         kernel {img}/{} initrd=initrd {cmdline} || goto failed\n\
         initrd --name initrd {img}/{} || goto failed\n\
         boot || goto failed\n\
         :failed\n\
         echo The installer could not be loaded. Booting from the local disk.\n\
         sleep 10\n\
         exit\n",
        t.kernel_path, t.initrd_path
    ));
    Ok(out)
}

// ---- Windows -------------------------------------------------------------------------------------

/// `winpeshl.ini`: Windows PE runs our script instead of Setup.
pub fn winpeshl_ini() -> String {
    "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /k %SYSTEMROOT%\\System32\\mdmpe.cmd\r\n"
        .into()
}

/// `winpeshl.ini` for Windows 7, 8 and 8.1: Windows PE 3.0 of Windows 7 drops the arguments of
/// a `[LaunchApps]` entry, so it starts the agent alone, which then runs `mdmpe.cmd` beside it.
pub fn winpeshl_ini_legacy() -> String {
    "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\mdm-agent.exe\r\n".into()
}

/// `mdmpe.cmd`: start networking, install with `mdm-agent pe-install`, reboot.
pub fn mdmpe_cmd(base: &str, key: &str) -> String {
    format!(
        "@echo off\r\n\
         echo MyDM network install\r\n\
         wpeinit\r\n\
         wpeutil InitializeNetwork\r\n\
         X:\\Windows\\System32\\mdm-agent.exe pe-install --session-url {base}/boot/v1/s/{key}\r\n\
         if not \"%errorlevel%\"==\"0\" (\r\n\
         echo.\r\n\
         echo The install failed; see the message above. Type exit to reboot.\r\n\
         cmd /k\r\n\
         )\r\n\
         wpeutil reboot\r\n"
    )
}

/// What `mdm-agent pe-install` needs, as JSON (`/boot/v1/s/{key}/pe.json`).
pub fn pe_json(
    base: &str,
    key: &str,
    image_id: &str,
    install_image: &str,
    edition: &str,
    hostname: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "format": "boot_pe@1",
        "image_base": format!("{base}/boot/v1/images/{image_id}"),
        "install_image": install_image,
        "edition": edition,
        "hostname": hostname,
        "unattend": format!("{base}/boot/v1/s/{key}/unattend.xml"),
        "firstboot": format!("{base}/boot/v1/s/{key}/firstboot.ps1"),
        "events": format!("{base}/boot/v1/s/{key}/events"),
    })
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `en_US.UTF-8` -> `en-US`.
pub fn windows_locale(locale: &str) -> String {
    locale
        .split(['.', '@'])
        .next()
        .unwrap_or("en_US")
        .replace('_', "-")
}

/// The answer file the applied image reads at first boot (specialize and OOBE passes). Accounts
/// get no password here: the first-boot script makes them change it at first sign-in, and the
/// credential vault sets the administrator's (escrowed first).
pub fn unattend_xml(st: &ProfileSettings, hostname: Option<&str>, arch: Option<&str>) -> String {
    unattend_xml_for(st, hostname, arch, false)
}

/// [`unattend_xml`] for Windows 7, 8 and 8.1 too (`legacy`): their Setup refuses the answer file
/// when it names an OOBE setting it doesn't know: the online-account and local-account pages
/// (Windows 8.1 and 10) and the OEM registration page (Windows 8; Windows 7 stops at oobeSystem
/// with "a component or setting specified in the answer file does not exist", lab 4 Dec 2026).
pub fn unattend_xml_for(
    st: &ProfileSettings,
    hostname: Option<&str>,
    arch: Option<&str>,
    legacy: bool,
) -> String {
    let newer_oobe = if legacy {
        ""
    } else {
        "        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
"
    };
    let c = format!(
        r#"processorArchitecture="{}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS""#,
        crate::arch::windows_name(arch)
    );
    let loc = xml(&windows_locale(&st.locale));
    let name = hostname
        .map(|h| h.chars().take(15).collect::<String>())
        .unwrap_or_else(|| "*".into());
    let mut accounts = String::new();
    for a in &st.accounts {
        accounts.push_str(&format!(
            "          <LocalAccount wcm:action=\"add\"><Name>{}</Name><DisplayName>{}</DisplayName><Group>{}</Group><Password><Value></Value><PlainText>true</PlainText></Password></LocalAccount>\n",
            xml(&a.name),
            xml(if a.full_name.is_empty() { &a.name } else { &a.full_name }),
            if a.admin { "Administrators" } else { "Users" }
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<!-- Generated by MyDM for one network install. No passwords. -->
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" {c}>
      <ComputerName>{name}</ComputerName>
{product_key}      <TimeZone>{tz}</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" {c}>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" {c}>
      <InputLocale>{loc}</InputLocale>
      <SystemLocale>{loc}</SystemLocale>
      <UILanguage>{loc}</UILanguage>
      <UserLocale>{loc}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" {c}>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
{newer_oobe}        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
        <NetworkLocation>Work</NetworkLocation>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
{accounts}        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"#,
        tz = xml(&st.windows_timezone),
        product_key = if st.windows_product_key.is_empty() {
            String::new()
        } else {
            format!(
                "      <ProductKey>{}</ProductKey>\n",
                xml(&st.windows_product_key.to_ascii_uppercase())
            )
        },
    )
}

/// `firstboot.ps1`, run by `SetupComplete.cmd` as SYSTEM: enroll with the PowerShell one-liner
/// (retrying), make the profile's accounts set a password at first sign-in, report, then delete
/// itself (it holds a single-use token).
pub fn windows_firstboot(base: &str, key: &str, enroll: &str, st: &ProfileSettings) -> String {
    let accounts: Vec<String> = st
        .accounts
        .iter()
        .map(|a| format!("'{}'", a.name))
        .collect();
    format!(
        "# MyDM first boot: enroll this PC, then delete this script (it holds a single-use token).\r\n\
         $ErrorActionPreference = 'Continue'\r\n\
         function ev($k, $m) {{ try {{ Invoke-RestMethod -Method Post -Uri '{base}/boot/v1/s/{key}/events' -ContentType 'application/json' -Body (@{{kind=$k; message=$m}} | ConvertTo-Json) -TimeoutSec 10 -UseBasicParsing | Out-Null }} catch {{}} }}\r\n\
         ev 'first_boot' 'first boot: enrolling'\r\n\
         {certs}\
         foreach ($a in @({accts})) {{ net user $a /logonpasswordchg:yes | Out-Null }}\r\n\
         {note}\
         $ok = $false\r\n\
         for ($n = 0; $n -lt 30 -and -not $ok; $n++) {{\r\n\
         \x20 $global:LASTEXITCODE = 1\r\n\
         \x20 {enroll}\r\n\
         \x20 if ($LASTEXITCODE -eq 0) {{ $ok = $true }} else {{ Start-Sleep -Seconds 20 }}\r\n\
         }}\r\n\
         if ($ok) {{ ev 'enrolled' 'agent installed and enrolled' }} else {{ ev 'failed' 'enrollment failed 30 times; see %ProgramData%\\MDM\\enroll.log' }}\r\n\
         Remove-Item -Force \"$env:WINDIR\\Setup\\Scripts\\SetupComplete.cmd\", $PSCommandPath -ErrorAction SilentlyContinue\r\n",
        accts = accounts.join(", "),
        note = st.windows_note(),
        certs = st
            .windows_trusted_certs
            .iter()
            .map(|c| format!(
                "$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,[Convert]::FromBase64String('{c}')); foreach ($s in 'Root','TrustedPublisher') {{ $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($s, 'LocalMachine'); $st.Open('ReadWrite'); $st.Add($c); $st.Close() }}\r\n"
            ))
            .collect::<String>(),
    )
}

/// `firstboot.ps1` for Windows 7, 8 and 8.1 (PLAN.md "Windows 7, 8 and 8.1 agent"): the same job
/// as [`windows_firstboot`], but these Windows start with PowerShell 2.0 and without the SHA-2
/// support the agent MSI's signature needs, so it first installs `windows_prereqs` (downloaded
/// from this session's `prereq/{sha256}` route), restarting twice, and only then enrolls.
pub fn windows_firstboot_legacy(
    base: &str,
    key: &str,
    enroll: &str,
    st: &ProfileSettings,
) -> String {
    let accounts: Vec<String> = st
        .accounts
        .iter()
        .map(|a| format!("'{}'", a.name))
        .collect();
    let prereqs: Vec<String> = st
        .windows_prereqs
        .iter()
        .map(|f| format!("@{{n='{}'; s='{}'}}", f.name, f.sha256.to_ascii_lowercase()))
        .collect();
    let certs: String = st
        .windows_trusted_certs
        .iter()
        .map(|c| format!(
            "$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,[Convert]::FromBase64String('{c}')); foreach ($s in 'Root','TrustedPublisher') {{ $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($s, 'LocalMachine'); $st.Open('ReadWrite'); $st.Add($c); $st.Close() }}\n"
        ))
        .collect();
    include_str!("win7-firstboot.ps1")
        .replace("@SESSION@", &format!("{base}/boot/v1/s/{key}"))
        .replace("@PREREQS@", &prereqs.join(", "))
        .replace("@CERTS@", &certs)
        .replace("@ACCOUNTS@", &accounts.join(", "))
        .replace("@NOTE@", st.windows_note().trim_end())
        .replace("@ENROLL@", enroll)
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
}

/// `SetupComplete.cmd`: Windows runs it once as SYSTEM at the end of setup.
pub fn setupcomplete_cmd() -> String {
    "@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -File %WINDIR%\\Setup\\Scripts\\mdm-firstboot.ps1\r\n".into()
}

// ---- Ubuntu autoinstall -------------------------------------------------------------------------

/// Everything the Ubuntu answer file needs.
pub struct UbuntuInstall<'a> {
    pub base: &'a str,
    pub session_key: &'a str,
    pub hostname: Option<&'a str>,
    pub settings: &'a ProfileSettings,
    /// The enrollment one-liner (from `mdm_core::install::install_commands`), with the
    /// session's single-use token. Run once at first boot, then deleted.
    pub enroll_command: &'a str,
    /// The computer is being erased (contract §53): the installer overwrites its internal drives
    /// before it partitions them. Never for an ordinary install.
    pub overwrite: bool,
}

/// Overwrites every internal drive, all at once; the installer runs from memory. Partitioning
/// alone leaves the old data where it was. USB and network drives are left alone. `blkdiscard`
/// lets an SSD clear its cells too, also the spare ones that can't be written to from outside.
///
/// The live system turns on what it finds on the drives as it starts: the old system's LVM volume
/// group, swap, RAID sets. Those are let go first, and the kernel is made to read the now empty
/// partition tables afterwards. Otherwise the kernel still lists the old partitions and volumes,
/// the installer looks at them and then fails to take them apart, since their metadata is gone
/// (curtin's "removing previous storage devices"; lab run of 25 Dec 2026).
///
/// They are let go a second time once the drives are empty: while they are overwritten, udev can
/// turn the old volume group on again from what it still read, and curtin then finds a mapping
/// whose volume group is gone (`lvremove` "Volume group not found", lab run of 26 Dec 2026).
/// With the metadata gone, nothing can turn it on again after that.
const OVERWRITE: &str = r#"{ swapoff -a; vgchange -an; dmsetup remove_all; mdadm --stop --scan; } >/dev/null 2>&1; lsblk -dnro NAME,TYPE,RM,RO,TRAN | { while read -r n t rm ro tran; do [ "$t" = disk ] && [ "$rm" = 0 ] && [ "$ro" = 0 ] || continue; case "$n" in zram*|ram*|loop*|nbd*|fd*) continue ;; esac; case "$tran" in usb|iscsi|fc|fcoe|nbd) continue ;; esac; { blkdiscard -f "/dev/$n"; dd if=/dev/zero of="/dev/$n" bs=16M oflag=direct; blockdev --rereadpt "/dev/$n"; } >/dev/null 2>&1 & done; wait; }; { udevadm settle; vgchange -an; dmsetup remove_all --force; udevadm settle; } >/dev/null 2>&1; true"#;

fn yaml_str(s: &str) -> String {
    // JSON strings are valid YAML double-quoted scalars.
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// The first-boot script: enroll with retries, report progress, then remove itself and every copy
/// of the token (cloud-init and installer logs).
pub(crate) fn firstboot_script(u: &UbuntuInstall) -> String {
    let (base, key, enroll) = (u.base, u.session_key, u.enroll_command);
    // Only root can write it: the agent then knows that MyDM made the account.
    let note = match &u.settings.managed_account {
        Some(n) => format!(
            "mkdir -p /etc/mydm && echo '{n}' > /etc/mydm/installed-accounts && chmod 0600 /etc/mydm/installed-accounts\n"
        ),
        None => String::new(),
    };
    format!(
        r#"#!/bin/sh
# MyDM first boot: enroll this machine, then delete this script (it holds a single-use token).
ev() {{ curl -fsS -m 10 -H 'Content-Type: application/json' -d "{{\"kind\":\"$1\",\"message\":\"$2\"}}" {base}/boot/v1/s/{key}/events >/dev/null 2>&1 || true; }}
ev first_boot "first boot: enrolling"
{note}n=0
until {enroll}; do
  n=$((n+1))
  if [ $n -ge 30 ]; then ev failed "enrollment failed 30 times; see /var/log/mdm/enroll.log"; exit 1; fi
  sleep 20
done
ev enrolled "agent installed and enrolled"
rm -f /var/lib/cloud/instance/user-data.txt* /var/lib/cloud/instances/*/user-data.txt* /var/log/installer/autoinstall-user-data /autoinstall.yaml /root/anaconda-ks.cfg /root/original-ks.cfg
systemctl disable mdm-firstboot.service >/dev/null 2>&1
rm -f /etc/systemd/system/mdm-firstboot.service "$0"
"#
    )
}

pub fn ubuntu_user_data(u: &UbuntuInstall) -> String {
    let st = u.settings;
    let events = format!("{}/boot/v1/s/{}/events", u.base, u.session_key);
    let mut users = String::new();
    let mut late = Vec::new();
    for a in &st.accounts {
        users.push_str(&format!(
            "      - name: {}\n        gecos: {}\n        shell: /bin/bash\n        lock_passwd: true\n",
            a.name,
            yaml_str(&a.full_name)
        ));
        if a.admin {
            users.push_str("        groups: [adm, sudo]\n");
            if !st.ssh_keys.is_empty() {
                users.push_str("        ssh_authorized_keys:\n");
                for k in &st.ssh_keys {
                    users.push_str(&format!("          - {}\n", yaml_str(k)));
                }
            }
        } else {
            // Standard accounts: empty password that must be changed at the first console sign-in.
            late.push(format!("passwd -d {0} && chage -d 0 {0}", a.name));
        }
    }
    let script = firstboot_script(u);
    let unit = "[Unit]\nDescription=MyDM first-boot enrollment\nWants=network-online.target\nAfter=network-online.target cloud-final.service\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/mdm-firstboot\nRemainAfterExit=yes\n\n[Install]\nWantedBy=multi-user.target\n";
    let mut runcmd = late
        .iter()
        .map(|c| format!("      - {}\n", yaml_str(c)))
        .collect::<String>();
    runcmd.push_str("      - [systemctl, enable, --now, --no-block, mdm-firstboot.service]\n");
    let host = match u.hostname {
        Some(h) => format!("    hostname: {h}\n    preserve_hostname: false\n"),
        None => String::new(),
    };
    format!(
        "#cloud-config\n\
         # Generated by MyDM for one network install. Holds a single-use enrollment token; no passwords.\n\
         autoinstall:\n\
         \x20 version: 1\n\
         \x20 interactive-sections: []\n\
         \x20 locale: {locale}\n\
         \x20 keyboard:\n\
         \x20   layout: {kb}\n\
         \x20 timezone: {tz}\n\
         \x20 refresh-installer:\n\
         \x20   update: false\n\
         \x20 storage:\n\
         \x20   layout:\n\
         \x20     name: {layout}\n\
         \x20 ssh:\n\
         \x20   install-server: {ssh}\n\
         \x20   allow-pw: false\n\
         \x20 updates: security\n\
         \x20 apt:\n\
         \x20   fallback: offline-install\n\
         \x20   geoip: false\n\
         \x20 reporting:\n\
         \x20   mdm:\n\
         \x20     type: webhook\n\
         \x20     endpoint: {events}\n\
         \x20 early-commands:\n\
         \x20   - {early}\n\
         {overwrite}\
         \x20 late-commands:\n\
         \x20   - {late_ev}\n\
         \x20 error-commands:\n\
         \x20   - {error_ev}\n\
         \x20 shutdown: reboot\n\
         \x20 user-data:\n\
         {host}\
         \x20   users:\n\
         {users}\
         \x20   write_files:\n\
         \x20     - path: /usr/local/sbin/mdm-firstboot\n\
         \x20       permissions: '0700'\n\
         \x20       owner: root:root\n\
         \x20       content: {script}\n\
         \x20     - path: /etc/systemd/system/mdm-firstboot.service\n\
         \x20       permissions: '0644'\n\
         \x20       content: {unit}\n\
         \x20   runcmd:\n\
         {runcmd}",
        locale = yaml_str(&st.locale),
        kb = yaml_str(&st.keyboard),
        tz = yaml_str(&st.timezone),
        layout = st.disk_layout,
        ssh = st.ssh_server,
        early = yaml_str(&format!(
            "curl -fsS -m 10 -H 'Content-Type: application/json' -d '{{\"kind\":\"installing\",\"message\":\"installer started\"}}' {events} || true"
        )),
        // Before the installer looks at the drives.
        overwrite = if u.overwrite {
            format!(
                "    - {}\n    - {}\n",
                yaml_str(&format!(
                    "curl -fsS -m 10 -H 'Content-Type: application/json' -d '{{\"kind\":\"installing\",\"message\":\"overwriting the drives\"}}' {events} || true"
                )),
                yaml_str(OVERWRITE)
            )
        } else {
            String::new()
        },
        // A failed install tells the server why: the end of curtin's log (the server keeps the
        // whole event, the session shows its first 500 characters).
        error_ev = yaml_str(&format!(
            "python3 -c \"import json,urllib.request as u;t=open('/var/log/installer/curtin-install.log',errors='replace').read()[-4000:];u.urlopen(u.Request('{events}',json.dumps({{'kind':'failed','message':'install failed: '+t[-400:],'log':t}}).encode(),{{'Content-Type':'application/json'}}),timeout=10)\" || true"
        )),
        late_ev = yaml_str(&format!(
            "curl -fsS -m 10 -H 'Content-Type: application/json' -d '{{\"kind\":\"installed\",\"message\":\"OS installed; rebooting\"}}' {events} || true"
        )),
        script = yaml_str(&script),
        unit = yaml_str(unit),
    )
}

// ---- Rocky / Alma / RHEL kickstart ---------------------------------------------------------------

/// The kickstart answer file (RHEL 8-10 family). Same rules as the Ubuntu one: no passwords,
/// root locked, the administrator account locked until the credential vault sets its password,
/// other accounts set theirs at first sign-in, and a first-boot unit that enrolls with a
/// single-use token and deletes itself.
pub fn kickstart(u: &UbuntuInstall) -> String {
    kickstart_for(u, "rocky")
}

/// The kickstart for an installer of `os_family` (`rocky` or `fedora`). With
/// [`ProfileSettings::bootc_image`] set, Anaconda deploys that container image (`ostreecontainer`)
/// instead of packages: no `%packages`, Fedora images on btrfs (Bazzite's own layout), the first
/// boot script in `/etc` (writable on image-based systems, unlike `/usr`), and the image's origin
/// switched to its signature policy so later `bootc upgrade`s verify signatures
/// (docs/NETBOOT.md, "Bazzite and other bootc images").
pub fn kickstart_for(u: &UbuntuInstall, os_family: &str) -> String {
    let st = u.settings;
    let bootc = (!st.bootc_image.is_empty()).then_some(st.bootc_image.as_str());
    let events = format!("{}/boot/v1/s/{}/events", u.base, u.session_key);
    let ev = |kind: &str, msg: &str| {
        format!(
            "curl -fsS -m 10 -H 'Content-Type: application/json' -d '{{\"kind\":\"{kind}\",\"message\":\"{msg}\"}}' {events} || true"
        )
    };
    let mut pre = ev("installing", "installer started");
    if u.overwrite {
        pre = format!(
            "{pre}\n{}\n{OVERWRITE}",
            ev("installing", "overwriting the drives")
        );
    }
    let lang = st.locale.split('.').next().unwrap_or("en_US");
    let mut users = String::new();
    let mut post = String::new();
    for a in &st.accounts {
        let gecos = a.full_name.replace(['"', '\\', '$', '`'], "");
        if a.admin {
            users.push_str(&format!(
                "user --name={} --gecos=\"{gecos}\" --groups=wheel --lock\n",
                a.name
            ));
            for k in &st.ssh_keys {
                users.push_str(&format!("sshkey --username={} \"{k}\"\n", a.name));
            }
        } else {
            users.push_str(&format!("user --name={} --gecos=\"{gecos}\"\n", a.name));
            post.push_str(&format!("passwd -d {0} && chage -d 0 {0}\n", a.name));
        }
    }
    let host = u
        .hostname
        .map(|h| format!(" --hostname={h}"))
        .unwrap_or_default();
    let autopart = if bootc.is_some() && os_family == "fedora" {
        "autopart --type=btrfs"
    } else if st.disk_layout == "lvm" {
        "autopart --type=lvm"
    } else {
        "autopart --type=plain"
    };
    let ssh = if st.ssh_server {
        "services --enabled=sshd\n"
    } else {
        ""
    };
    // On Arm the kernel and Anaconda take the installer's own console over.
    let bootloader = if st.serial_console {
        format!("bootloader --append=\"{}\"", console_args(None))
    } else {
        "bootloader".to_string()
    };
    let script = firstboot_script(u);
    if let Some(image) = bootc {
        // The installer has neither the image's signature policy nor its keys, so it pulls without
        // checking; the %post below points the origin at the image's own policy (Universal Blue
        // images ship a sigstore policy for ghcr.io/ublue-os), as Universal Blue's ISOs do.
        return format!(
            "# Generated by MyDM for one network install. Holds a single-use enrollment token; no passwords.\n\
             text\n\
             lang {lang}.UTF-8\n\
             keyboard {kb}\n\
             timezone {tz} --utc\n\
             network --bootproto=dhcp --activate{host}\n\
             rootpw --lock\n\
             {users}\
             zerombr\n\
             clearpart --all --initlabel\n\
             {autopart}\n\
             {bootloader}\n\
             firstboot --disabled\n\
             selinux --enforcing\n\
             {ssh}\
             ostreecontainer --url={image} --transport=registry --no-signature-verification\n\
             reboot\n\n\
             %pre\n{pre}\n%end\n\n\
             %post --erroronfail\n\
             {post}\
             bootc switch --mutate-in-place --enforce-container-sigpolicy --transport registry {image}\n\
             # Anaconda sets multi-user.target for container payloads: keep the image's own default\n\
             # (graphical on desktop images such as Bazzite).\n\
             rm -f /etc/systemd/system/default.target\n\
             mkdir -p /etc/mydm\n\
             cat > /etc/mydm/firstboot.sh <<'MDMEOF'\n{script}MDMEOF\n\
             chmod 0700 /etc/mydm/firstboot.sh\n\
             cat > /etc/systemd/system/mdm-firstboot.service <<'MDMEOF'\n{unit}MDMEOF\n\
             systemctl enable mdm-firstboot.service\n\
             {posted}\n\
             %end\n",
            kb = st.keyboard,
            tz = st.timezone,
            posted = ev("installed", "OS installed; rebooting"),
            unit = FIRSTBOOT_UNIT.replace(
                "ExecStart=/usr/local/sbin/mdm-firstboot",
                "ExecStart=/bin/sh /etc/mydm/firstboot.sh"
            ),
        );
    }
    format!(
        "# Generated by MyDM for one network install. Holds a single-use enrollment token; no passwords.\n\
         text\n\
         lang {lang}.UTF-8\n\
         keyboard {kb}\n\
         timezone {tz} --utc\n\
         network --bootproto=dhcp --activate{host}\n\
         rootpw --lock\n\
         {users}\
         zerombr\n\
         clearpart --all --initlabel\n\
         {autopart}\n\
         {bootloader}\n\
         firstboot --disabled\n\
         selinux --enforcing\n\
         {ssh}\
         reboot\n\n\
         %packages\n@^minimal-environment\ncurl\nopenssh-server\n%end\n\n\
         %pre\n{pre}\n%end\n\n\
         %post --erroronfail\n\
         {post}\
         mkdir -p /usr/local/sbin\n\
         cat > /usr/local/sbin/mdm-firstboot <<'MDMEOF'\n{script}MDMEOF\n\
         chmod 0700 /usr/local/sbin/mdm-firstboot\n\
         cat > /etc/systemd/system/mdm-firstboot.service <<'MDMEOF'\n{unit}MDMEOF\n\
         systemctl enable mdm-firstboot.service\n\
         {posted}\n\
         %end\n",
        kb = st.keyboard,
        tz = st.timezone,
        posted = ev("installed", "OS installed; rebooting"),
        unit = FIRSTBOOT_UNIT,
    )
}

pub(crate) const FIRSTBOOT_UNIT: &str = "[Unit]\nDescription=MyDM first-boot enrollment\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/mdm-firstboot\nRemainAfterExit=yes\n\n[Install]\nWantedBy=multi-user.target\n";

pub fn ubuntu_meta_data(session_id: &str, hostname: Option<&str>) -> String {
    format!(
        "instance-id: mdm-{session_id}\nlocal-hostname: {}\n",
        hostname.unwrap_or("ubuntu")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_console_reaches_installer_and_installed_system() {
        let t = |os_family, serial_console| BootTarget {
            base: "http://mdm.lan",
            os_family,
            windows_version: None,
            arch: None,
            image_id: "img",
            kernel_path: "k",
            initrd_path: "i",
            session_key: "KEY",
            title: "",
            profile: "",
            os_label: "",
            hostname: "",
            ipv6: false,
            countdown_secs: 0,
            serial_console,
            loop_udeb: None,
        };
        let args = "console=tty0 console=ttyS0,115200n8";
        let ubuntu = install_boot(&t("ubuntu", true)).unwrap();
        assert!(ubuntu.contains(&format!("--- {args} || goto failed")));
        assert!(!install_boot(&t("ubuntu", false))
            .unwrap()
            .contains("console=tty"));
        assert!(install_boot(&t("rocky", true))
            .unwrap()
            .contains(&format!("inst.text {args} ||")));
        let mut st = settings();
        let ks = |st: &ProfileSettings| {
            kickstart(&UbuntuInstall {
                base: "http://mdm.lan",
                session_key: "KEY",
                hostname: None,
                settings: st,
                enroll_command: "true",
                overwrite: false,
            })
        };
        assert!(ks(&st).contains("\nbootloader\n"));
        st.serial_console = true;
        assert!(ks(&st).contains(&format!("\nbootloader --append=\"{args}\"\n")));
    }

    #[test]
    fn only_an_erase_overwrites_the_drives() {
        let st = settings();
        let of = |overwrite| UbuntuInstall {
            base: "http://mdm.lan",
            session_key: "KEY",
            hostname: None,
            settings: &st,
            enroll_command: "true",
            overwrite,
        };
        for text in [ubuntu_user_data(&of(false)), kickstart(&of(false))] {
            assert!(!text.contains("dd if=") && !text.contains("blkdiscard"));
        }
        let y = ubuntu_user_data(&of(true));
        let early = &y[y.find("early-commands:").unwrap()..y.find("late-commands:").unwrap()];
        let last = early.trim_end().lines().last().unwrap();
        let cmd: String = serde_json::from_str(last.trim().trim_start_matches("- ")).unwrap();
        assert_eq!(cmd, OVERWRITE);
        let k = kickstart(&of(true));
        let pre = &k[k.find("%pre").unwrap()..];
        assert!(pre[..pre.find("%end").unwrap()].contains(OVERWRITE));
    }

    fn settings() -> ProfileSettings {
        ProfileSettings {
            accounts: vec![
                Account {
                    name: "labadmin".into(),
                    full_name: "Lab Admin".into(),
                    admin: true,
                },
                Account {
                    name: "alice".into(),
                    full_name: "Alice".into(),
                    admin: false,
                },
            ],
            ssh_server: true,
            ssh_keys: vec!["ssh-ed25519 AAAAC3Nz lab".into()],
            ..Default::default()
        }
    }

    #[test]
    fn validates_settings() {
        assert!(settings().validate().is_ok());
        let mut s = settings();
        s.accounts[0].name = "Root".into();
        assert!(s.validate().is_err());
        let mut s = settings();
        s.hostname = "pc-{serial}".into();
        assert!(s.validate().is_ok());
        s.hostname = "pc;reboot".into();
        assert!(s.validate().is_err());
        let mut s = settings();
        s.timezone = "UTC\nruncmd".into();
        assert!(s.validate().is_err());
        let s: ProfileSettings = serde_json::from_str(r#"{"future_field": 1}"#).unwrap();
        assert_eq!(s, ProfileSettings::default());
    }

    #[test]
    fn managed_administrator_reaches_every_installer() {
        let mut st = settings();
        st.managed_admin = true;
        let linux = |st: &ProfileSettings| {
            let u = UbuntuInstall {
                base: "http://mdm.lan",
                session_key: "KEY",
                hostname: None,
                settings: st,
                enroll_command: "true",
                overwrite: false,
            };
            let mut image = st.clone();
            image.bootc_image = "ghcr.io/ublue-os/bazzite:stable".into();
            let bootc = kickstart_for(
                &UbuntuInstall {
                    settings: &image,
                    ..u
                },
                "fedora",
            );
            [ubuntu_user_data(&u), kickstart(&u), bootc]
        };
        let windows = |st: &ProfileSettings| {
            [
                windows_firstboot("http://mdm.lan", "KEY", "enroll", st),
                windows_firstboot_legacy("http://mdm.lan", "KEY", "enroll", st),
            ]
        };
        // Not resolved: no account and no note.
        for f in linux(&st).iter().chain(&windows(&st)) {
            assert!(!f.contains("nstalled-accounts") && !f.contains("InstalledAccounts"));
            assert!(!f.contains("@NOTE@"));
        }
        st.add_managed("acme-admin");
        assert_eq!(st.accounts.len(), 3);
        let [ubuntu, rocky, bootc] = linux(&st);
        assert!(ubuntu.contains("- name: acme-admin\n"));
        for f in [&rocky, &bootc] {
            assert!(f.contains("user --name=acme-admin --gecos=\"\" --groups=wheel --lock\n"));
            assert!(f.contains("sshkey --username=acme-admin \"ssh-ed25519 AAAAC3Nz lab\""));
        }
        for f in [&ubuntu, &rocky, &bootc] {
            assert!(f.contains("echo 'acme-admin' > /etc/mydm/installed-accounts"));
        }
        for f in windows(&st) {
            assert!(f.contains("'labadmin', 'alice', 'acme-admin'"));
            assert!(f.contains(
                "-Name InstalledAccounts -PropertyType MultiString -Value @('acme-admin')"
            ));
        }
        assert!(unattend_xml(&st, None, None).contains(
            "<Name>acme-admin</Name><DisplayName>acme-admin</DisplayName><Group>Administrators"
        ));
        // An account typed into the profile under the same name becomes the managed one.
        st.add_managed("alice");
        assert_eq!(st.accounts.len(), 3);
        assert!(st.accounts[1].admin);
        // The resolved name never ends up in a stored profile.
        let v = serde_json::to_value(&st).unwrap();
        assert!(v.get("managed_account").is_none());
        assert_eq!(v["managed_admin"], true);
    }

    #[test]
    fn hostname_rules() {
        assert_eq!(
            expand_hostname("pc-{serial}", "VMware-56 4d 12 ab"),
            "pc-vmware564d12ab"
        );
        assert!(valid_hostname("pc-1"));
        assert!(!valid_hostname("-pc"));
        assert!(!valid_hostname("1234"));
    }

    #[test]
    fn menus_have_no_injection() {
        assert_eq!(ipxe_text("a $ b\nshell"), "a S b shell");
        let m = choice_menu(&MenuChoices {
            base: "http://mdm.lan",
            title: "Unknown $x",
            known_device: None,
            timeout_secs: 60,
            upstream: false,
            host_id: "h1",
        });
        assert!(m.contains("item --gap Unknown Sx"));
        // Every choice has a number key as well as the arrow keys.
        assert!(m.contains("item --key 1 disk   1.  Boot from the local disk"));
        assert!(m.contains("item --key 2 pair "));
        assert!(m.contains("item --key 3 code "));
        assert!(m.contains("item --key 4 net "));
        assert!(m.contains(
            ":net
"
        ));
        assert!(m.contains("IPv6 ${mdm_v6} (${mdm_src6})"));
        assert!(m.contains("iseq ${net0.ndp/ip6} ${net0/ip6} && set mdm_src6 SLAAC"));
        assert!(m.contains("IPv4 DNS${esc:string}[6;22H${mdm_dns4}"));
        assert!(m.contains("IPv6 DNS${esc:string}[9;22H${mdm_dns6}"));
        assert!(m.contains("chain --autofree http://mdm.lan/boot/v1/code##params"));
        assert!(!m.contains("boot.netboot.xyz"));
        assert!(tftp_menu("http://mdm.lan:8081").contains("/boot/v1/menu.ipxe?mac=${mac:hexhyp}"));
        assert!(tftp_local_vars("http://mdm.lan:8081").ends_with(
            "\nisset ${proxydhcp/next-server} && iseq ${next-server} ${proxydhcp/next-server} && \
             set use_proxydhcp_settings true ||\n"
        ));
        // The machine's own architecture, not the 32-bit BIOS loader's.
        let m = tftp_menu("http://mdm.lan:8081");
        assert!(m.contains("cpuid --ext 29 && set mdm_arch x86_64"));
        assert!(m.find("set mdm_arch") < m.find("chain "));
        assert!(m.contains("&arch=${mdm_arch}&"));
        let t = tftp_menu("http://[fd00::5]:8081");
        assert!(t.contains("chain --autofree http://[fd00::5]:8081/boot/v1/menu.ipxe?"));
        assert!(t.contains("&ip6=${net0/ip6}&len6=${net0/len6}"));
        assert!(t.contains("&dhcp6=${net0.dhcpv6/ip6}&slaac=${net0.ndp/ip6}"));
        assert!(t.contains("isset ${net0/ip6} || ifconf"));
        // Known device: no install entries without an admin.
        let k = choice_menu(&MenuChoices {
            base: "http://mdm.lan",
            title: "pc-1",
            known_device: Some("pc-1"),
            timeout_secs: 10,
            upstream: true,
            host_id: "h1",
        });
        assert!(k.contains("item --key 2 pair   2.  Request a reinstall of pc-1"));
        assert!(!k.contains(" code   "));
        assert!(k.contains("item --key 4 tools "));
        let w = pairing_wait("http://mdm.lan", "KEY", "342761", "VMware");
        assert!(w.contains("3 4 2 7 6 1"));
        assert_eq!(os_label("windows", Some("11")), "Windows 11");
        assert_eq!(
            os_label("windows", Some("6.1.7601.17514 (win7sp1_rtm.101119-1850)")),
            "Windows 7"
        );
        assert_eq!(os_label("rocky", None), "Rocky Linux");
    }

    #[test]
    fn windows_7_install_files() {
        let mut st = ProfileSettings {
            accounts: vec![Account {
                name: "labadmin".into(),
                full_name: String::new(),
                admin: true,
            }],
            ..Default::default()
        };
        st.windows_prereqs = vec![PrereqFile {
            name: "windows6.1-kb4474419-v3-x64.msu".into(),
            sha256: "A".repeat(64),
        }];
        assert!(st.validate().is_ok());
        let xml = unattend_xml_for(&st, Some("pc7"), None, true);
        assert!(
            !xml.contains("HideOnlineAccountScreens")
                && !xml.contains("HideLocalAccountScreen")
                && !xml.contains("HideOEMRegistrationScreen")
        );
        assert!(xml.contains("<HideEULAPage>true</HideEULAPage>"));
        assert!(!xml.contains("<ProductKey>"));
        let mut keyed = st.clone();
        keyed.windows_product_key = "gcrjd-8nw9h-f2cdx-ccm8d-9d6t9".into();
        assert!(keyed.validate().is_ok());
        assert!(unattend_xml_for(&keyed, None, None, true)
            .contains("<ProductKey>GCRJD-8NW9H-F2CDX-CCM8D-9D6T9</ProductKey>"));
        keyed.windows_product_key = "not-a-key".into();
        assert!(keyed.validate().is_err());
        let newer = unattend_xml(&st, None, None);
        assert!(
            newer.contains("HideLocalAccountScreen") && newer.contains("HideOEMRegistrationScreen")
        );
        let ps = windows_firstboot_legacy("http://mdm", "k1", "ENROLL-ME", &st);
        for t in [
            "@SESSION@",
            "@PREREQS@",
            "@CERTS@",
            "@ACCOUNTS@",
            "@ENROLL@",
        ] {
            assert!(!ps.contains(t), "{t} left");
        }
        assert!(ps.contains("$base = 'http://mdm/boot/v1/s/k1'"));
        assert!(ps.contains(&format!(
            "@{{n='windows6.1-kb4474419-v3-x64.msu'; s='{}'}}",
            "a".repeat(64)
        )));
        assert!(ps.contains("ENROLL-ME") && ps.contains("'labadmin'") && ps.contains("\r\n"));
        // Names that could break out of the script are refused.
        st.windows_prereqs[0].name = "x';evil.msu".into();
        assert!(st.validate().is_err());
        st.windows_prereqs[0].name = "tool.zip".into();
        assert!(st.validate().is_err());
        assert!(winpeshl_ini_legacy().contains("mdm-agent.exe\r\n"));
    }

    #[test]
    fn ubuntu_boot_and_user_data() {
        let b = install_boot(&BootTarget {
            base: "http://mdm.lan",
            os_family: "ubuntu",
            windows_version: None,
            arch: None,
            image_id: "img1",
            kernel_path: "casper/vmlinuz",
            initrd_path: "casper/initrd",
            session_key: "KEY",
            title: "Installing",
            profile: "Lab",
            os_label: "Ubuntu 24.04",
            hostname: "pc-1",
            ipv6: false,
            countdown_secs: 10,
            serial_console: false,
            loop_udeb: None,
        })
        .unwrap();
        assert!(b.contains("kernel http://mdm.lan/boot/v1/images/img1/casper/vmlinuz initrd=initrd ip=dhcp url=http://mdm.lan/boot/v1/iso/img1/image.iso autoinstall ds=nocloud-net;s=http://mdm.lan/boot/v1/s/KEY/"));
        assert!(b.contains("prompt --timeout 10000"));
        assert!(b.contains("Installs${esc:string}[5;22H${hi}Ubuntu 24.04${off}"));
        assert!(b.contains("Host name${esc:string}[6;22Hpc-1"));
        let st = settings();
        let y = ubuntu_user_data(&UbuntuInstall {
            base: "http://mdm.lan",
            session_key: "KEY",
            hostname: Some("pc-1"),
            settings: &st,
            enroll_command: "curl -fsSL http://mdm.lan/mdm/install.sh -o /tmp/mdm-install.sh && sudo sh /tmp/mdm-install.sh --token mdmenr_x",
            overwrite: false,
        });
        assert!(y.starts_with("#cloud-config\n"));
        assert!(y.contains("endpoint: http://mdm.lan/boot/v1/s/KEY/events"));
        assert!(y.contains("- name: labadmin"));
        assert!(y.contains("lock_passwd: true"));
        assert!(y.contains("passwd -d alice && chage -d 0 alice"));
        assert!(!y.contains("password:"));
        assert!(y.contains("hostname: pc-1"));
        // The token lives only in the first-boot script, which deletes itself.
        assert_eq!(y.matches("mdmenr_x").count(), 1);
        // Without the loop driver the ISO can't be mounted: not a Debian installation ISO.
        assert!(install_boot(&BootTarget {
            base: "x",
            os_family: "debian",
            windows_version: None,
            arch: None,
            image_id: "i",
            kernel_path: "",
            initrd_path: "",
            session_key: "k",
            title: "",
            profile: "",
            os_label: "",
            hostname: "",
            ipv6: false,
            countdown_secs: 0,
            serial_console: false,
            loop_udeb: None,
        })
        .is_err());
    }

    #[test]
    fn windows_files() {
        let b = install_boot(&BootTarget {
            base: "http://mdm.lan",
            os_family: "windows",
            windows_version: None,
            arch: None,
            image_id: "img",
            kernel_path: "",
            initrd_path: "",
            session_key: "KEY",
            title: "Installing",
            profile: "Lab",
            os_label: "Ubuntu 24.04",
            hostname: "pc-1",
            ipv6: false,
            countdown_secs: 10,
            serial_console: false,
            loop_udeb: None,
        })
        .unwrap();
        assert!(b.contains("kernel http://mdm.lan/boot/v1/loader/wimboot || goto failed"));
        // Windows 7, 8 and 8.1: MyDM's one-CPU BCD (Windows PE 3.0 crashes on several CPUs
        // otherwise) and the win7 agent build.
        let legacy = install_boot(&BootTarget {
            base: "http://mdm.lan",
            os_family: "windows",
            windows_version: Some("6.1.7601"),
            arch: None,
            image_id: "img",
            kernel_path: "",
            initrd_path: "",
            session_key: "KEY",
            title: "Installing",
            profile: "Lab",
            os_label: "Windows 7",
            hostname: "pc-1",
            ipv6: false,
            countdown_secs: 10,
            serial_console: false,
            loop_udeb: None,
        })
        .unwrap();
        assert!(legacy.contains("initrd -n BCD http://mdm.lan/boot/v1/loader/bcd-onecpu BCD"));
        assert!(b.contains("initrd -n BCD http://mdm.lan/boot/v1/images/img/boot/bcd BCD"));
        // The store is a BCD hive (regf) that sets onecpu.
        assert_eq!(&BCD_ONECPU_BYTES[..4], b"regf");
        assert!(legacy.contains("mdm-agent.exe?arch=x86_64&variant=win7 mdm-agent.exe"));
        // Windows PE gets the agent for the image's processor (x64 when not recorded).
        assert!(b.contains("/boot/v1/agent/mdm-agent.exe?arch=x86_64 mdm-agent.exe"));
        let t = |arch| BootTarget {
            base: "http://mdm.lan",
            os_family: "windows",
            windows_version: None,
            arch: Some(arch),
            image_id: "img",
            kernel_path: "",
            initrd_path: "",
            session_key: "KEY",
            title: "",
            profile: "",
            os_label: "",
            hostname: "",
            ipv6: false,
            countdown_secs: 0,
            serial_console: false,
            loop_udeb: None,
        };
        assert!(install_boot(&t("i686"))
            .unwrap()
            .contains("mdm-agent.exe?arch=i686 mdm-agent.exe"));
        assert!(install_boot(&t("aarch64")).is_err());
        let st = ProfileSettings::default();
        assert!(unattend_xml(&st, None, Some("i686")).contains(r#"processorArchitecture="x86""#));
        assert!(unattend_xml(&st, None, None).contains(r#"processorArchitecture="amd64""#));
        assert_eq!(
            default_boot_files("debian", Some("aarch64")),
            Some(("install.a64/vmlinuz", "install.a64/initrd.gz"))
        );
        assert!(b.contains(
            "initrd -n boot.wim http://mdm.lan/boot/v1/images/img/sources/boot.wim boot.wim"
        ));
        assert!(b.contains("initrd -n winpeshl.ini http://mdm.lan/boot/v1/s/KEY/winpeshl.ini"));
        assert!(mdmpe_cmd("http://mdm.lan", "KEY")
            .contains("pe-install --session-url http://mdm.lan/boot/v1/s/KEY"));
        let mut st = settings();
        st.accounts[1].full_name = "Alice <&>".into();
        let x = unattend_xml(&st, Some("averyveryverylongname"), None);
        assert!(x.contains("<ComputerName>averyveryverylo</ComputerName>"));
        assert!(x.contains("<Name>labadmin</Name><DisplayName>Lab Admin</DisplayName><Group>Administrators</Group>"));
        assert!(x.contains("Alice &lt;&amp;&gt;"));
        assert!(x.contains("<Value></Value>"));
        assert!(x.contains("<InputLocale>en-US</InputLocale>"));
        let f = windows_firstboot(
            "http://mdm.lan",
            "KEY",
            "iwr x; powershell -File y -Token mdmenr_t",
            &st,
        );
        assert_eq!(f.matches("mdmenr_t").count(), 1);
        assert!(f.contains("net user $a /logonpasswordchg:yes"));
        assert!(f.contains("'labadmin', 'alice'"));
        assert!(!f.contains("X509Store"));
        st.accounts[1].full_name = "Alice".into();
        st.windows_trusted_certs = vec!["A".repeat(120)];
        assert!(st.validate().is_ok());
        let f = windows_firstboot("http://mdm.lan", "KEY", "x", &st);
        assert!(
            f.contains("X509Store($s, 'LocalMachine')") && f.find("X509Store") < f.find("for ($n")
        );
        st.windows_trusted_certs = vec!["A'; rm".repeat(30)];
        assert!(st.validate().is_err());
        let pe = pe_json(
            "http://mdm.lan",
            "KEY",
            "img",
            "sources/install.wim",
            "Windows 11 Pro",
            Some("pc1"),
        );
        assert_eq!(pe["format"], "boot_pe@1");
    }

    #[test]
    fn container_refs() {
        for ok in [
            "ghcr.io/ublue-os/bazzite:stable",
            "ghcr.io/ublue-os/bazzite-gnome-nvidia:testing",
            "quay.io/fedora/fedora-bootc:43",
            "registry.lan:5000/os/bazzite-deck",
            "localhost/bazzite:latest",
            "ghcr.io/ublue-os/bazzite@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(valid_container_ref(ok), "{ok}");
        }
        for bad in [
            "",
            "bazzite:stable",
            "ublue-os/bazzite:stable",
            "ghcr.io/ublue-os/Bazzite:stable",
            "ghcr.io/ublue-os/bazzite:stable --transport=oci",
            "ghcr.io/ublue-os/bazzite:stable\nrootpw x",
            "ghcr.io/ublue-os/bazzite;reboot",
            "ghcr.io/ublue-os/bazzite$(id)",
            "ghcr.io//bazzite",
            "ghcr.io/ublue-os/bazzite:",
            "ghcr.io/ublue-os/bazzite@sha256:xyz",
            "-x.io/a",
        ] {
            assert!(!valid_container_ref(bad), "{bad:?}");
        }
        let mut s = settings();
        s.bootc_image = "ghcr.io/ublue-os/bazzite:stable && reboot".into();
        assert!(s.validate().is_err());
        s.bootc_image = "ghcr.io/ublue-os/bazzite:stable".into();
        assert!(s.validate().is_ok());
        assert_eq!(bootc_label("ghcr.io/ublue-os/bazzite:stable"), "Bazzite");
        assert_eq!(
            bootc_label("ghcr.io/ublue-os/bazzite-gnome-nvidia:stable"),
            "Bazzite (gnome-nvidia)"
        );
        assert_eq!(
            bootc_label("quay.io/fedora/fedora-bootc:43"),
            "fedora-bootc"
        );
        assert_eq!(os_label("fedora", Some("43")), "Fedora 43");
    }

    #[test]
    fn bazzite_kickstart() {
        let mut st = settings();
        st.bootc_image = "ghcr.io/ublue-os/bazzite:stable".into();
        let ks = kickstart_for(
            &UbuntuInstall {
                base: "http://mdm.lan",
                session_key: "KEY",
                hostname: Some("pc-1"),
                settings: &st,
                enroll_command: "curl x && sudo sh /tmp/mdm-install.sh --token mdmenr_k",
                overwrite: false,
            },
            "fedora",
        );
        assert!(ks.contains(
            "ostreecontainer --url=ghcr.io/ublue-os/bazzite:stable --transport=registry --no-signature-verification\n"
        ));
        assert!(ks.contains(
            "bootc switch --mutate-in-place --enforce-container-sigpolicy --transport registry ghcr.io/ublue-os/bazzite:stable\n"
        ));
        assert!(ks.contains("autopart --type=btrfs\n"));
        assert!(ks.contains("rm -f /etc/systemd/system/default.target\n"));
        assert!(!ks.contains("%packages"));
        assert!(ks.contains("rootpw --lock"));
        assert!(ks.contains("user --name=labadmin --gecos=\"Lab Admin\" --groups=wheel --lock"));
        assert!(ks.contains("passwd -d alice && chage -d 0 alice"));
        assert!(ks.contains("cat > /etc/mydm/firstboot.sh <<'MDMEOF'"));
        assert!(ks.contains("ExecStart=/bin/sh /etc/mydm/firstboot.sh"));
        assert!(!ks.contains("/usr/local/sbin"));
        assert!(ks.contains("rm -f /var/lib/cloud") && ks.contains("/root/anaconda-ks.cfg"));
        assert_eq!(ks.matches("mdmenr_k").count(), 1);
        assert!(!ks.contains("--password") && !ks.contains("--iscrypted"));
        // Rocky with an image (RHEL image mode) keeps its own partitioning.
        let rocky = kickstart_for(
            &UbuntuInstall {
                base: "http://mdm.lan",
                session_key: "KEY",
                hostname: None,
                settings: &st,
                enroll_command: "true",
                overwrite: false,
            },
            "rocky",
        );
        assert!(rocky.contains("autopart --type=lvm\n") && rocky.contains("ostreecontainer"));
        let b = install_boot(&BootTarget {
            base: "http://mdm.lan",
            os_family: "fedora",
            windows_version: None,
            arch: None,
            image_id: "f",
            kernel_path: "images/pxeboot/vmlinuz",
            initrd_path: "images/pxeboot/initrd.img",
            session_key: "KEY",
            title: "",
            profile: "",
            os_label: "",
            hostname: "",
            ipv6: false,
            countdown_secs: 0,
            serial_console: false,
            loop_udeb: None,
        })
        .unwrap();
        assert!(b.contains(
            "ip=dhcp inst.stage2=http://mdm.lan/boot/v1/images/f inst.ks=http://mdm.lan/boot/v1/s/KEY/ks.cfg inst.text"
        ));
        assert_eq!(
            default_boot_files("fedora", None),
            Some(("images/pxeboot/vmlinuz", "images/pxeboot/initrd.img"))
        );
    }

    #[test]
    fn rocky_kickstart() {
        let st = settings();
        let ks = kickstart(&UbuntuInstall {
            base: "http://mdm.lan",
            session_key: "KEY",
            hostname: Some("pc-1"),
            settings: &st,
            enroll_command: "curl x && sudo sh /tmp/mdm-install.sh --token mdmenr_k",
            overwrite: false,
        });
        assert!(ks.contains("rootpw --lock"));
        assert!(ks.contains("user --name=labadmin --gecos=\"Lab Admin\" --groups=wheel --lock"));
        assert!(ks.contains("sshkey --username=labadmin \"ssh-ed25519 AAAAC3Nz lab\""));
        assert!(ks.contains("passwd -d alice && chage -d 0 alice"));
        assert!(ks.contains("network --bootproto=dhcp --activate --hostname=pc-1"));
        assert!(ks.contains("systemctl enable mdm-firstboot.service"));
        assert_eq!(ks.matches("mdmenr_k").count(), 1);
        assert!(!ks.contains("--password") && !ks.contains("--iscrypted"));
        let b = install_boot(&BootTarget {
            base: "http://mdm.lan",
            os_family: "rocky",
            windows_version: None,
            arch: None,
            image_id: "r",
            kernel_path: "images/pxeboot/vmlinuz",
            initrd_path: "images/pxeboot/initrd.img",
            session_key: "KEY",
            title: "",
            profile: "",
            os_label: "",
            hostname: "",
            ipv6: false,
            countdown_secs: 0,
            serial_console: false,
            loop_udeb: None,
        })
        .unwrap();
        assert!(b.contains(
            "inst.repo=http://mdm.lan/boot/v1/images/r inst.ks=http://mdm.lan/boot/v1/s/KEY/ks.cfg"
        ));
    }
}
