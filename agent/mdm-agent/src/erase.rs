// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Erasing this computer on a signed `wipe` (docs/contracts/v1.md §53,
//! docs/design/erase-windows-and-linux-devices.md). Security path: it erases disks.
//!
//! The order matters: [`prepare`] checks everything and changes nothing that matters, the server
//! is told and answers, and only then [`begin`] runs. Windows resets itself; Linux restarts once
//! into the installer of the boot profile the command names, through a GRUB entry for one start.
//! When the computer is still there afterwards, [`again`] repeats the last step a few times.

use crate::net::Client;
use crate::sys::{RegValue, Sys};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::erase::{File, How, Reinstall, Report, StartRequest};
use mdm_core::policy::Command;
use mdm_core::{secrets, Platform};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::path::Path;

const VERSION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
/// Written once the server knows the erase begins; gone with the disk when it succeeds.
const STATE: &str = "erase.json";
/// How often the last step is tried, within [`RETRY_HOURS`] (the install session's lifetime).
const MAX_TRIES: u32 = 3;
const RETRY_HOURS: i64 = 24;

/// Where the installer's files wait for the restart.
const BOOT_DIR: &str = "/boot/mydm-erase";
const ENTRY: &str = "mydm-erase";
const BEGIN_MARK: &str = "# MyDM erase: begin";
const END_MARK: &str = "# MyDM erase: end";
/// Room left free on the file system of `/boot`.
const SPARE: u64 = 16 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Begun {
    command_id: uuid::Uuid,
    how: How,
    at: DateTime<Utc>,
    tries: u32,
}

/// Checked and ready: what [`begin`] needs.
#[derive(Debug)]
pub struct Prepared {
    command_id: uuid::Uuid,
    how: How,
    /// Linux: the install's one-time key.
    key: Option<String>,
}

impl Prepared {
    pub fn command_id(&self) -> uuid::Uuid {
        self.command_id
    }
}

/// Why an erase doesn't start.
#[derive(Debug)]
pub enum Refused {
    /// This computer can't, or not now: answered `failed`, the device stays as it is.
    No(String),
    /// The server couldn't be reached or is busy: tried again at the next round.
    Later(String),
}

/// GRUB's configuration folder and the prefix of its tools.
fn grub(sys: &dyn Sys) -> Option<(&'static str, &'static str)> {
    [("/boot/grub2", "grub2-"), ("/boot/grub", "grub-")]
        .into_iter()
        .find(|(dir, _)| sys.exists(Path::new(&format!("{dir}/grub.cfg"))))
}

/// The `erase` field of the `mdm` inventory section. `None`: nothing to say (FreeBSD, Android).
pub fn report(sys: &dyn Sys) -> Option<Report> {
    let how = match sys.platform() {
        Platform::Windows => windows(sys).map(|()| How::WindowsReset),
        Platform::Linux => linux(sys).map(|()| How::LinuxReinstall),
        _ => return None,
    };
    Some(match how {
        Ok(h) => Report {
            how: Some(h),
            reason: None,
        },
        Err(reason) => Report {
            how: None,
            reason: Some(reason),
        },
    })
}

fn windows(sys: &dyn Sys) -> Result<(), String> {
    if let Some(why) = crate::winver::needs_windows_10(sys) {
        return Err(why);
    }
    let reg = |name: &str| match sys.reg_get(VERSION_KEY, name) {
        Ok(Some(RegValue::String(s))) => s,
        _ => String::new(),
    };
    if reg("InstallationType").starts_with("Server") {
        return Err("Windows Server has no \"Reset this PC\"".into());
    }
    // Home editions (`Core`, `CoreN`, `CoreSingleLanguage`, …) have no remote reset.
    if reg("EditionID").starts_with("Core") {
        return Err("Windows Home can't be reset from MyDM; use Settings on the PC".into());
    }
    // The words are translated; the recovery image's path is only there while it is turned on.
    let on = sys
        .run("reagentc.exe", &["/info"])
        .is_ok_and(|o| o.stdout.to_ascii_lowercase().contains("globalroot"));
    if !on {
        return Err(
            "Windows' recovery environment is turned off (turn it on with `reagentc /enable`)"
                .into(),
        );
    }
    Ok(())
}

fn linux(sys: &dyn Sys) -> Result<(), String> {
    if crate::image::built_in(sys).is_some() || sys.exists(Path::new("/run/ostree-booted")) {
        return Err("this computer runs a system image, which is replaced by its own tools".into());
    }
    if crate::virtualization::report(sys).kind == mdm_core::virtualization::Kind::Container {
        return Err("this is a container, not a computer".into());
    }
    let (dir, tool) = grub(sys).ok_or("only computers that start with GRUB can be erased")?;
    let cfg = sys
        .read_string(Path::new(&format!("{dir}/grub.cfg")))
        .ok()
        .flatten()
        .unwrap_or_default();
    if !cfg.contains("next_entry") || !cfg.contains("custom.cfg") {
        return Err("GRUB's configuration has no support for starting one entry once".into());
    }
    for t in ["reboot", "editenv", "mkrelpath", "probe"] {
        let found = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
            .iter()
            .any(|d| sys.exists(Path::new(&format!("{d}/{tool}{t}"))));
        if !found {
            return Err(format!("GRUB's tool {tool}{t} is missing"));
        }
    }
    Ok(())
}

/// Check this computer, get what the erase needs and tell the server it is about to start.
/// `api` is `/device/v1` or `/device/v1/recover` (an expired certificate).
pub async fn prepare(
    client: &Client,
    api: &str,
    sys: &dyn Sys,
    c: &Command,
) -> Result<Prepared, Refused> {
    let how = match report(sys) {
        Some(Report { how: Some(h), .. }) => h,
        Some(r) => return Err(Refused::No(r.reason.unwrap_or_default())),
        None => return Err(Refused::No("this system can't be erased from MyDM".into())),
    };
    if sys.on_battery() == Some(true) {
        return Err(Refused::No(
            "the computer runs on battery: connect its charger first".into(),
        ));
    }
    let mut key = None;
    if how == How::LinuxReinstall {
        let r: Reinstall = serde_json::from_value(c.params["reinstall"].clone())
            .map_err(|_| Refused::No("the command names no boot profile".into()))?;
        r.validate().map_err(Refused::No)?;
        // Its own key per start; the server only ever gets the hash.
        let full = secrets::generate_secret("mdmboot");
        let k = full.trim_start_matches("mdmboot_").to_string();
        let mut files = vec![];
        for (name, f) in [("kernel", &r.kernel), ("initrd", &r.initrd)] {
            let path = format!("{api}/erase/{}/{name}", c.command_id);
            files.push((name, fetch(client, &path, f).await?));
        }
        if let Err(e) = place(sys, &r, &k, &files) {
            undo(sys);
            return Err(Refused::No(format!("{e:#}")));
        }
        key = Some(full);
    }
    let p = Prepared {
        command_id: c.command_id,
        how,
        key,
    };
    if let Err(e) = tell(client, api, &p).await {
        undo(sys);
        return Err(e);
    }
    Ok(p)
}

/// A refusal by the server is final (an older server has no such address: `404`); anything else
/// is tried again.
fn refused(status: reqwest::StatusCode, e: anyhow::Error) -> Refused {
    if status.is_client_error() && status.as_u16() != 429 {
        Refused::No(format!("the server refused the erase: {e:#}"))
    } else {
        Refused::Later(format!("{e:#}"))
    }
}

async fn tell(client: &Client, api: &str, p: &Prepared) -> Result<(), Refused> {
    let r = client
        .post(
            &format!("{api}/erase/start"),
            &StartRequest {
                command_id: p.command_id,
                key_hash: p.key.as_deref().map(secrets::hash_secret),
            },
        )
        .await
        .map_err(|e| Refused::Later(format!("{e:#}")))?;
    let status = r.status;
    r.ok().map(|_| ()).map_err(|e| refused(status, e))
}

async fn fetch(client: &Client, path: &str, f: &File) -> Result<Vec<u8>, Refused> {
    let data = client
        .download(path, f.size as usize, |_, _| {})
        .await
        .map_err(|e| Refused::Later(format!("getting the installer: {e:#}")))?;
    let got = hex::encode(sha2::Sha256::digest(&data));
    if data.len() as u64 != f.size || !got.eq_ignore_ascii_case(&f.sha256) {
        return Err(Refused::No(
            "the installer's files don't match the signed command".into(),
        ));
    }
    Ok(data)
}

fn tool(sys: &dyn Sys, program: &str, args: &[&str]) -> Result<String> {
    let o = sys
        .run(program, args)
        .with_context(|| program.to_string())?;
    if !o.ok() {
        bail!("{program} exited {}: {}", o.code, o.text());
    }
    Ok(o.stdout.trim().to_string())
}

/// The installer's files and the GRUB entry. Nothing starts it yet.
fn place(sys: &dyn Sys, r: &Reinstall, key: &str, files: &[(&str, Vec<u8>)]) -> Result<()> {
    let (dir, t) = grub(sys).context("GRUB's configuration is gone")?;
    let need = files.iter().map(|(_, d)| d.len() as u64).sum::<u64>() + SPARE;
    let free = tool(sys, "df", &["-Pk", "/boot"])?
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().nth(3)?.parse::<u64>().ok())
        .context("the free space of /boot is unknown")?
        * 1024;
    if free < need {
        bail!(
            "/boot has {} MB free and the installer needs {} MB",
            free >> 20,
            need >> 20
        );
    }
    if tool(
        sys,
        &format!("{t}probe"),
        &["--target=abstraction", "/boot"],
    )?
    .contains("crypt")
    {
        bail!("/boot is encrypted, so the installer couldn't start without a password");
    }
    for (name, data) in files {
        sys.write(Path::new(&format!("{BOOT_DIR}/{name}")), data, 0o600)
            .with_context(|| format!("saving the installer's {name}"))?;
    }
    let uuid = tool(sys, &format!("{t}probe"), &["--target=fs_uuid", BOOT_DIR])?;
    let path = tool(sys, &format!("{t}mkrelpath"), &[BOOT_DIR])?;
    let options = r
        .cmdline_with(key)
        .context("the install's key is unusable")?;
    let entry = entry(&uuid, &path, &options)?;
    let custom = format!("{dir}/custom.cfg");
    let old = sys.read_string(Path::new(&custom))?.unwrap_or_default();
    let kept = without_entry(&old);
    // Readable by root only: it holds the install's key.
    sys.write(
        Path::new(&custom),
        format!("{kept}{entry}").as_bytes(),
        0o600,
    )?;
    Ok(())
}

fn entry(uuid: &str, path: &str, options: &str) -> Result<String> {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./@:".contains(&b))
    };
    if !plain(uuid) || !plain(path) {
        bail!("GRUB can't find /boot by a plain name");
    }
    // Each option in quotes of its own: `;` would end the line for GRUB. `Reinstall::validate`
    // allows no quotes.
    let options = options
        .split_whitespace()
        .map(|o| format!("'{o}'"))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "{BEGIN_MARK}
menuentry 'MyDM: erase this computer' --id {ENTRY} {{
    insmod all_video
    search --no-floppy --fs-uuid --set=root {uuid}
    linux {path}/kernel {options}
    initrd {path}/initrd
}}
{END_MARK}
"
    ))
}

fn without_entry(cfg: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for l in cfg.lines() {
        match l.trim() {
            BEGIN_MARK => inside = true,
            END_MARK => inside = false,
            _ if !inside => {
                out.push_str(l);
                out.push('\n');
            }
            _ => {}
        }
    }
    out
}

/// The erase doesn't happen: nothing of it stays behind.
pub fn undo(sys: &dyn Sys) {
    if sys.platform() != Platform::Linux {
        return;
    }
    let Some((dir, t)) = grub(sys) else { return };
    let custom = format!("{dir}/custom.cfg");
    let custom = Path::new(&custom);
    if let Ok(Some(cfg)) = sys.read_string(custom) {
        if cfg.contains(BEGIN_MARK) {
            // First the choice of the entry, then the entry.
            let _ = sys.run(
                &format!("{t}editenv"),
                &[&format!("{dir}/grubenv"), "unset", "next_entry"],
            );
            let kept = without_entry(&cfg);
            let _ = if kept.trim().is_empty() {
                sys.remove(custom)
            } else {
                sys.write(custom, kept.as_bytes(), 0o600)
            };
        }
    }
    for f in ["kernel", "initrd"] {
        let p = format!("{BOOT_DIR}/{f}");
        if sys.exists(Path::new(&p)) {
            let _ = sys.remove(Path::new(&p));
        }
    }
}

/// The server knows: the point of no return.
pub fn begin(sys: &dyn Sys, dir: &Path, p: &Prepared, now: DateTime<Utc>) -> Result<()> {
    let b = Begun {
        command_id: p.command_id,
        how: p.how,
        at: now,
        tries: 1,
    };
    save(dir, &b)?;
    tracing::warn!(command = %p.command_id, how = ?p.how, "erasing this computer");
    go(sys, p.how)
}

fn save(dir: &Path, b: &Begun) -> Result<()> {
    crate::state::write_private(&dir.join(STATE), &serde_json::to_vec(b)?)
}

/// The computer is still there after its erase began (the installer didn't start, the reset
/// failed): do the last step again, a few times within a day. Called when the server no longer
/// takes this device; returns whether an erase is under way.
pub fn again(sys: &dyn Sys, dir: &Path, now: DateTime<Utc>) -> Result<bool> {
    let Ok(data) = std::fs::read(dir.join(STATE)) else {
        return Ok(false);
    };
    let mut b: Begun = serde_json::from_slice(&data).context("reading erase.json")?;
    let age = now - b.at;
    if b.tries >= MAX_TRIES || age > Duration::hours(RETRY_HOURS) || age < Duration::zero() {
        return Ok(false);
    }
    // The last try gets time: a reset takes a while before it restarts the computer.
    if age < Duration::minutes(i64::from(b.tries) * 10) {
        return Ok(true);
    }
    b.tries += 1;
    save(dir, &b)?;
    tracing::warn!(command = %b.command_id, attempt = b.tries, "the erase didn't finish; again");
    go(sys, b.how)?;
    Ok(true)
}

fn go(sys: &dyn Sys, how: How) -> Result<()> {
    match how {
        How::WindowsReset => {
            // What the reset only deletes is overwritten afterwards; without that it doesn't start.
            crate::overwrite::stage(sys)?;
            // Windows' own "Reset this PC, remove everything" with "Clean the drive" (owner, 23 Dec
            // 2026): it restarts the computer itself, and Windows keeps trying after a power cut.
            let o = sys.run(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", WINDOWS_RESET],
            )?;
            if !o.ok() {
                bail!("Windows refused the reset: {}", o.text());
            }
        }
        How::LinuxReinstall => {
            let (dir, t) = grub(sys).context("GRUB's configuration is gone")?;
            tool(sys, &format!("{t}reboot"), &[ENTRY])?;
            let grubenv = format!("{dir}/grubenv");
            let env = tool(sys, &format!("{t}editenv"), &[&grubenv, "list"])?;
            let want = format!("next_entry={ENTRY}");
            if !env.lines().any(|l| l.trim() == want) {
                bail!("GRUB didn't take the installer for the next start");
            }
            let words = "MyDM: IT is erasing this computer";
            tool(sys, "shutdown", &["-r", "+1", words])?;
        }
        How::Unknown => bail!("unknown way to erase"),
    }
    Ok(())
}

/// `doWipeProtectedMethod` fully cleans the internal drive; Microsoft warns that on some PCs an
/// interrupted one can leave the PC unable to start (docs/design/erase-windows-and-linux-devices.md).
const WINDOWS_RESET: &str = "$ErrorActionPreference = 'Stop'; \
    $i = Get-CimInstance -Namespace 'root\\cimv2\\mdm\\dmmap' -ClassName MDM_RemoteWipe \
    -Filter \"ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'\"; \
    if (-not $i) { throw 'no MDM_RemoteWipe on this PC' }; \
    Invoke-CimMethod -InputObject $i -MethodName doWipeProtectedMethod -Arguments @{param = ''} | Out-Null";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn linux_pc() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/boot/grub/grub.cfg",
            "if [ \"${next_entry}\" ]; then\nsource $prefix/custom.cfg\n",
        );
        for t in ["reboot", "editenv", "mkrelpath", "probe"] {
            sys.put(&format!("/usr/bin/grub-{t}"), "");
        }
        sys.answer(
            "df -Pk /boot",
            0,
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda2 1000000 1 900000 1% /boot\n",
        );
        sys.answer("grub-probe --target=fs_uuid", 0, "1234-abcd\n");
        sys.answer("grub-mkrelpath", 0, "/mydm-erase\n");
        sys.answer(
            "grub-editenv /boot/grub/grubenv list",
            0,
            "next_entry=mydm-erase\n",
        );
        sys
    }

    #[test]
    fn windows_resets_with_the_drive_cleaned() {
        assert!(WINDOWS_RESET.contains("-MethodName doWipeProtectedMethod "));
        assert!(!WINDOWS_RESET.contains("doWipeMethod"));
    }

    fn windows_pc() -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        crate::winver::fake_build(&sys, 26100);
        for (n, v) in [
            ("InstallationType", "Client"),
            ("EditionID", "Professional"),
        ] {
            sys.reg_set(VERSION_KEY, n, &RegValue::String(v.into()))
                .unwrap();
        }
        sys.answer(
            "reagentc.exe /info",
            0,
            r"Speicherort: \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE",
        );
        sys
    }

    fn reinstall() -> Reinstall {
        let f = File {
            sha256: "a".repeat(64),
            size: 6,
        };
        Reinstall {
            profile_id: uuid::Uuid::nil(),
            kernel: f.clone(),
            initrd: f,
            cmdline: "ip=dhcp ds=nocloud-net;s=http://mdm.lan/boot/v1/s/{key}/ ---".into(),
        }
    }

    fn reason(sys: &FakeSys) -> String {
        report(sys).unwrap().reason.unwrap_or_default()
    }

    #[test]
    fn computers_say_whether_they_can_be_erased() {
        assert_eq!(report(&linux_pc()).unwrap().how, Some(How::LinuxReinstall));
        assert_eq!(report(&windows_pc()).unwrap().how, Some(How::WindowsReset));
        assert!(report(&FakeSys::new(Platform::Freebsd)).is_none());

        let sys = windows_pc();
        sys.answer("reagentc.exe /info", 0, "Windows RE status: Disabled");
        assert!(reason(&sys).contains("recovery environment"));
        for (name, value, words) in [
            ("EditionID", "CoreSingleLanguage", "Home"),
            ("InstallationType", "Server Core", "Server"),
        ] {
            let sys = windows_pc();
            sys.reg_set(VERSION_KEY, name, &RegValue::String(value.into()))
                .unwrap();
            assert!(reason(&sys).contains(words), "{value}");
        }
        assert!(reason(&FakeSys::new(Platform::Linux)).contains("GRUB"));
        let sys = linux_pc();
        sys.put("/run/ostree-booted", "");
        assert!(reason(&sys).contains("system image"));
    }

    #[test]
    fn the_grub_entry_is_quoted_and_leaves_nothing_behind() {
        let sys = linux_pc();
        sys.put("/boot/grub/custom.cfg", "set timeout=3\n");
        let key = "k".repeat(64);
        let files = [
            ("kernel", b"KERNEL".to_vec()),
            ("initrd", b"INITRD".to_vec()),
        ];
        // Twice: a repeated start replaces its own entry.
        place(&sys, &reinstall(), &key, &files).unwrap();
        place(&sys, &reinstall(), &key, &files).unwrap();
        let cfg = sys.file("/boot/grub/custom.cfg").unwrap();
        assert!(cfg.starts_with("set timeout=3\n"));
        assert_eq!(cfg.matches("menuentry").count(), 1);
        assert!(cfg.contains(&format!(
            "linux /mydm-erase/kernel 'ip=dhcp' 'ds=nocloud-net;s=http://mdm.lan/boot/v1/s/{key}/' '---'"
        )));
        assert!(
            !sys.ran().iter().any(|c| c.starts_with("grub-reboot")),
            "nothing starts it before the server knows"
        );
        undo(&sys);
        assert_eq!(
            sys.file("/boot/grub/custom.cfg").as_deref(),
            Some("set timeout=3\n")
        );
        assert!(sys.file("/boot/mydm-erase/kernel").is_none());
    }

    #[test]
    fn a_full_or_encrypted_boot_is_refused() {
        let files = [("kernel", b"KERNEL".to_vec())];
        let sys = linux_pc();
        sys.answer("df -Pk /boot", 0, "h\n/dev/sda2 100 90 10 90% /boot\n");
        let e = place(&sys, &reinstall(), &"k".repeat(64), &files).unwrap_err();
        assert!(e.to_string().contains("MB free"), "{e}");
        let sys = linux_pc();
        sys.answer("grub-probe --target=abstraction", 0, "cryptodisk luks2\n");
        let e = place(&sys, &reinstall(), &"k".repeat(64), &files).unwrap_err();
        assert!(e.to_string().contains("encrypted"), "{e}");
        assert!(sys.file("/boot/mydm-erase/kernel").is_none());
    }

    #[test]
    fn an_erase_that_did_not_finish_is_tried_again_a_few_times() {
        let dir = std::env::temp_dir().join(format!("mdm-erase-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let sys = linux_pc();
        let t0 = Utc::now();
        assert!(!again(&sys, &dir, t0).unwrap(), "nothing was begun");
        let p = Prepared {
            command_id: uuid::Uuid::nil(),
            how: How::LinuxReinstall,
            key: None,
        };
        begin(&sys, &dir, &p, t0).unwrap();
        let starts = || {
            sys.ran()
                .iter()
                .filter(|c| c.starts_with("shutdown -r"))
                .count()
        };
        assert_eq!(starts(), 1);
        let at = |m: i64| t0 + Duration::minutes(m);
        assert!(again(&sys, &dir, at(2)).unwrap());
        assert_eq!(starts(), 1, "the first try gets its time");
        for m in [15, 40, 60, 90] {
            let _ = again(&sys, &dir, at(m)).unwrap();
        }
        assert_eq!(starts(), 3);
        assert!(!again(&sys, &dir, at(120)).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn grub_must_confirm_before_the_restart() {
        let sys = linux_pc();
        sys.answer("grub-editenv /boot/grub/grubenv list", 0, "");
        assert!(go(&sys, How::LinuxReinstall).is_err());
        assert!(!sys.ran().iter().any(|c| c.starts_with("shutdown")));
    }
}
