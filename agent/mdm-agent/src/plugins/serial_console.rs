// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.serial_console@1`: the machine's console on a serial port (docs/contracts/v1.md §49.5,
//! docs/design/virtual-machine-guests.md), so Proxmox VE's `qm terminal` or a console server shows
//! the boot menu, the kernel's messages and a sign-in prompt. Security path: it changes how the
//! machine starts.
//!
//! Linux: GRUB's configuration through the distribution's own tools (`update-grub`, `grubby`,
//! `grub2-mkconfig`), and `serial-getty@` at once. Windows: Emergency Management Services through
//! `bcdedit`. Nothing restarts the machine. A start that isn't managed by GRUB, an image-based
//! system or a Windows drive under BitLocker is left as it is and reported `unsupported`.
//!
//! Every value that reaches a file or a command is built by `mdm_core::serial_console` from the
//! port number and a listed speed.

use super::{conf, Applied, Plugin};
use crate::plugins::directory_signin::family;
use crate::sys::{Output, Sys};
use crate::virtualization::{detect, serial_ports, unit_active, unit_state};
use mdm_core::directory_signin::Family;
use mdm_core::policy::SettingState;
use mdm_core::serial_console::{Primary, SerialConsole, SETTING};
use mdm_core::virtualization::{Host, Kind};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

pub struct SerialConsolePlugin;

const GRUB_DEFAULTS: &str = "/etc/default/grub";
/// Debian and Ubuntu read every `*.cfg` here after `/etc/default/grub`.
const GRUB_DROP_IN: &str = "/etc/default/grub.d/90-mydm-serial.cfg";
const HEADER: &str = "# Managed by the MyDM agent (desktop.serial_console@1)";

fn run(sys: &dyn Sys, program: &str, args: &[&str]) -> Result<Output, String> {
    match sys.run(program, args) {
        Ok(o) if o.ok() => Ok(o),
        Ok(o) => Err(format!("{program}: {}", o.text().trim())),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

fn result(state: SettingState, detail: impl Into<String>, record: Option<Value>) -> Applied {
    Applied {
        state,
        detail: Some(detail.into()).filter(|d| !d.is_empty()),
        record,
    }
}

impl Plugin for SerialConsolePlugin {
    fn name(&self) -> &'static str {
        SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let want = match SerialConsole::parse(value) {
            Ok(w) => w,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let (kind, host) = detect(sys);
        let skip = match kind {
            Kind::Container => Some("a container: its host gives it a console"),
            Kind::Vm => None,
            _ if want.virtual_machines_only => Some("not a virtual machine: nothing changed"),
            _ => None,
        };
        if let Some(why) = skip {
            // The setting was narrowed to virtual machines after it had been carried out here.
            if let Some(Err(e)) = prev.map(|p| self.remove(sys, p)) {
                return Applied::failed(e, prev.cloned());
            }
            return result(SettingState::Compliant, why, None);
        }
        if sys.platform() == Platform::Windows {
            windows::apply(sys, &want, prev)
        } else {
            linux_apply(sys, &want, host, prev)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if record["windows"].is_object() {
            windows::remove(sys, record)
        } else {
            let r: Done = serde_json::from_value(record.clone()).unwrap_or_default();
            linux_remove(sys, &r)
        }
    }
}

/// How this Linux system's start is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Boot {
    /// `/etc/default/grub.d` and `update-grub`.
    Debian,
    /// Boot loader entries changed by `grubby`.
    Rhel,
    /// Everything in `/etc/default/grub`.
    Suse,
}

/// What the agent changed on a Linux system.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Done {
    boot: Option<Boot>,
    /// The kernel arguments the agent added.
    args: Vec<String>,
    /// Red Hat family: the `console=` arguments that were there before (`grubby` replaces them).
    consoles_before: Vec<String>,
    /// The sign-in service the agent switched on.
    getty: Option<String>,
}

fn boot_of(sys: &dyn Sys) -> Option<Boot> {
    let has = |p: &str| sys.path_exists(Path::new(p));
    if !has(GRUB_DEFAULTS) {
        return None;
    }
    match family(sys) {
        Family::Debian if has("/usr/sbin/update-grub") => Some(Boot::Debian),
        Family::Rhel if has("/usr/sbin/grubby") || has("/sbin/grubby") => Some(Boot::Rhel),
        Family::Suse if has("/boot/grub2/grub.cfg") => Some(Boot::Suse),
        _ => None,
    }
}

/// The configuration GRUB reads. On UEFI, Red Hat 8 keeps the real one on the EFI partition;
/// later releases and the others have only a stub there, which must never be overwritten.
fn grub_cfg(sys: &dyn Sys, boot: Boot) -> String {
    if boot == Boot::Debian {
        return "/boot/grub/grub.cfg".into();
    }
    let plain = "/boot/grub2/grub.cfg".to_string();
    if !sys.path_exists(Path::new("/sys/firmware/efi")) {
        return plain;
    }
    let Some(target) = sys
        .run("readlink", &["-f", "/etc/grub2-efi.cfg"])
        .ok()
        .filter(Output::ok)
        .map(|o| o.stdout.trim().to_string())
        .filter(|t| t.starts_with("/boot/efi/") && t.ends_with("/grub.cfg"))
    else {
        return plain;
    };
    let real = sys
        .read_string(Path::new(&target))
        .ok()
        .flatten()
        .is_some_and(|c| c.contains("### BEGIN /etc/grub.d/"));
    if real {
        target
    } else {
        plain
    }
}

fn make_cfg(sys: &dyn Sys, boot: Boot) -> Result<(), String> {
    match boot {
        Boot::Debian => run(sys, "update-grub", &[]),
        _ => run(sys, "grub2-mkconfig", &["-o", &grub_cfg(sys, boot)]),
    }
    .map(drop)
}

/// The lines for GRUB's defaults. The file is shell, so the kernel arguments are added to what
/// the lines above it set.
fn grub_lines(boot: Boot, want: &SerialConsole, args: &[String]) -> Vec<String> {
    let mut l = vec![
        "GRUB_TERMINAL=\"console serial\"".to_string(),
        format!("GRUB_SERIAL_COMMAND=\"{}\"", want.grub_command()),
    ];
    let args = args.join(" ");
    match boot {
        Boot::Debian => l.push(format!("GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX {args}\"")),
        Boot::Suse => l.push(format!(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT {args}\""
        )),
        // `grubby` writes the kernel arguments.
        Boot::Rhel => {}
    }
    l
}

/// The agent's lines in a block at the end of `/etc/default/grub`.
fn with_block(content: &str, lines: &[String]) -> String {
    let mut s = conf::unset(content);
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    for l in std::iter::once(conf::BEGIN)
        .chain(lines.iter().map(String::as_str))
        .chain([conf::END])
    {
        s.push_str(l);
        s.push('\n');
    }
    s
}

/// The kernel arguments of the boot entries `which` (`ALL`, `DEFAULT`).
fn entry_args(sys: &dyn Sys, which: &str) -> Vec<String> {
    sys.run("grubby", &[&format!("--info={which}")])
        .map(|o| o.stdout)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("args="))
        .map(|a| a.trim_matches('"').to_string())
        .collect()
}

/// Write GRUB's side; `true` when something changed.
fn configure(
    sys: &dyn Sys,
    boot: Boot,
    want: &SerialConsole,
    done: &mut Done,
) -> Result<bool, String> {
    let lines = grub_lines(boot, want, &done.args);
    let (path, content) = match boot {
        Boot::Debian => (GRUB_DROP_IN, format!("{HEADER}\n{}\n", lines.join("\n"))),
        _ => {
            let cur = sys
                .read_string(Path::new(GRUB_DEFAULTS))
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            (GRUB_DEFAULTS, with_block(&cur, &lines))
        }
    };
    let mut changed = false;
    if boot == Boot::Rhel {
        let args = done.args.join(" ");
        let entries = entry_args(sys, "ALL");
        if entries.is_empty() {
            return Err("grubby lists no boot entries".into());
        }
        if !entries.iter().all(|e| e.contains(&args)) {
            if done.boot.is_none() {
                done.consoles_before = entry_args(sys, "DEFAULT")
                    .first()
                    .map(|a| a.split_whitespace().map(String::from).collect::<Vec<_>>())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|a| a.starts_with("console="))
                    .collect();
            }
            done.boot = Some(boot);
            run(
                sys,
                "grubby",
                &["--update-kernel=ALL", &format!("--args={args}")],
            )?;
            changed = true;
        }
    }
    done.boot = Some(boot);
    // After `grubby`, which edits /etc/default/grub itself.
    let content = if boot == Boot::Rhel && changed {
        let cur = sys
            .read_string(Path::new(GRUB_DEFAULTS))
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        with_block(&cur, &lines)
    } else {
        content
    };
    let wrote = conf::apply_file(sys, path, &content, 0o644).map_err(|e| e.to_string())?;
    let made = sys
        .read_string(Path::new(&grub_cfg(sys, boot)))
        .ok()
        .flatten()
        .is_some_and(|c| c.contains(&want.grub_command()));
    if wrote || !made {
        make_cfg(sys, boot)?;
        changed = true;
    }
    Ok(changed)
}

/// Take GRUB's side back.
fn unconfigure(sys: &dyn Sys, done: &Done) -> Result<(), String> {
    let Some(boot) = done.boot else {
        return Ok(());
    };
    if boot == Boot::Rhel && !done.args.is_empty() {
        let ours = format!("--remove-args={}", done.args.join(" "));
        run(sys, "grubby", &["--update-kernel=ALL", &ours])?;
        if !done.consoles_before.is_empty() {
            let before = format!("--args={}", done.consoles_before.join(" "));
            run(sys, "grubby", &["--update-kernel=ALL", &before])?;
        }
    }
    match boot {
        Boot::Debian => sys.remove(Path::new(GRUB_DROP_IN)).or_else(|e| {
            (e.kind() == std::io::ErrorKind::NotFound)
                .then_some(())
                .ok_or(e)
        }),
        _ => conf::remove_keys(sys, GRUB_DEFAULTS),
    }
    .map_err(|e| e.to_string())?;
    make_cfg(sys, boot)
}

fn linux_apply(
    sys: &dyn Sys,
    want: &SerialConsole,
    host: Option<Host>,
    prev: Option<&Value>,
) -> Applied {
    let mut done: Done = prev
        .and_then(|p| serde_json::from_value(p.clone()).ok())
        .unwrap_or_default();
    let keep = |d: &Done| serde_json::to_value(d).ok();
    let ports = serial_ports(sys).unwrap_or_default();
    let arm = !ports.contains(&want.tty(false)) && ports.contains(&want.tty(true));
    let tty = want.tty(arm);
    if !ports.contains(&tty) {
        let how = if host == Some(Host::Kvm) {
            ": in Proxmox VE add a serial port to the machine (Hardware, Add, Serial Port), then \
             shut it down and start it again"
        } else {
            ": add one to the machine"
        };
        let why = format!("there is no serial port {}{how}", want.port);
        return result(SettingState::Unsupported, why, prev.cloned());
    }
    // Where the start asks for the drive's passphrase, that question stays on the screen.
    let on_serial = match want.primary {
        Primary::Serial => true,
        Primary::Screen => false,
        Primary::Auto => !crate::disk_encryption::linux_root_encrypted(sys),
    };
    let args = want.kernel_args(arm, on_serial).to_vec();

    let mut changed = false;
    let mut notes = vec![];
    let mut state = SettingState::Compliant;
    let sealed = crate::device_setup::sealed(sys);
    match boot_of(sys).filter(|_| sealed.is_none()) {
        Some(boot) => {
            let before = done.clone();
            if done.args != args && !done.args.is_empty() {
                // `grubby` swaps its arguments, the files are written anew.
                tracing::info!(console = %args.join(" "), "moving the serial console");
            }
            done.args = args;
            match configure(sys, boot, want, &mut done) {
                Ok(c) => changed = c,
                Err(e) => {
                    // Never leave a start-up half changed.
                    let undo = unconfigure(sys, &done)
                        .err()
                        .map(|u| format!("; undoing it: {u}"))
                        .unwrap_or_default();
                    let rec = if undo.is_empty() {
                        Done {
                            getty: before.getty,
                            ..Done::default()
                        }
                    } else {
                        done
                    };
                    return Applied::failed(format!("{e}{undo}"), keep(&rec));
                }
            }
            let live = sys
                .read_string(Path::new("/proc/cmdline"))
                .ok()
                .flatten()
                .unwrap_or_default();
            if !done
                .args
                .iter()
                .all(|a| live.split_whitespace().any(|l| l == a))
            {
                notes.push(
                    "the boot menu and the start messages follow at the next restart".to_string(),
                );
            }
        }
        None => {
            state = SettingState::Unsupported;
            notes.push(match sealed {
                Some(why) => format!("only the sign-in prompt: {why}"),
                None => "only the sign-in prompt: MyDM can't change how this system starts (no \
                         GRUB configuration it knows)"
                    .into(),
            });
        }
    }

    let unit = format!("serial-getty@{tty}.service");
    if let Some(old) = done.getty.clone().filter(|g| *g != unit) {
        let _ = sys.run("systemctl", &["disable", "--now", &old]);
        done.getty = None;
    }
    let was = unit_state(sys, &unit);
    if was != "enabled" || !unit_active(sys, &unit) {
        if was != "enabled" {
            done.getty = Some(unit.clone());
        }
        if let Err(e) = run(sys, "systemctl", &["enable", "--now", &unit]) {
            notes.push(format!("the sign-in prompt doesn't start: {e}"));
            return result(SettingState::Failed, notes.join("; "), keep(&done));
        }
        changed = true;
    }
    if state == SettingState::Compliant && changed {
        state = SettingState::Applied;
    }
    result(state, notes.join("; "), keep(&done))
}

fn linux_remove(sys: &dyn Sys, done: &Done) -> Result<(), String> {
    unconfigure(sys, done)?;
    if let Some(u) = &done.getty {
        run(sys, "systemctl", &["disable", "--now", u])?;
    }
    Ok(())
}

/// Emergency Management Services: the boot manager and Windows' Special Administration Console on
/// a COM port.
mod windows {
    use super::*;

    /// The four values in the boot configuration, as `bcdedit` prints them. Its words for yes and
    /// no follow the display language, so they are only compared with what it printed before.
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct Bcd {
        ems: Option<String>,
        boot_ems: Option<String>,
        port: Option<String>,
        speed: Option<String>,
    }

    fn element(out: &str, name: &str) -> Option<String> {
        out.lines().find_map(|l| {
            let (k, v) = l.trim().split_once(char::is_whitespace)?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }

    fn read(sys: &dyn Sys) -> Result<Bcd, String> {
        let os = run(sys, "bcdedit.exe", &["/enum", "{current}"])?.stdout;
        let mgr = run(sys, "bcdedit.exe", &["/enum", "{bootmgr}"])?.stdout;
        // The object can be missing on a machine that never had the service on.
        let ems = sys
            .run("bcdedit.exe", &["/enum", "{emssettings}"])
            .map(|o| o.stdout)
            .unwrap_or_default();
        Ok(Bcd {
            ems: element(&os, "ems"),
            boot_ems: element(&mgr, "bootems"),
            port: element(&ems, "emsport"),
            speed: element(&ems, "emsbaudrate"),
        })
    }

    /// Whether a change of the boot configuration could make BitLocker ask for the recovery key
    /// at the next start. Not knowing counts as yes.
    fn bitlocker_on(sys: &dyn Sys) -> bool {
        const SCRIPT: &str =
            "try { $v = Get-CimInstance -Namespace 'root/cimv2/security/MicrosoftVolumeEncryption' \
             -ClassName Win32_EncryptableVolume -ErrorAction Stop | \
             Where-Object { $_.DriveLetter -eq $env:SystemDrive }; \
             if ($v) { [string]$v.ProtectionStatus } else { 'none' } } \
             catch { if ($_.FullyQualifiedErrorId -match '8004100e|80041010') { 'none' } else { 'error' } }";
        let out = crate::bitlocker::powershell(sys, SCRIPT)
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_default();
        !matches!(out.as_str(), "0" | "none")
    }

    const BITLOCKER: &str = "BitLocker protects the Windows drive, and changing the boot \
        configuration could make it ask for the recovery key: suspend BitLocker for this change \
        first";

    pub fn apply(sys: &dyn Sys, want: &SerialConsole, prev: Option<&Value>) -> Applied {
        let now = match read(sys) {
            Ok(n) => n,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let target = json!({"port": want.port, "speed": want.speed});
        let seen: Option<Bcd> =
            prev.and_then(|p| serde_json::from_value(p["windows"]["seen"].clone()).ok());
        let note = || match sys.svc_query("sacsvr") {
            Ok(None) => "only the boot menu and stop errors: Windows' Special Administration \
                         Console (optional feature Windows.Desktop.EMS-SAC.Tools) isn't on this PC"
                .to_string(),
            _ => String::new(),
        };
        if seen.as_ref() == Some(&now) && prev.is_some_and(|p| p["windows"]["want"] == target) {
            return result(SettingState::Compliant, note(), prev.cloned());
        }
        // Once the service uses the port, Windows no longer lists it: checked only before that.
        let port = format!("COM{}", want.port);
        if prev.is_none() && !serial_ports(sys).unwrap_or_default().contains(&port) {
            let why = format!("there is no serial port {port}: add one to the machine");
            return result(SettingState::Unsupported, why, None);
        }
        if bitlocker_on(sys) {
            return result(SettingState::Unsupported, BITLOCKER, prev.cloned());
        }
        let before = prev
            .map(|p| p["windows"]["before"].clone())
            .unwrap_or_else(|| json!(now));
        let record =
            |seen: &Bcd| Some(json!({"windows": {"before": before, "seen": seen, "want": target}}));
        let port = format!("EMSPORT:{}", want.port);
        let speed = format!("EMSBAUDRATE:{}", want.speed);
        for args in [
            ["/emssettings", port.as_str(), speed.as_str()],
            ["/ems", "{current}", "on"],
            ["/bootems", "{bootmgr}", "on"],
        ] {
            if let Err(e) = run(sys, "bcdedit.exe", &args) {
                return Applied::failed(e, record(&Bcd::default()));
            }
        }
        match read(sys) {
            Ok(after) => {
                let mut notes = vec!["follows at the next restart".to_string(), note()];
                notes.retain(|n| !n.is_empty());
                result(SettingState::Applied, notes.join("; "), record(&after))
            }
            Err(e) => Applied::failed(e, record(&Bcd::default())),
        }
    }

    pub fn remove(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
        let w = &rec["windows"];
        let before: Bcd = serde_json::from_value(w["before"].clone()).unwrap_or_default();
        let seen: Bcd = serde_json::from_value(w["seen"].clone()).unwrap_or_default();
        let now = read(sys)?;
        if now == before {
            return Ok(());
        }
        if bitlocker_on(sys) {
            return Err(BITLOCKER.into());
        }
        // On before the agent came: stays on. Otherwise off, or gone where it wasn't there.
        for (was, after, object, off, name) in [
            (&before.ems, &seen.ems, "{current}", "/ems", "ems"),
            (
                &before.boot_ems,
                &seen.boot_ems,
                "{bootmgr}",
                "/bootems",
                "bootems",
            ),
        ] {
            match was {
                Some(_) if was == after => {}
                Some(_) => run(sys, "bcdedit.exe", &[off, object, "off"]).map(drop)?,
                None => run(sys, "bcdedit.exe", &["/deletevalue", object, name]).map(drop)?,
            }
        }
        let number =
            |v: &Option<String>| v.clone().filter(|n| n.bytes().all(|b| b.is_ascii_digit()));
        if let (Some(p), Some(s)) = (number(&before.port), number(&before.speed)) {
            let (p, s) = (format!("EMSPORT:{p}"), format!("EMSBAUDRATE:{s}"));
            run(sys, "bcdedit.exe", &["/emssettings", &p, &s])?;
        } else {
            for n in ["emsport", "emsbaudrate"] {
                // Not there any more: nothing to take back.
                let _ = sys.run("bcdedit.exe", &["/deletevalue", "{emssettings}", n]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};

    const CFG: &str = "/boot/grub/grub.cfg";
    const GETTY: &str = "serial-getty@ttyS0.service";
    const COMMAND: &str = "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1";

    fn vm(os: &str) -> FakeSys {
        let s = FakeSys::new(Platform::Linux);
        s.put("/sys/class/dmi/id/sys_vendor", "QEMU");
        s.put("/etc/os-release", os);
        s.put(
            "/proc/tty/driver/serial",
            "0: uart:16550A port:000003F8 irq:4\n1: uart:unknown port:000002F8\n",
        );
        s.put(
            GRUB_DEFAULTS,
            "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=\"quiet\"\n",
        );
        s.put("/proc/cmdline", "root=/dev/sda1 quiet");
        s.answer(&format!("systemctl is-enabled {GETTY}"), 1, "disabled\n");
        s.answer(&format!("systemctl is-active {GETTY}"), 3, "inactive\n");
        s.on(&format!("systemctl enable --now {GETTY}"), |s| {
            s.answer(&format!("systemctl is-enabled {GETTY}"), 0, "enabled\n");
            s.answer(&format!("systemctl is-active {GETTY}"), 0, "active\n");
        });
        s
    }

    fn ubuntu() -> FakeSys {
        let s = vm("ID=ubuntu\nID_LIKE=debian\n");
        s.put("/usr/sbin/update-grub", "");
        // What update-grub does with the drop-in.
        s.on("update-grub", |s| {
            let extra = s.file(GRUB_DROP_IN).unwrap_or_default();
            s.put(CFG, &format!("menu\n{extra}"));
        });
        s
    }

    #[test]
    fn ubuntu_gets_menu_kernel_and_sign_in_and_gives_them_back() {
        let s = ubuntu();
        let p = SerialConsolePlugin;
        let a = p.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("next restart"));
        let f = s.file(GRUB_DROP_IN).unwrap();
        assert!(f.contains("$GRUB_CMDLINE_LINUX console=tty0 console=ttyS0,115200n8"));
        assert!(s.file(CFG).unwrap().contains(COMMAND));
        let rec = a.record.unwrap();

        // Running with it: nothing to do, nothing to say.
        s.put("/proc/cmdline", "quiet console=tty0 console=ttyS0,115200n8");
        let n = s.ran().iter().filter(|c| *c == "update-grub").count();
        let a = p.apply(&s, "x", &json!({}), Some(&rec));
        assert_eq!((a.state, a.detail), (SettingState::Compliant, None));
        assert_eq!(s.ran().iter().filter(|c| *c == "update-grub").count(), n);

        // Taken out by hand: put back.
        s.remove(Path::new(GRUB_DROP_IN)).unwrap();
        let a = p.apply(&s, "x", &json!({}), Some(&rec));
        assert_eq!(a.state, SettingState::Applied);

        p.remove(&s, &a.record.unwrap()).unwrap();
        assert!(s.file(GRUB_DROP_IN).is_none());
        assert!(!s.file(CFG).unwrap().contains(COMMAND));
        assert!(s
            .ran()
            .contains(&format!("systemctl disable --now {GETTY}")));
    }

    #[test]
    fn red_hat_goes_through_grubby_and_keeps_earlier_consoles() {
        let s = vm("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n");
        s.put("/usr/sbin/grubby", "");
        s.answer(
            "grubby --info",
            0,
            "index=0\nargs=\"ro console=ttyS1,9600 quiet\"\n",
        );
        s.on("grubby --update-kernel=ALL --args=console=tty0", |s| {
            s.answer(
                "grubby --info",
                0,
                "index=0\nargs=\"ro quiet console=tty0 console=ttyS0,115200n8\"\n",
            );
        });
        s.on("grub2-mkconfig -o /boot/grub2/grub.cfg", |s| {
            let d = s.file(GRUB_DEFAULTS).unwrap_or_default();
            s.put("/boot/grub2/grub.cfg", &d);
        });
        let p = SerialConsolePlugin;
        let a = p.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let d = s.file(GRUB_DEFAULTS).unwrap();
        assert!(
            d.starts_with("GRUB_TIMEOUT=5\n") && d.contains("GRUB_TERMINAL=\"console serial\"")
        );
        let rec = a.record.unwrap();
        assert_eq!(rec["consoles_before"], json!(["console=ttyS1,9600"]));
        assert_eq!(
            p.apply(&s, "x", &json!({}), Some(&rec)).state,
            SettingState::Compliant
        );
        p.remove(&s, &rec).unwrap();
        let ran = s.ran();
        assert!(ran.contains(
            &"grubby --update-kernel=ALL --remove-args=console=tty0 console=ttyS0,115200n8".into()
        ));
        assert!(ran.contains(&"grubby --update-kernel=ALL --args=console=ttyS1,9600".into()));
        assert_eq!(
            s.file(GRUB_DEFAULTS).unwrap(),
            "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=\"quiet\"\n"
        );
    }

    #[test]
    fn the_efi_stub_is_never_the_target() {
        let s = vm("ID=rocky\nID_LIKE=rhel\n");
        s.put("/sys/firmware/efi/fw_platform_size", "64");
        let efi = "/boot/efi/EFI/rocky/grub.cfg";
        s.answer("readlink -f /etc/grub2-efi.cfg", 0, &format!("{efi}\n"));
        s.put(efi, "search --fs-uuid x\nconfigfile $prefix/grub.cfg\n");
        assert_eq!(grub_cfg(&s, Boot::Rhel), "/boot/grub2/grub.cfg");
        s.put(efi, "### BEGIN /etc/grub.d/00_header ###\n");
        assert_eq!(grub_cfg(&s, Boot::Rhel), efi);
    }

    #[test]
    fn a_failed_update_is_taken_back() {
        let s = ubuntu();
        s.answer("update-grub", 1, "no space left");
        let a = SerialConsolePlugin.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(s.file(GRUB_DROP_IN).is_none());
        assert!(!s.ran().iter().any(|c| c.starts_with("systemctl enable")));
    }

    #[test]
    fn says_why_nothing_can_be_done() {
        let p = SerialConsolePlugin;
        // No port behind ttyS0.
        let s = ubuntu();
        s.put("/proc/tty/driver/serial", "0: uart:unknown port:000003F8\n");
        let a = p.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Unsupported);
        assert!(a.detail.unwrap().contains("Add, Serial Port"));
        // A physical PC, unless the policy says so.
        let s = ubuntu();
        s.put("/sys/class/dmi/id/sys_vendor", "Dell Inc.");
        let a = p.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Compliant);
        assert!(s.file(GRUB_DROP_IN).is_none());
        let a = p.apply(&s, "x", &json!({"virtual_machines_only": false}), None);
        assert_eq!(a.state, SettingState::Applied);
        // An image-based system still gets the prompt.
        let s = ubuntu();
        s.put("/run/ostree-booted", "");
        let a = p.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Unsupported);
        assert!(s.file(GRUB_DROP_IN).is_none());
        assert!(s.ran().contains(&format!("systemctl enable --now {GETTY}")));
    }

    fn windows_vm() -> FakeSys {
        let s = FakeSys::new(Platform::Windows);
        for (k, n, v) in [
            (
                r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
                "SystemManufacturer",
                "QEMU",
            ),
            (
                r"HKLM\HARDWARE\DEVICEMAP\SERIALCOMM",
                r"\Device\Serial0",
                "COM1",
            ),
        ] {
            s.reg_set(k, n, &RegValue::String(v.into())).unwrap();
        }
        s.answer(
            "bcdedit.exe /enum {current}",
            0,
            "description  Windows 11\n",
        );
        s.answer("bcdedit.exe /enum {bootmgr}", 0, "device  partition=X\n");
        s.answer("bcdedit.exe /enum {emssettings}", 0, "bootems    Nein\n");
        s.answer("powershell.exe", 0, "0\n");
        s.on("bcdedit.exe /ems {current} on", |s| {
            s.answer("bcdedit.exe /enum {current}", 0, "ems          Ja\n");
        });
        s.on("bcdedit.exe /bootems {bootmgr} on", |s| {
            s.answer("bcdedit.exe /enum {bootmgr}", 0, "bootems      Ja\n");
        });
        s.on("bcdedit.exe /emssettings", |s| {
            s.answer(
                "bcdedit.exe /enum {emssettings}",
                0,
                "bootems  Nein\nemsport   1\nemsbaudrate  115200\n",
            );
        });
        s
    }

    #[test]
    fn windows_turns_ems_on_in_any_language() {
        let s = windows_vm();
        let p = SerialConsolePlugin;
        let a = p.apply(&s, "x", &json!({}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("Special Administration Console"));
        assert!(s
            .ran()
            .contains(&"bcdedit.exe /emssettings EMSPORT:1 EMSBAUDRATE:115200".into()));
        let rec = a.record.unwrap();
        let a = p.apply(&s, "x", &json!({}), Some(&rec));
        assert_eq!(a.state, SettingState::Compliant);
        p.remove(&s, &rec).unwrap();
        let ran = s.ran();
        assert!(ran.contains(&"bcdedit.exe /deletevalue {current} ems".into()));
        assert!(ran.contains(&"bcdedit.exe /deletevalue {emssettings} emsport".into()));
    }

    #[test]
    fn windows_leaves_a_bitlocker_drive_alone() {
        for answer in ["1\n", "error\n", ""] {
            let s = windows_vm();
            s.answer("powershell.exe", 0, answer);
            let a = SerialConsolePlugin.apply(&s, "x", &json!({}), None);
            assert_eq!(a.state, SettingState::Unsupported);
            assert!(!s.ran().iter().any(|c| c.contains(" on")));
        }
    }
}
