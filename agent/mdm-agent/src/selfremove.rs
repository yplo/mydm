// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Unenroll with self-uninstall (README phase 5, Remote actions): after the unenroll command has
//! undone every setting, cleared the state and been acknowledged, the agent removes its own
//! package. The removal runs outside the agent's service, because removing the package stops
//! that service: a transient systemd unit on Linux, a one-shot SYSTEM scheduled task running
//! msiexec on Windows. An `unenroll` command with `keep_agent: true`
//! leaves the agent installed.

use crate::sys::Sys;
use mdm_core::Platform;

/// Start removing the installed agent. Returns what was started, for the log.
pub fn start(sys: &dyn Sys) -> Result<String, String> {
    match sys.platform() {
        Platform::Windows => windows(sys),
        Platform::Freebsd => freebsd(sys),
        _ => linux(sys),
    }
}

/// FreeBSD: `pkg delete` (the package's deinstall script stops the rc.d service), or the
/// static files, from a process daemon(8) detaches from the agent's service.
fn freebsd(sys: &dyn Sys) -> Result<String, String> {
    let script = if crate::names::PACKAGES
        .iter()
        .any(|p| ok(sys, "pkg", &["info", "-e", p]))
    {
        format!("pkg delete -y {}", crate::names::PACKAGE)
    } else {
        let bin = crate::names::FREEBSD_BIN;
        format!("{bin} uninstall-service; rm -f {bin}")
    };
    let cmd =
        format!("sleep 5; for i in $(seq 1 120); do {script} && exit 0; sleep 30; done; exit 1");
    match sys.run("daemon", &["-f", "sh", "-c", &cmd]) {
        Ok(o) if o.ok() => Ok(format!("removing the agent: {script}")),
        Ok(o) => Err(format!("daemon: {}", o.text())),
        Err(e) => Err(format!("daemon: {e}")),
    }
}

fn ok(sys: &dyn Sys, prog: &str, args: &[&str]) -> bool {
    sys.run(prog, args).is_ok_and(|o| o.ok())
}

fn linux(sys: &dyn Sys) -> Result<String, String> {
    if crate::image::built_in(sys).is_some() {
        // Part of the device image (often a read-only root): nothing to remove. The service
        // has stopped after the unenroll; at the next start it waits for a new enrollment,
        // and the image's provisioning doesn't enroll again once it has run (meta-mydm).
        return Ok("the agent is part of the device image and stays installed, idle".into());
    }
    // Package names: crate::names.
    let deb = crate::names::PACKAGES
        .into_iter()
        .find(|p| ok(sys, "dpkg-query", &["-W", "-f=${Status}", p]));
    let rpm = || {
        crate::names::PACKAGES
            .into_iter()
            .find(|p| ok(sys, "rpm", &["-q", p]))
    };
    // The desktops' own apps depend on the desktop add-on, and that on the agent: all go in one
    // step, or none can.
    let addon = |prog: &str, args: &[&str]| {
        crate::names::DESKTOP_APPS
            .into_iter()
            .chain(crate::names::DESKTOP_PACKAGES)
            .filter(|p| ok(sys, prog, &[args, &[*p]].concat()))
            .map(|p| format!("{p} "))
            .collect::<String>()
    };
    let script = if let Some(p) = deb {
        let a = addon("dpkg-query", &["-W", "-f=${Status}"]);
        format!("dpkg --purge {a}{p}")
    } else if let Some(p) = rpm() {
        format!("rpm -e {}{p}", addon("rpm", &["-q"]))
    } else {
        // Static install from /mdm/install.sh.
        let bin = crate::names::STATIC_BIN;
        format!("{bin} uninstall-service; rm -f {bin}")
    };
    // A few seconds' delay so the round finishes and the service stops on its own first; then
    // retry for up to an hour, because the package database may be locked (unattended upgrades
    // right after boot, a running dnf).
    let cmd =
        format!("sleep 5; for i in $(seq 1 120); do {script} && exit 0; sleep 30; done; exit 1");
    match sys.run(
        "systemd-run",
        &[
            "--no-block",
            "--collect",
            "--unit=mydm-agent-uninstall",
            "sh",
            "-c",
            &cmd,
        ],
    ) {
        Ok(o) if o.ok() => Ok(format!("removing the agent: {script}")),
        Ok(o) => Err(format!("systemd-run: {}", o.text())),
        Err(e) => Err(format!("systemd-run: {e}")),
    }
}

fn windows(sys: &dyn Sys) -> Result<String, String> {
    // Every MSI registration named "MyDM Agent": lab builds of the same version can sit side by
    // side, and all of them must go for the files and the service to go.
    let find = "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'MyDM Agent' | ForEach-Object { $_.PSChildName }";
    let out = match sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", find],
    ) {
        Ok(o) if o.ok() => o.stdout,
        Ok(o) => return Err(format!("finding the MSI: {}", o.text())),
        Err(e) => return Err(format!("finding the MSI: {e}")),
    };
    // A product code is a GUID in braces; anything else is not ours to pass to msiexec.
    let valid = |c: &str| {
        c.len() == 38
            && c.starts_with('{')
            && c.ends_with('}')
            && c[1..37].chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    };
    let codes: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect();
    if codes.is_empty() || !codes.iter().all(|c| valid(c)) {
        return Err("the agent was not installed from the MSI; remove it by hand".into());
    }
    let list = codes
        .iter()
        .map(|c| format!("'{c}'"))
        .collect::<Vec<_>>()
        .join(",");
    // A one-shot SYSTEM task runs the removal, so it is independent of this service (which the
    // removal stops). Each removal is retried for up to an hour while another installation runs
    // (1618: Windows Update or another MSI); the task deletes itself at the end.
    let dir = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let file = format!(r"{dir}\MyDM\remove-agent.ps1");
    let script = format!(
        "Remove-Item $PSCommandPath -Force -ErrorAction SilentlyContinue\r\n\
         $log = Join-Path $env:ProgramData 'MyDM\\agent-uninstall.log'\r\n\
         Get-Process mydm-tray, mdm-tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\r\n\
         foreach ($c in @({list})) {{\r\n\
         \x20 for ($i = 0; $i -lt 120; $i++) {{\r\n\
         \x20   $p = Start-Process msiexec.exe -ArgumentList '/x',$c,'/qn','/norestart','/l+v',$log -Wait -PassThru\r\n\
         \x20   if ($p.ExitCode -ne 1618) {{ break }}\r\n\
         \x20   Start-Sleep -Seconds 30\r\n\
         \x20 }}\r\n\
         }}\r\n\
         schtasks.exe /Delete /TN '{TASK}' /F | Out-Null\r\n"
    );
    sys.write(std::path::Path::new(&file), script.as_bytes(), 0o600)
        .map_err(|e| format!("writing {file}: {e}"))?;
    let tr = format!(
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{file}\""
    );
    for args in [
        vec![
            "/Create", "/TN", TASK, "/RU", "SYSTEM", "/SC", "ONCE", "/ST", "00:00", "/TR", &tr,
            "/F",
        ],
        vec!["/Run", "/TN", TASK],
    ] {
        match sys.run("schtasks.exe", &args) {
            Ok(o) if o.ok() => {}
            Ok(o) => return Err(format!("schtasks {}: {}", args[0], o.text())),
            Err(e) => return Err(format!("schtasks {}: {e}", args[0])),
        }
    }
    Ok(format!(
        "removing the agent: msiexec /x {}",
        codes.join(" ")
    ))
}

const TASK: &str = "MyDM Agent removal";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn linux_picks_the_package_manager() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("dpkg-query", 0, "install ok installed");
        sys.answer(
            "dpkg-query -W -f=${Status} mydm-agent-desktop",
            1,
            "no packages found",
        );
        for app in crate::names::DESKTOP_APPS {
            sys.answer(&format!("dpkg-query -W -f=${{Status}} {app}"), 1, "");
        }
        assert!(start(&sys).unwrap().contains("dpkg --purge mydm-agent"));
        let last = sys.ran().last().unwrap().clone();
        assert!(
            last.starts_with(
                "systemd-run --no-block --collect --unit=mydm-agent-uninstall sh -c sleep 5;"
            ) && last.contains("dpkg --purge mydm-agent && exit 0")
        );

        // With the desktop add-on, which depends on the agent, both are removed in one step.
        let desk = FakeSys::new(Platform::Linux);
        desk.answer("dpkg-query", 0, "install ok installed");
        for app in ["mydm-agent-kde", "mydm-agent-xfce"] {
            desk.answer(&format!("dpkg-query -W -f=${{Status}} {app}"), 1, "");
        }
        assert!(start(&desk)
            .unwrap()
            .ends_with("dpkg --purge mydm-agent-gnome mydm-agent-desktop mydm-agent"));

        let rpm = FakeSys::new(Platform::Linux);
        rpm.answer("dpkg-query", 1, "");
        rpm.answer("rpm -q mydm-agent-", 1, "not installed");
        assert!(start(&rpm).unwrap().ends_with("rpm -e mydm-agent"));

        let stat = FakeSys::new(Platform::Linux);
        stat.answer("dpkg-query", 127, "");
        stat.answer("rpm", 127, "");
        assert!(start(&stat)
            .unwrap()
            .contains("rm -f /usr/local/bin/mydm-agent"));

        // Built into a Yocto image (with rpm packaging): nothing is removed or started.
        let img = FakeSys::new(Platform::Linux);
        img.answer("rpm", 0, "mdm-agent-0.3.1-r0.core2_64");
        img.put(crate::image::MARKER, "build_system=yocto\n");
        assert!(start(&img).unwrap().contains("part of the device image"));
        assert!(img.ran().is_empty());
    }

    #[test]
    fn freebsd_deletes_the_package_from_a_detached_process() {
        let sys = FakeSys::new(Platform::Freebsd);
        assert!(start(&sys).unwrap().contains("pkg delete -y mydm-agent"));
        let last = sys.ran().last().unwrap().clone();
        assert!(last.starts_with("daemon -f sh -c sleep 5;"), "{last}");
        let stat = FakeSys::new(Platform::Freebsd);
        stat.answer("pkg info -e", 1, "");
        assert!(start(&stat)
            .unwrap()
            .contains("rm -f /usr/local/sbin/mydm-agent"));
    }

    #[test]
    fn windows_uses_the_product_code_only() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            "{12345678-ABCD-1234-ABCD-1234567890AB}\r\n",
        );
        assert!(start(&sys)
            .unwrap()
            .contains("msiexec /x {12345678-ABCD-1234-ABCD-1234567890AB}"));
        let two = FakeSys::new(Platform::Windows);
        two.answer(
            "powershell.exe",
            0,
            "{12345678-ABCD-1234-ABCD-1234567890AB}\r\n{87654321-ABCD-1234-ABCD-1234567890AB}\r\n",
        );
        let m = start(&two).unwrap();
        assert!(m.contains(
            "{12345678-ABCD-1234-ABCD-1234567890AB} {87654321-ABCD-1234-ABCD-1234567890AB}"
        ));
        assert!(two
            .ran()
            .iter()
            .any(|c| c.starts_with("schtasks.exe /Create /TN MyDM Agent removal /RU SYSTEM")));
        assert!(two
            .ran()
            .contains(&"schtasks.exe /Run /TN MyDM Agent removal".to_string()));
        let ps = two
            .files
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k.to_string_lossy().ends_with("remove-agent.ps1"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap();
        assert!(ps.contains(
            "@('{12345678-ABCD-1234-ABCD-1234567890AB}','{87654321-ABCD-1234-ABCD-1234567890AB}')"
        ));
        let bad = FakeSys::new(Platform::Windows);
        bad.answer("powershell.exe", 0, "& evil");
        assert!(start(&bad).is_err());
        assert!(!bad.ran().iter().any(|c| c.contains("msiexec")));
    }
}
