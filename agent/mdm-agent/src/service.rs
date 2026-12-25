// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Running as a system service: a systemd unit on Linux, an rc.d script run under daemon(8) on
//! FreeBSD (docs/design/freebsd-agent.md), a Windows service (LocalSystem, automatic start,
//! restarted on failure) on Windows. `install-service` is idempotent, so the install
//! scripts and packages can call it on every install or repair.

#[cfg(not(windows))]
use anyhow::{Context, Result};

pub const SERVICE_NAME: &str = "MyDMAgent";
pub const UNIT_PATH: &str = "/etc/systemd/system/mydm-agent.service";

pub fn systemd_unit(exe: &str) -> String {
    format!(
        "# Installed by mydm-agent install-service\n\
[Unit]\n\
Description=MyDM Device Management Agent\n\
Documentation=https://mdm.invalid/docs/WINDOWS-LINUX.md\n\
Wants=network-online.target\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exe} run\n\
ExecStopPost={exe} usb-release\n\
Restart=on-failure\n\
RestartSec=30\n\
Environment=MDM_LOG=info\n\
StateDirectory=mydm\n\
StateDirectoryMode=0700\n\
LogsDirectory=mydm\n\
UMask=0077\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

/// The FreeBSD rc.d script: daemon(8) restarts the agent when it exits (`-r`, after 30 s like
/// the systemd unit) and keeps its pid file; `-f` detaches it from the starting terminal (its stdin is /dev/null, so an SSH session that
/// installed the package can end), `-H` reopens the log when newsyslog rolls it
/// (the package's `newsyslog.conf.d/mydm-agent.conf`); `mydm_agent_enable` in rc.conf starts it at boot.
pub fn rc_script(exe: &str) -> String {
    format!(
        "#!/bin/sh
# Installed by mydm-agent install-service
#
# PROVIDE: mydm_agent
# REQUIRE: NETWORKING DAEMON
# KEYWORD: shutdown

. /etc/rc.subr

name=mydm_agent
rcvar=mydm_agent_enable

load_rc_config $name
: ${{mydm_agent_enable:=NO}}

pidfile=/var/run/${{name}}.pid
procname=/usr/sbin/daemon
command=/usr/sbin/daemon
command_args=\"-f -r -R 30 -H -P ${{pidfile}} -t mydm-agent -o /var/log/mydm/agent.log {exe} run\"
start_precmd=mydm_agent_prestart

mydm_agent_prestart()
{{
	umask 077
	install -d -m 700 /var/db/mydm /var/log/mydm
	# freebsd.sysctl@1 values: FreeBSD 14 and 15 don't read sysctl.conf.d at boot.
	for f in /etc/sysctl.conf.d/mydm-*.conf; do
		[ -f \"$f\" ] && sysctl -q -f \"$f\" >/dev/null
	done
	export MDM_LOG=info
}}

run_rc_command \"$1\"
"
    )
}

#[cfg(not(windows))]
pub fn install() -> Result<()> {
    if cfg!(target_os = "freebsd") {
        return install_rc();
    }
    use crate::names::UNIT;
    let exe = std::env::current_exe()?.to_string_lossy().to_string();
    std::fs::write(UNIT_PATH, systemd_unit(&exe))
        .with_context(|| format!("writing {UNIT_PATH} (run as root)"))?;
    for args in [
        &["daemon-reload"][..],
        &["enable", "--now", UNIT],
        &["restart", UNIT],
    ] {
        let s = std::process::Command::new("systemctl")
            .args(args)
            .status()
            .context("systemctl")?;
        anyhow::ensure!(s.success(), "systemctl {} failed", args.join(" "));
    }
    Ok(())
}

/// FreeBSD: write the rc.d script (the package ships the same one), enable and (re)start it.
#[cfg(not(windows))]
fn install_rc() -> Result<()> {
    use crate::names::{RC_NAME, RC_SCRIPT};
    use std::os::unix::fs::PermissionsExt;
    let exe = std::env::current_exe()?.to_string_lossy().to_string();
    std::fs::write(RC_SCRIPT, rc_script(&exe))
        .with_context(|| format!("writing {RC_SCRIPT} (run as root)"))?;
    std::fs::set_permissions(RC_SCRIPT, std::fs::Permissions::from_mode(0o555))?;
    let enable = format!("{RC_NAME}_enable=YES");
    for (prog, args) in [
        ("sysrc", vec![enable.as_str()]),
        ("service", vec![RC_NAME, "restart"]),
    ] {
        let s = std::process::Command::new(prog)
            .args(&args)
            .status()
            .with_context(|| prog.to_string())?;
        anyhow::ensure!(s.success(), "{prog} {} failed", args.join(" "));
    }
    Ok(())
}

#[cfg(not(windows))]
fn uninstall_rc() -> Result<()> {
    use crate::names::{RC_NAME, RC_SCRIPT};
    if std::path::Path::new(RC_SCRIPT).exists() {
        let _ = std::process::Command::new("service")
            .args([RC_NAME, "onestop"])
            .status();
    }
    let _ = std::process::Command::new("sysrc")
        .args(["-x", &format!("{RC_NAME}_enable")])
        .status();
    match std::fs::remove_file(RC_SCRIPT) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(not(windows))]
pub fn uninstall() -> Result<()> {
    if cfg!(target_os = "freebsd") {
        return uninstall_rc();
    }
    if let Some(e) = crate::store_launcher::forget(&crate::sys::OsSys::new()) {
        eprintln!("mydm-agent: {e}");
    }
    for (unit, path) in [(crate::names::UNIT, UNIT_PATH)] {
        if !std::path::Path::new(path).exists() {
            continue;
        }
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", unit])
            .status();
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    let _ = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status();
    Ok(())
}

#[cfg(windows)]
pub use win::{install, run_as_service, uninstall};

#[cfg(windows)]
mod win {
    use super::SERVICE_NAME;
    use anyhow::{Context, Result};
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    pub fn install() -> Result<()> {
        let mgr = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("opening the service manager (run as administrator)")?;
        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from("MyDM Agent"),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: std::env::current_exe()?,
            launch_arguments: vec![OsString::from("service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG;
        let svc = match mgr.open_service(SERVICE_NAME, access) {
            Ok(s) => {
                s.change_config(&info)?;
                s
            }
            Err(_) => mgr
                .create_service(&info, access)
                .context("creating the service")?,
        };
        svc.set_description("Applies MyDM device policies and runs signed commands.")?;
        // Restart after a crash: 1 min, 1 min, then 5 min.
        let _ = std::process::Command::new("sc.exe")
            .args([
                "failure",
                SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/60000/restart/60000/restart/300000",
            ])
            .status();
        if svc.query_status()?.current_state != ServiceState::Running {
            svc.start::<&str>(&[]).context("starting the service")?;
        }
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let Ok(svc) = mgr.open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        ) else {
            return Ok(());
        };
        if svc.query_status()?.current_state != ServiceState::Stopped {
            let _ = svc.stop();
            std::thread::sleep(Duration::from_secs(2));
        }
        svc.delete()?;
        Ok(())
    }

    define_windows_service!(ffi_service_main, service_main);

    /// Entry point for `mdm-agent service` (the service's command line).
    pub fn run_as_service() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("not started by the service manager")?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = serve() {
            tracing::error!(error = %format!("{e:#}"), "service failed");
        }
    }

    fn serve() -> Result<()> {
        crate::protection::set_running_as_service();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let mut stop_tx = Some(stop_tx);
        let handle = service_control_handler::register(SERVICE_NAME, move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(t) = stop_tx.take() {
                    let _ = t.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let status = |state, accept| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        };
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ))?;
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async {
            let store = crate::state::Store::new(crate::state::default_dir());
            let sys = crate::sys::OsSys::new();
            crate::tray_start::start_once(&crate::state::default_dir());
            tokio::select! {
                r = crate::agent::run(&store, &sys) => if let Err(e) = r { tracing::error!(error = %format!("{e:#}"), "agent stopped") },
                _ = stop_rx => tracing::info!("service stop requested"),
            }
        });
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        Ok(())
    }
}

#[cfg(test)]
mod rc_tests {
    #[test]
    fn rc_script_runs_the_agent_under_daemon() {
        let s = super::rc_script("/usr/local/sbin/mydm-agent");
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(
            lines[..2],
            ["#!/bin/sh", "# Installed by mydm-agent install-service"]
        );
        for l in [
            "# PROVIDE: mydm_agent",
            "rcvar=mydm_agent_enable",
            ": ${mydm_agent_enable:=NO}",
            r#"command_args="-f -r -R 30 -H -P ${pidfile} -t mydm-agent -o /var/log/mydm/agent.log /usr/local/sbin/mydm-agent run""#,
            "\tfor f in /etc/sysctl.conf.d/mydm-*.conf; do",
        ] {
            assert!(lines.contains(&l), "{l}");
        }
        assert_eq!(lines.last(), Some(&r#"run_rc_command "$1""#));
        assert!(s.ends_with('\n'));
    }
}
