// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use anyhow::Result;
use clap::{Parser, Subcommand};
use mdm_agent::{agent, net, plugins, state, sys::OsSys};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "mydm-agent",
    version = mdm_agent::net::AGENT_VERSION,
    about = "MyDM agent for Windows and Linux"
)]
struct Cli {
    /// State directory (default %ProgramData%\MyDM or /var/lib/mydm; or MDM_AGENT_DIR).
    #[arg(long, global = true)]
    dir: Option<std::path::PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Enroll this device (normally run by the one-line install script).
    Enroll {
        #[arg(long)]
        server: String,
        /// Enrollment token. Never in a URL; prefer --token-file, since an argument shows in the
        /// process list and in sudo's log.
        #[arg(
            long,
            required_unless_present = "token_file",
            conflicts_with = "token_file"
        )]
        token: Option<String>,
        /// Read the enrollment token from this file (first line), so it stays out of the process
        /// list and of logs (the install script passes a root-only temporary file).
        #[arg(long = "token-file")]
        token_file: Option<std::path::PathBuf>,
        /// SHA-256 of the tenant root CA the server must chain to.
        #[arg(long = "ca-sha256")]
        ca_sha256: Option<String>,
        /// What the install script detected, recorded with the enrollment.
        #[arg(long)]
        detected: Option<String>,
        /// Replace an existing enrollment.
        #[arg(long)]
        reenroll: bool,
        /// Enroll for the person who signs in: shows a web address, a code and a QR code (and
        /// opens the browser on a desktop); the device enrolls once they approve. The token
        /// still says which organisation and group.
        #[arg(long)]
        signin: bool,
        /// With --signin: don't open a browser, only print the address, code and QR code.
        #[arg(long)]
        no_browser: bool,
        /// Lab only: allow a plain http:// server.
        #[arg(long, hide = true)]
        allow_http: bool,
    },
    /// Run as the service: sync at the poll interval, retry with backoff.
    Run,
    /// Run one sync round now and print what it did.
    Sync,
    /// Check for a signed agent update now (otherwise hourly) and run a sync round.
    Update,
    /// Show enrollment and the last sync.
    Status,
    /// Print the copyright, licence and attribution notice (NOTICE) this agent is distributed
    /// under: LGPL-3.0-only with additional terms under GPL-3.0 section 7(b).
    Notices,
    /// Version, copyright, licence and where the source is.
    About,
    /// Print the inventory this device would report, as JSON (read-only, nothing is sent).
    Inventory {
        /// Only this section, e.g. `containers`.
        section: Option<String>,
    },
    /// List the decoy files of ransomware protection on this device (administrators and root).
    Decoys,
    /// Check why MyDM can't be reached (docs/design/network-troubleshooter.md). With
    /// `--recover`, relax MyDM's own settings step by step until it answers; they come back after
    /// the next sync, or after the setting's longest relaxation.
    Netcheck {
        #[arg(long)]
        recover: bool,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Audit this device against a compliance profile file (nothing changes). Exits 2 when the
    /// device is not compliant.
    Compliance {
        /// Profile JSON (`compliance_profile@1` draft: id, version, name, rules, tailoring).
        profile: std::path::PathBuf,
        /// Print the report as JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Undo the security settings a "keep settings" unenroll left on this device, putting back
    /// the values found before the MDM changed them (administrators and root; works offline).
    RestoreSettings {
        /// Only list what would be undone.
        #[arg(long)]
        list: bool,
    },
    /// Linux: after the service stops, USB ports go back to taking new devices unless the
    /// policy asks to stay closed (`desktop.usb_control@1` `fail_closed`; run by systemd's
    /// `ExecStopPost`).
    #[command(hide = true)]
    UsbRelease,
    /// Linux kiosk: the offline unlock console on tty6 (run by `mydm-kiosk-unlock.service`): shows
    /// the device ID and a challenge and takes the code IT reads back. Nothing else.
    #[command(hide = true)]
    KioskUnlock,
    /// Linux: leave the kiosk or unenroll this device with a code from IT, without a network
    /// (docs/contracts/v1.md §27). Run as root.
    OfflineUnlock,
    /// Install (or repair) and start the system service.
    InstallService,
    /// Stop and remove the system service.
    UninstallService,
    /// Network install, inside Windows PE: partition disk 0, apply Windows from the MDM and stage
    /// the first-boot enrollment (started by the MDM's boot menu, not by hand).
    #[command(hide = true)]
    PeInstall {
        /// The install session's URL, `http://<mdm>/boot/v1/s/<key>`.
        #[arg(long)]
        session_url: String,
    },
    /// Windows service entry point (the service's command line).
    #[command(hide = true)]
    Service,
    /// Temporary admin rights for the signed-in user (asks the running service).
    Admin {
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// Ask your IT department to take this device out of management, where its policy allows it.
    RequestRemoval {
        /// Why.
        #[arg(long, required_unless_present = "withdraw")]
        reason: Option<String>,
        /// Take your waiting request back.
        #[arg(long, conflicts_with = "reason")]
        withdraw: bool,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// What you may ask for, and your current request.
    Status,
    /// Ask for admin rights for a while.
    Request {
        /// How long, in minutes (default: what your IT department set).
        #[arg(long)]
        minutes: Option<u32>,
        /// Why you need them.
        #[arg(long)]
        reason: Option<String>,
        /// Seconds to wait for an approval (0: don't wait). Without one in this time the request
        /// stays queued, and the rights are granted by themselves when it is approved.
        #[arg(long, default_value_t = 60)]
        wait: u64,
    },
    /// Linux: run a command with sudo, asking for admin rights first when you have none. Without
    /// an approval within the wait, the command is queued with the request and runs as root by
    /// itself once an admin approves (if your IT department allows queued commands).
    Sudo {
        #[arg(long)]
        minutes: Option<u32>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, default_value_t = 60)]
        wait: u64,
        /// Started by the sudo wrapper: fall back to the real sudo whenever MyDM can't help.
        #[arg(long, hide = true)]
        from_wrapper: bool,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Withdraw your request, or give the rights back now.
    End,
    /// Every request and grant on this device (administrators and root only).
    List,
}

/// `mydm-agent admin sudo -- <command>`: sudo at once when the rights are there; otherwise ask,
/// wait, and run it with sudo if approved in time, or queue it with the request.
/// The real sudo (never a wrapper earlier on the PATH), replacing this process.
fn exec_real_sudo(command: &[String]) -> Result<()> {
    let real = ["/usr/bin/sudo", "/bin/sudo"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or("/usr/bin/sudo");
    let status = std::process::Command::new(real)
        .args(command)
        .status()
        .map_err(|e| anyhow::anyhow!("starting {real}: {e}"))?;
    std::process::exit(status.code().unwrap_or(1));
}

fn admin_sudo(
    c: &mut mdm_ui_core::Client,
    minutes: Option<u32>,
    mut reason: Option<String>,
    wait: u64,
    from_wrapper: bool,
    command: Vec<String>,
) -> Result<()> {
    use mdm_core::admin_access::GrantState;
    if !cfg!(unix) {
        anyhow::bail!(
            "`admin sudo` is for Linux; on Windows use `admin request` and Run as administrator"
        );
    }
    let run_sudo = |command: &[String]| exec_real_sudo(command);
    let mut a = match c.admin_status() {
        Ok(a) => a,
        Err(_) if from_wrapper => return run_sudo(&command),
        Err(e) => return Err(e),
    };
    let state = a.current.as_ref().map(|r| r.state);
    if a.already_admin || state == Some(GrantState::Granted) {
        return run_sudo(&command);
    }
    // From the wrapper, only step in when the user may actually ask; otherwise sudo behaves as
    // it always does (its own password prompt or refusal).
    if from_wrapper && !a.available && state != Some(GrantState::Requested) {
        return run_sudo(&command);
    }
    if state != Some(GrantState::Requested) {
        if reason.is_none() && a.require_reason {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                eprintln!(
                    "MyDM: you need admin rights for `{}`.",
                    mdm_core::admin_access::display_argv(&command)
                );
                eprint!("Why do you need them? ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                reason = Some(line.trim().to_string()).filter(|r| !r.is_empty());
            }
        }
        a = c.admin_request(minutes, reason)?;
    }
    a = wait_for_decision(c, a, wait)?;
    match a.current.as_ref().map(|r| r.state) {
        Some(GrantState::Granted) => run_sudo(&command),
        Some(GrantState::Requested) => {
            let cwd = std::env::current_dir()
                .ok()
                .map(|d| d.to_string_lossy().to_string());
            let a = c.admin_queue(command, cwd)?;
            if let Some(q) = a.current.as_ref().and_then(|r| r.command.as_ref()) {
                println!(
                    "Queued: `{}` runs as root once your request is approved. The tray app tells \
                     you when it has run; `mydm-agent admin status` shows its result.",
                    mdm_core::admin_access::display_argv(&q.argv)
                );
            }
            Ok(())
        }
        _ => {
            print_admin(&a);
            anyhow::bail!("not granted")
        }
    }
}

/// After a request: wait up to `secs` for a decision, then say what happened. A request still
/// open then stays queued; the agent grants it when an admin approves (signed `grant_admin`).
fn wait_for_decision(
    c: &mut mdm_ui_core::Client,
    mut a: mdm_core::local::AdminAccess,
    secs: u64,
) -> Result<mdm_core::local::AdminAccess> {
    use mdm_core::admin_access::GrantState;
    let waiting = |a: &mdm_core::local::AdminAccess| {
        a.current
            .as_ref()
            .is_some_and(|r| r.state == GrantState::Requested)
    };
    if !waiting(&a) || secs == 0 {
        return Ok(a);
    }
    eprintln!("Asked your IT department; waiting up to {secs} seconds for an answer…");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while waiting(&a) && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_secs(3));
        a = c.admin_status()?;
    }
    if waiting(&a) {
        eprintln!(
            "No answer yet: your request stays queued. When it is approved you get the rights \
             automatically (the tray app tells you); `mydm-agent admin status` shows where it is."
        );
    }
    Ok(a)
}

fn print_admin(a: &mdm_core::local::AdminAccess) {
    if let Some(n) = &a.account {
        println!("account:   {n}");
    }
    match &a.current {
        Some(c) => {
            println!("request:   {} ({} minutes)", c.state.as_str(), c.minutes);
            if let Some(r) = &c.reason {
                println!("reason:    {r}");
            }
            if let Some(x) = c.expires_at {
                if c.state == mdm_core::admin_access::GrantState::Granted {
                    println!(
                        "until:     {}",
                        x.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")
                    );
                }
            }
            if let Some(d) = &c.detail {
                println!("note:      {d}");
            }
            if let Some(q) = &c.command {
                println!(
                    "command:   {} ({}{})",
                    mdm_core::admin_access::display_argv(&q.argv),
                    q.state.as_str(),
                    q.exit_code
                        .map(|x| format!(", exit {x}"))
                        .unwrap_or_default()
                );
                if let Some(t) = &q.output_tail {
                    for l in t
                        .lines()
                        .rev()
                        .take(5)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                    {
                        println!("           {l}");
                    }
                }
            }
        }
        None => println!("request:   none"),
    }
    if a.available {
        println!(
            "you can ask for up to {} minutes{}{}",
            a.max_minutes,
            if a.require_reason {
                ", with a reason"
            } else {
                ""
            },
            if a.auto_approve {
                format!(
                    "; up to {} minutes are granted at once",
                    a.auto_approve_max_minutes
                )
            } else {
                String::new()
            }
        );
    } else if let Some(r) = &a.unavailable_reason {
        println!("not available: {r}");
    }
}

/// Messages name the address people can look up (`mdm_core::device_address`).
fn people(text: impl AsRef<str>) -> String {
    mdm_core::device_address::shown_in(text.as_ref())
}

fn main() -> ExitCode {
    // Started by Windows PE's winpeshl.ini without arguments (Windows PE 3.0 of Windows 7 drops
    // the arguments of a [LaunchApps] entry): run the network install's mdmpe.cmd beside us.
    if std::env::args().len() == 1 && cfg!(windows) {
        if let Some(cmd) = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join("mdmpe.cmd")))
            .filter(|c| c.exists())
        {
            let ok = std::process::Command::new("cmd.exe")
                .arg("/k")
                .arg(&cmd)
                .status()
                .is_ok_and(|s| s.success());
            return if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    }
    let args: Vec<String> = std::env::args().collect();
    // In a Windows that was just reset: overwrite what the reset left (mdm_agent::overwrite).
    #[cfg(windows)]
    if args.get(1).map(String::as_str) == Some(mdm_agent::overwrite::COMMAND) {
        let log = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
            + r"\Logs\mydm-erase.log";
        if let Ok(f) = std::fs::File::options().create(true).append(true).open(log) {
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(f))
                .init();
        }
        return match mdm_agent::overwrite::run_as_service() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let service = args.get(1).map(String::as_str) == Some("service");
    // `MDM_LOG` (lab runs) wins over the log controls of `mdm.agent_storage@1`.
    let env_filter = std::env::var("MDM_LOG").ok().filter(|v| !v.is_empty());
    let filter = || {
        tracing_subscriber::EnvFilter::try_new(env_filter.as_deref().unwrap_or("info"))
            .unwrap_or_else(|_| "info".into())
    };
    if service {
        // A Windows service has no console: log to agent.log in the state directory.
        let dir = state::default_dir();
        let _ = std::fs::create_dir_all(&dir);
        // Size-limited (docs/design/storage-limits-and-logging-controls.md): agent.log rolls over
        // to agent.log.1..3 at 10 MB instead of growing without bound; the log controls change
        // both numbers (mdm_agent::storage).
        match mdm_core::storage::RotatingLog::open(
            &dir.join(mdm_agent::storage::LOG_NAME),
            mdm_core::storage::LOG_MAX_BYTES,
            mdm_core::storage::LOG_KEEP,
        ) {
            Ok(f) => {
                let log = mdm_agent::storage::SharedLog::new(f);
                mdm_agent::storage::register_log(log.clone());
                let b = tracing_subscriber::fmt()
                    .with_env_filter(filter())
                    .with_ansi(false)
                    .with_writer(log)
                    .with_filter_reloading();
                register_reload(env_filter.is_none(), b.reload_handle());
                b.init();
            }
            Err(_) => tracing_subscriber::fmt().with_env_filter(filter()).init(),
        }
    } else {
        let b = tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_writer(std::io::stderr)
            .with_filter_reloading();
        register_reload(env_filter.is_none(), b.reload_handle());
        b.init();
    }
    net::install_crypto();
    if service {
        #[cfg(windows)]
        return match mdm_agent::service::run_as_service() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mydm-agent: {}", people(format!("{e:#}")));
                ExitCode::FAILURE
            }
        };
    }
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    match rt.block_on(main_inner()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mydm-agent: {}", people(format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

async fn main_inner() -> Result<()> {
    let cli = Cli::parse();
    // Plugins that keep files of their own (kiosk pause, sign-in accounts) find the state
    // directory through state::default_dir(): make --dir count for them too.
    if let Some(d) = &cli.dir {
        std::env::set_var("MDM_AGENT_DIR", d);
    }
    let store = state::Store::new(cli.dir.unwrap_or_else(state::default_dir));
    let sys = OsSys::new();
    match cli.cmd {
        Cmd::PeInstall { session_url } => {
            mdm_agent::pe::install(&session_url).await?;
        }
        Cmd::Enroll {
            server,
            token,
            token_file,
            ca_sha256,
            detected,
            reenroll,
            signin,
            no_browser,
            allow_http,
        } => {
            let st = agent::enroll_with(
                &store,
                &sys,
                agent::EnrollArgs {
                    server,
                    token: enroll_token(token, token_file.as_deref())?,
                    ca_sha256,
                    detected,
                    allow_http,
                    reenroll,
                },
                signin.then_some(agent::SigninMode {
                    browser: !no_browser,
                }),
            )
            .await?;
            println!(
                "enrolled as device {} ({})",
                st.device_id,
                if st.cert_chain.is_empty() {
                    "credential login"
                } else {
                    "certificate login"
                }
            );
            // First round right away so the policy applies before the service starts.
            match agent::round(&store, &sys, &plugins::all()).await {
                Ok(r) => println!("first sync: {} settings", r.settings.len()),
                Err(e) => println!(
                    "first sync failed ({}); the service will retry",
                    people(format!("{e:#}"))
                ),
            }
        }
        Cmd::Run => {
            mdm_agent::tray_start::start_once(&store.dir);
            agent::run(&store, &sys).await?
        }
        Cmd::Sync | Cmd::Update => {
            if matches!(cli.cmd, Cmd::Update) {
                let _lock = store.lock()?;
                if let Some(mut st) = store.load()? {
                    st.update.checked_at = None;
                    store.save(&st)?;
                }
            }
            let plugins = plugins::all();
            let r = match agent::round(&store, &sys, &plugins).await {
                Ok(r) => r,
                Err(e) => {
                    println!(
                        "sync failed ({}); enforcing the held policy offline",
                        people(format!("{e:#}"))
                    );
                    for s in agent::enforce_offline(&store, &sys, &plugins)? {
                        println!(
                            "{} [{}]: {:?}{}",
                            s.setting_type,
                            s.id,
                            s.state,
                            s.detail
                                .as_ref()
                                .map(|d| format!(" ({})", people(d)))
                                .unwrap_or_default()
                        );
                    }
                    return Err(e);
                }
            };
            println!("not modified: {}", r.not_modified);
            for (t, s) in &r.commands_run {
                println!("command {} -> {}", t.as_str(), s.as_str());
            }
            for s in &r.settings {
                println!(
                    "{} [{}]: {:?}{}",
                    s.setting_type,
                    s.id,
                    s.state,
                    s.detail
                        .as_ref()
                        .map(|d| format!(" ({})", people(d)))
                        .unwrap_or_default()
                );
            }
            for p in &r.problems {
                println!("problem: {}", people(p));
            }
            if r.unenrolled {
                println!("unenrolled");
            }
        }
        Cmd::UsbRelease => {
            mdm_agent::usb_control::release_on_stop(&store.dir, &sys)?;
        }
        Cmd::RestoreSettings { list } => {
            let _lock = store.lock()?;
            let Some(f) = mdm_agent::kept::load(&store.dir)? else {
                println!("no kept settings on this device");
                return Ok(());
            };
            for g in f.generations.iter().rev() {
                println!(
                    "kept at unenroll on {} (device {}):",
                    g.kept_at
                        .with_timezone(&chrono::Local)
                        .format("%Y-%m-%d %H:%M"),
                    g.device_id
                );
                for k in g.records.keys() {
                    println!("  {k}");
                }
            }
            if list {
                return Ok(());
            }
            let (undone, errors) = mdm_agent::kept::restore(&store.dir, &plugins::all(), &sys)?;
            println!("restored {} setting(s)", undone.len());
            if !errors.is_empty() {
                for e in &errors {
                    eprintln!("could not undo {e}");
                }
                anyhow::bail!("some settings could not be undone; run restore-settings again");
            }
        }
        Cmd::InstallService => {
            mdm_agent::service::install()?;
            println!("service installed and started");
        }
        Cmd::UninstallService => {
            mdm_agent::service::uninstall()?;
            println!("service removed");
        }
        Cmd::Admin { cmd } => {
            if let AdminCmd::List = cmd {
                let _ = &sys;
                for i in mdm_agent::admin_access::summary(&store.dir) {
                    println!(
                        "{}  {:<28} {:<10} {:>5} min  {}",
                        i.requested_at.format("%Y-%m-%d %H:%M"),
                        i.account.name,
                        i.state.as_str(),
                        i.minutes,
                        i.reason.unwrap_or_default()
                    );
                }
                return Ok(());
            }
            if let AdminCmd::Sudo {
                minutes,
                reason,
                wait,
                from_wrapper,
                command,
            } = cmd
            {
                let c = mdm_ui_core::Client::connect();
                return match c {
                    Ok(mut c) => admin_sudo(&mut c, minutes, reason, wait, from_wrapper, command),
                    Err(_) if from_wrapper => exec_real_sudo(&command),
                    Err(e) => Err(e),
                };
            }
            let mut c = mdm_ui_core::Client::connect()?;
            let a = match cmd {
                AdminCmd::Status => c.admin_status()?,
                AdminCmd::Request {
                    minutes,
                    reason,
                    wait,
                } => {
                    let a = c.admin_request(minutes, reason)?;
                    wait_for_decision(&mut c, a, wait)?
                }
                AdminCmd::End => c.admin_end()?,
                AdminCmd::Sudo { .. } => unreachable!(),
                AdminCmd::List => unreachable!(),
            };
            print_admin(&a);
            if let Some(cur) = &a.current {
                if cur.state == mdm_core::admin_access::GrantState::Granted && cfg!(windows) {
                    println!("Use \"Run as administrator\" and enter your own password, or sign out and in again.");
                }
            }
        }
        Cmd::RequestRemoval { reason, withdraw } => {
            let mut c = mdm_ui_core::Client::connect()?;
            let a = if withdraw {
                c.removal_withdraw()?
            } else {
                c.removal_request(&reason.unwrap_or_default())?
            };
            match a.request {
                Some(r) => println!(
                    "{}",
                    serde_json::to_value(r.state)?.as_str().unwrap_or("unknown")
                ),
                None => println!("no request"),
            }
        }
        Cmd::KioskUnlock => mdm_agent::signin::unlock_console(false)?,
        Cmd::OfflineUnlock => mdm_agent::signin::unlock_console(true)?,
        Cmd::Netcheck { recover, json } => {
            let plugins = mdm_agent::plugins::all();
            // Asked from a terminal: the person running it has agreed to every step.
            let r = mdm_agent::netcheck::run(
                &store,
                &sys,
                &plugins,
                mdm_core::netcheck::Trigger::Person,
                recover,
                &|_| Some(true),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                mdm_agent::netcheck::print(&r);
            }
        }
        Cmd::Decoys => {
            for p in mdm_agent::ransomware::decoys(&store.dir)? {
                println!("{}", p.display());
            }
        }
        Cmd::Inventory { section } => {
            let mut inv = mdm_agent::inventory::collect(&sys);
            if section.as_deref() == Some(mdm_core::games::SECTION) {
                // Also where no policy asks for it: this prints it, and sends nothing.
                mdm_agent::inventory::add_games(&mut inv, &sys, true, &Default::default());
            }
            if let Some(name) = section {
                inv.retain(|k, _| *k == name);
                anyhow::ensure!(!inv.is_empty(), "no inventory section `{name}`");
            }
            println!("{}", serde_json::to_string_pretty(&inv)?);
        }
        Cmd::Compliance { profile, json } => {
            let text = std::fs::read_to_string(&profile)
                .map_err(|e| anyhow::anyhow!("{}: {e}", profile.display()))?;
            let profile: mdm_core::compliance::Profile = serde_json::from_str(&text)?;
            let report = mdm_agent::compliance::audit(&sys, &profile)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", mdm_agent::compliance::render(&profile, &report));
            }
            if report.state == mdm_core::compliance::ProfileState::NonCompliant {
                std::process::exit(2);
            }
        }
        Cmd::Service => {
            anyhow::bail!("`service` is only for the Windows service manager; use `run`")
        }
        // Built in, so a bare static binary carries its notice (NOTICE, GPL-3.0 section 7(b)).
        Cmd::Notices => print!("{}", mdm_agent::NOTICE),
        Cmd::About => print!(
            "mydm-agent {}\n\
             © 2026 MyDM contributors\n\
             License: LGPL-3.0-only, with additional terms under GPL-3.0 section 7(b) (mydm-agent notices)\n\
             Source code: https://github.com/yplo/mydm\n",
            mdm_agent::net::AGENT_VERSION
        ),
        Cmd::Status => match store.load()? {
            None => {
                println!("not enrolled");
                if let Ok(Some(f)) = mdm_agent::kept::load(&store.dir) {
                    let n: usize = f.generations.iter().map(|g| g.records.len()).sum();
                    println!(
                        "{n} security setting(s) kept from an earlier unenroll; `mydm-agent restore-settings` undoes them"
                    );
                }
            }
            Some(st) => {
                println!(
                    "server:       {}",
                    mdm_core::device_address::shown(&st.server)
                );
                println!("device:       {}", st.device_id);
                println!("tenant:       {}", st.tenant_id);
                println!(
                    "login:        {}",
                    if st.cert_chain.is_empty() {
                        "credential"
                    } else {
                        "certificate"
                    }
                );
                println!("key manifest: v{}", st.trust.manifest_version());
                println!("groups:       {}", st.group_manifests.len());
                println!("policies:     {}", st.policies.len());
                println!(
                    "merged hash:  {}",
                    st.merged_sha256.as_deref().unwrap_or("-")
                );
                println!("poll:         {} s", st.poll_interval_secs);
                println!(
                    "last sync:    {}",
                    st.last_sync
                        .map(|t| t.to_rfc3339())
                        .unwrap_or_else(|| "never".into())
                );
                if let Some(e) = st.last_error {
                    println!("last error:   {}", people(e));
                }
            }
        },
    }
    Ok(())
}

/// The enrollment token from `--token` or the first line of `--token-file` (clap makes sure
/// exactly one is given).
fn enroll_token(token: Option<String>, file: Option<&std::path::Path>) -> anyhow::Result<String> {
    let t = match (token, file) {
        (Some(t), _) => t,
        (None, Some(f)) => std::fs::read_to_string(f)
            .map_err(|e| anyhow::anyhow!("reading the token file {}: {e}", f.display()))?
            .lines()
            .next()
            .unwrap_or("")
            .to_string(),
        (None, None) => String::new(),
    };
    let t = t.trim().to_string();
    if t.is_empty() {
        anyhow::bail!("no enrollment token given");
    }
    Ok(t)
}

/// Lets the log controls change the level at run time (not when `MDM_LOG` was set).
fn register_reload<S: Send + Sync + 'static>(
    on: bool,
    h: tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, S>,
) {
    if on {
        mdm_agent::storage::register_reload(Box::new(move |f| {
            tracing_subscriber::EnvFilter::try_new(f)
                .ok()
                .is_some_and(|f| h.reload(f).is_ok())
        }));
    }
}

#[cfg(test)]
mod enroll_token_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn token_comes_from_the_argument_or_the_first_line_of_a_file() {
        let f = std::env::temp_dir().join(format!("mdm-token-{}", std::process::id()));
        std::fs::write(&f, "mdmenr_abc\n").unwrap();
        assert_eq!(enroll_token(None, Some(&f)).unwrap(), "mdmenr_abc");
        assert_eq!(
            enroll_token(Some("mdmenr_x".into()), None).unwrap(),
            "mdmenr_x"
        );
        std::fs::write(&f, "\n").unwrap();
        assert!(enroll_token(None, Some(&f)).is_err());
        std::fs::remove_file(&f).unwrap();
        assert!(enroll_token(None, Some(&f)).is_err());
        // Exactly one of the two.
        assert!(Cli::try_parse_from(["mydm-agent", "enroll", "--server", "https://s"]).is_err());
        assert!(Cli::try_parse_from([
            "mydm-agent",
            "enroll",
            "--server",
            "https://s",
            "--token",
            "a",
            "--token-file",
            "/f"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "mydm-agent",
            "enroll",
            "--server",
            "https://s",
            "--token-file",
            "/f"
        ])
        .is_ok());
    }
}
