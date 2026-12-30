// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Client core shared by the MyDM user apps (tray now; the company portal apps later): connects to
//! the agent service's local socket and speaks `agent_local@1` (`mdm_core::local`), plus the
//! plain-language text every front end shows (PLAN.md, "Optional settings view and app store",
//! "Linux: a native UI agent per desktop environment": one shared `mdm-ui-core`).
//!
//! The apps run as the signed-in user, hold no secret and get no admin rights. Before trusting an
//! answer the client checks that the other end is the service: on Linux the socket sits in a
//! root-owned directory nobody else can write; on Windows the pipe's server process must run in
//! session 0 (services), so a user process that grabbed the name while the service was stopped is
//! refused. `MDM_AGENT_SOCKET` points the client elsewhere (tests, lab runs) and skips that check.

pub mod about;
pub mod factors;
pub mod i18n;
pub mod info;
pub mod info_icons;
pub mod menu;
pub mod prompt;
pub mod refresh;
pub mod step;
pub mod store;
pub mod text;
pub mod view;

use anyhow::{bail, Context, Result};
use mdm_core::local::{
    AdminAccess, InstallAccepted, LocalError, Op, Request, Response, Status, SyncAccepted, VERSIONS,
};
use std::io::{BufRead, BufReader, Write};

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Stream = std::fs::File;

/// How long the app waits for the agent's answer before giving up (the tray must not hang on a
/// stuck service).
pub const ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The agent's answer about work apps, or its refusal.
pub type SsoAnswer = std::result::Result<mdm_core::device_sso::TrayStatus, LocalError>;

pub struct Client {
    reader: BufReader<Stream>,
    writer: Stream,
    /// How long one answer may take (`ANSWER_TIMEOUT`).
    timeout: std::time::Duration,
    /// Protocol major agreed with the service.
    pub v: u32,
    /// The service's version, from the handshake.
    pub agent_version: String,
}

/// The socket path or pipe name, and whether it is the default (checked) one.
pub fn address() -> (String, bool) {
    match std::env::var("MDM_AGENT_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
    {
        Some(a) => (a, false),
        None if cfg!(windows) => (mdm_core::local::PIPE_NAME.to_string(), true),
        None => (mdm_core::local::default_socket_path().to_string(), true),
    }
}

impl Client {
    /// Connect to the agent service and agree on a protocol major.
    pub fn connect() -> Result<Client> {
        let (addr, check) = address();
        Client::connect_to(&addr, check)
    }

    pub fn connect_to(addr: &str, check_server: bool) -> Result<Client> {
        Client::connect_with_timeout(addr, check_server, ANSWER_TIMEOUT)
    }

    /// `connect_to` with another answer timeout (tests).
    pub fn connect_with_timeout(
        addr: &str,
        check_server: bool,
        timeout: std::time::Duration,
    ) -> Result<Client> {
        let stream = open(addr, check_server, timeout)?;
        let writer = stream.try_clone().context("cloning the connection")?;
        let mut c = Client {
            reader: BufReader::new(stream),
            writer,
            timeout,
            v: VERSIONS[0],
            agent_version: String::new(),
        };
        // Handshake: the highest major both sides serve (fallback, as on the device API).
        let mut r = c.send(Op::Hello)?;
        if let Some(e) = &r.error {
            if e.code == "version" {
                let Some(v) = VERSIONS.iter().copied().find(|v| e.versions.contains(v)) else {
                    bail!("the agent serves none of this app's protocol versions");
                };
                c.v = v;
                r = c.send(Op::Hello)?;
            }
        }
        let hello = r.hello.context("the agent didn't answer the handshake")?;
        c.agent_version = hello.agent_version;
        Ok(c)
    }

    fn send(&mut self, op: Op) -> Result<Response> {
        self.send_req(Request::new(self.v, op))
    }

    /// A new request in the protocol major this connection speaks.
    pub fn request(&self, op: Op) -> Request {
        Request::new(self.v, op)
    }

    /// Send a request and return the agent's answer as it is, errors included (the app store
    /// shows the agent's own reason).
    pub fn send_req(&mut self, req: Request) -> Result<Response> {
        let mut line = serde_json::to_vec(&req)?;
        line.push(b'\n');
        self.writer
            .write_all(&line)
            .context("writing to the agent")?;
        self.writer.flush()?;
        let mut answer = String::new();
        let n = read_answer(&mut self.reader, &mut answer, self.timeout)?;
        if n == 0 {
            bail!("the agent closed the connection");
        }
        serde_json::from_str(&answer).context("the agent's answer is not valid")
    }

    fn call(&mut self, op: Op) -> Result<Response> {
        self.call_req(Request::new(self.v, op))
    }

    /// How long one answer may take from now on (`usersync_wait` waits up to 25 minutes).
    pub fn set_timeout(&mut self, timeout: std::time::Duration) {
        self.timeout = timeout;
    }

    /// A settings sync call relayed by the agent (contract §36.5): `body` follows the request
    /// line as `body_len` bytes. Returns the server's status and body; the agent's own refusals
    /// (not enrolled, sync off, an account it won't serve) are errors.
    pub fn usersync(
        &mut self,
        op: Op,
        body: Option<&serde_json::Value>,
        since: Option<i64>,
    ) -> Result<mdm_core::local::UserSyncAnswer> {
        let mut req = Request::new(self.v, op);
        req.since = since;
        let body = body.map(serde_json::to_vec).transpose()?;
        if let Some(b) = &body {
            if b.len() > mdm_core::local::MAX_USERSYNC_BODY as usize {
                bail!("too much to send at once ({} bytes)", b.len());
            }
            req.body_len = Some(b.len() as u32);
        }
        let mut line = serde_json::to_vec(&req)?;
        line.push(b'\n');
        if let Some(b) = &body {
            line.extend_from_slice(b);
        }
        self.writer
            .write_all(&line)
            .context("writing to the agent")?;
        self.writer.flush()?;
        let mut answer = String::new();
        let n = read_answer(&mut self.reader, &mut answer, self.timeout)?;
        if n == 0 {
            bail!("the agent closed the connection");
        }
        let r: Response =
            serde_json::from_str(&answer).context("the agent's answer is not valid")?;
        if let Some(e) = r.error {
            bail!("the agent refused: {} ({})", e.message, e.code);
        }
        r.usersync.context("the agent sent no settings sync answer")
    }

    fn call_req(&mut self, req: Request) -> Result<Response> {
        let r = self.send_req(req)?;
        if let Some(e) = r.error {
            bail!("the agent refused: {} ({})", e.message, e.code);
        }
        Ok(r)
    }

    pub fn status(&mut self) -> Result<Status> {
        self.call(Op::Status)?
            .status
            .context("the agent sent no status")
    }

    /// The status, as the tray asks for it: with the messages from IT it should show
    /// (`Status::messages`, contract §60) and the question before updates and restarts
    /// (`Status::prompt`, contract §56.6).
    pub fn status_notifying(&mut self) -> Result<Status> {
        let mut req = Request::new(self.v, Op::Status);
        req.notifies = true;
        req.prompts = true;
        self.call_req(req)?
            .status
            .context("the agent sent no status")
    }

    /// The tray showed message `id` (contract §60). Older services answer `unsupported`, which is
    /// an error here: the caller stops sending it.
    pub fn message_shown(&mut self, id: &str) -> Result<()> {
        let mut req = Request::new(self.v, Op::MessageShown);
        req.id = Some(id.to_string());
        self.call_req(req).map(|_| ())
    }

    /// Tell the service what this user is doing, for business hours and activity holds
    /// (`Status::activity_wanted`).
    pub fn activity(&mut self, a: mdm_core::update_schedule::Activity) -> Result<()> {
        let mut req = Request::new(self.v, Op::Activity);
        req.activity = Some(a);
        self.call_req(req).map(|_| ())
    }

    /// How the mapped drives are doing in this session (contract §74).
    pub fn drives_report(
        &mut self,
        drives: Vec<mdm_core::mapped_drives::DriveReport>,
    ) -> Result<()> {
        let mut req = Request::new(self.v, Op::DrivesReport);
        req.drives = Some(drives);
        self.call_req(req).map(|_| ())
    }

    /// **Troubleshoot connection** (docs/design/network-troubleshooter.md): the checks and, with
    /// `recover`, the steps the policy allows. Older agents answer `unsupported`.
    pub fn network_check(&mut self, recover: bool) -> Result<SyncAccepted> {
        let mut req = Request::new(self.v, Op::NetworkCheck);
        req.recover = recover;
        self.call_req(req)?
            .network_check
            .context("the agent sent no answer")
    }

    pub fn sync_now(&mut self) -> Result<SyncAccepted> {
        self.call(Op::SyncNow)?
            .sync
            .context("the agent sent no answer")
    }

    /// Temporary admin rights for the signed-in user: what they may ask for, their request.
    pub fn admin_status(&mut self) -> Result<AdminAccess> {
        self.call(Op::AdminStatus)?
            .admin
            .context("the agent sent no answer")
    }

    /// Ask for temporary admin rights for the signed-in user.
    pub fn admin_request(
        &mut self,
        minutes: Option<u32>,
        reason: Option<String>,
    ) -> Result<AdminAccess> {
        let mut req = Request::new(self.v, Op::AdminRequest);
        req.minutes = minutes;
        req.reason = reason;
        self.call_req(req)?
            .admin
            .context("the agent sent no answer")
    }

    /// Linux: leave a command with the pending request, to run as root once it is approved.
    pub fn admin_queue(
        &mut self,
        command: Vec<String>,
        cwd: Option<String>,
    ) -> Result<AdminAccess> {
        let mut req = Request::new(self.v, Op::AdminQueue);
        req.command = Some(command);
        req.cwd = cwd;
        self.call_req(req)?
            .admin
            .context("the agent sent no answer")
    }

    /// Windows, from the administrator prompt's Ask IT tile only (the service refuses anyone
    /// else): ask for rights for the prompt's user and program.
    pub fn admin_prompt(
        &mut self,
        minutes: Option<u32>,
        reason: Option<String>,
    ) -> Result<AdminAccess> {
        let mut req = Request::new(self.v, Op::AdminPrompt);
        req.minutes = minutes;
        req.reason = reason;
        self.call_req(req)?
            .admin
            .context("the agent sent no answer")
    }

    /// Windows: tell the service the queued program was opened.
    pub fn admin_launched(&mut self) -> Result<AdminAccess> {
        self.call(Op::AdminLaunched)?
            .admin
            .context("the agent sent no answer")
    }

    /// Withdraw the pending request or end the grant now.
    pub fn admin_end(&mut self) -> Result<AdminAccess> {
        self.call(Op::AdminEnd)?
            .admin
            .context("the agent sent no answer")
    }

    /// Set the startup PIN of the system drive while `Status::startup_pin` asks for one. The PIN
    /// goes only to the agent service on this device.
    pub fn set_startup_pin(&mut self, pin: Option<&str>, passphrase: Option<&str>) -> Result<()> {
        let mut req = Request::new(self.v, Op::SetStartupPin);
        req.pin = pin.map(|p| mdm_core::local::Pin(p.to_string()));
        req.passphrase = passphrase.map(|p| mdm_core::local::Pin(p.to_string()));
        match self.call_req(req)?.startup_pin_set {
            Some(true) => Ok(()),
            _ => bail!("the agent sent no answer"),
        }
    }

    /// Replace the startup PIN while `Status::startup_pin_change` allows it (on Linux with the
    /// drive's passphrase). The PIN goes only to the agent service on this device.
    pub fn change_startup_pin(&mut self, pin: &str, passphrase: Option<&str>) -> Result<()> {
        let mut req = Request::new(self.v, Op::ChangeStartupPin);
        req.pin = Some(mdm_core::local::Pin(pin.to_string()));
        req.passphrase = passphrase.map(|p| mdm_core::local::Pin(p.to_string()));
        match self.call_req(req)?.startup_pin_set {
            Some(true) => Ok(()),
            _ => bail!("the agent sent no answer"),
        }
    }

    /// Change the signed-in user's MyDM password while `Status::password_change` names their
    /// account. The service sends both to the MyDM server, which checks the current one.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<()> {
        let mut req = Request::new(self.v, Op::ChangePassword);
        req.password = Some(mdm_core::local::Pin(current.to_string()));
        req.new_password = Some(mdm_core::local::Pin(new.to_string()));
        match self.call_req(req)?.password_changed {
            Some(true) => Ok(()),
            _ => bail!("the agent sent no answer"),
        }
    }

    /// Ask for the device's removal from management, while `Status::removal` says so.
    pub fn removal_request(&mut self, reason: &str) -> Result<mdm_core::removal::RemovalAnswer> {
        let mut req = Request::new(self.v, Op::RemovalRequest);
        req.reason = Some(reason.to_string());
        self.call_req(req)?
            .removal
            .context("the agent sent no answer")
    }

    /// Take the caller's pending removal request back.
    pub fn removal_withdraw(&mut self) -> Result<mdm_core::removal::RemovalAnswer> {
        self.call_req(Request::new(self.v, Op::RemovalWithdraw))?
            .removal
            .context("the agent sent no answer")
    }

    /// Ask the service to install an app the app store offers (`StoreApp::id`).
    /// App control: ask for a blocked program to be allowed for `minutes`.
    pub fn request_approval(
        &mut self,
        block_id: &str,
        minutes: Option<u32>,
        reason: Option<&str>,
    ) -> Result<mdm_core::app_control::RequestStatus> {
        let mut req = Request::new(self.v, Op::RequestApproval);
        req.block_id = Some(block_id.to_string());
        req.minutes = minutes;
        req.reason = reason.map(String::from);
        self.call_req(req)?
            .approval
            .context("the agent sent no answer")
    }

    /// Sign-in security (contract §35.7): the caller's own second factors. The outer error is
    /// the connection, the inner one the agent's refusal (shown in plain words by
    /// `factors::problem`).
    pub fn factor_list(
        &mut self,
    ) -> Result<std::result::Result<mdm_core::signin_factor::MyFactors, LocalError>> {
        let r = self.send(Op::FactorList)?;
        Ok(match (r.error, r.factors) {
            (Some(e), _) => Err(e),
            (None, Some(f)) => Ok(f),
            (None, None) => bail!("the agent sent no answer"),
        })
    }

    /// Start adding an authenticator app: the agent checks `password` (the account's own), then
    /// the server makes the secret. With `serial`, a hardware token an admin assigned instead (no
    /// secret in the answer). Nothing is active until `factor_confirm`.
    pub fn factor_start(
        &mut self,
        kind: mdm_core::signin_factor::Kind,
        label: &str,
        password: &str,
        serial: Option<&str>,
    ) -> Result<std::result::Result<mdm_core::signin_factor::FactorStarted, LocalError>> {
        let mut req = Request::new(self.v, Op::FactorStart);
        req.factor_kind = Some(kind);
        req.label = Some(label.to_string()).filter(|l| !l.is_empty());
        req.serial = serial.map(str::to_string);
        req.password = Some(mdm_core::local::Pin(password.to_string()));
        let r = self.send_req(req)?;
        Ok(match (r.error, r.factor_started) {
            (Some(e), _) => Err(e),
            (None, Some(s)) => Ok(s),
            (None, None) => bail!("the agent sent no answer"),
        })
    }

    /// Add a security key plugged into this device (contract §35.9): the agent registers it
    /// (the person touches it, and `pin` is its PIN when the agent asked for one) and answers
    /// the confirmed factor at once. Errors carry a `KeyProblem` code.
    pub fn factor_start_key(
        &mut self,
        label: &str,
        password: &str,
        pin: Option<&str>,
    ) -> Result<std::result::Result<mdm_core::signin_factor::FactorConfirmed, LocalError>> {
        let mut req = Request::new(self.v, Op::FactorStart);
        req.factor_kind = Some(mdm_core::signin_factor::Kind::SecurityKey);
        req.label = Some(label.to_string()).filter(|l| !l.is_empty());
        req.password = Some(mdm_core::local::Pin(password.to_string()));
        req.pin = pin.map(|p| mdm_core::local::Pin(p.to_string()));
        let r = self.send_req(req)?;
        Ok(match (r.error, r.factor_confirmed) {
            (Some(e), _) => Err(e),
            (None, Some(d)) => Ok(d),
            (None, None) => bail!("the agent sent no answer"),
        })
    }

    /// Confirm the new entry with a code the app shows; the answer carries new recovery codes
    /// when they were made (shown once).
    pub fn factor_confirm(
        &mut self,
        id: uuid::Uuid,
        code: &str,
    ) -> Result<std::result::Result<mdm_core::signin_factor::FactorConfirmed, LocalError>> {
        let mut req = Request::new(self.v, Op::FactorConfirm);
        req.factor_id = Some(id.to_string());
        req.code = Some(code.to_string());
        let r = self.send_req(req)?;
        Ok(match (r.error, r.factor_confirmed) {
            (Some(e), _) => Err(e),
            (None, Some(c)) => Ok(c),
            (None, None) => bail!("the agent sent no answer"),
        })
    }

    /// Remove one of the caller's factors (needs the account's password).
    pub fn factor_remove(
        &mut self,
        id: uuid::Uuid,
        password: &str,
    ) -> Result<std::result::Result<mdm_core::signin_factor::MyFactors, LocalError>> {
        let mut req = Request::new(self.v, Op::FactorRemove);
        req.factor_id = Some(id.to_string());
        req.password = Some(mdm_core::local::Pin(password.to_string()));
        let r = self.send_req(req)?;
        Ok(match (r.error, r.factors) {
            (Some(e), _) => Err(e),
            (None, Some(f)) => Ok(f),
            (None, None) => bail!("the agent sent no answer"),
        })
    }

    /// Work apps (contract §41): whether the caller is signed in to them. Inner errors are the
    /// agent's refusals (`unsupported` from an older agent).
    pub fn sso_status(&mut self) -> Result<SsoAnswer> {
        self.sso(Op::SsoStatus)
    }

    /// **Sign in to work apps** again after signing out of them.
    pub fn sso_signin(&mut self) -> Result<SsoAnswer> {
        self.sso(Op::SsoSignin)
    }

    /// **Sign out of work apps**.
    pub fn sso_signout(&mut self) -> Result<SsoAnswer> {
        self.sso(Op::SsoSignout)
    }

    fn sso(&mut self, op: Op) -> Result<SsoAnswer> {
        let r = self.send(op)?;
        Ok(match (r.error, r.sso) {
            (Some(e), _) => Err(e),
            (None, Some(s)) => Ok(s),
            (None, None) => bail!("the agent sent no answer"),
        })
    }

    /// A certificate for a key in the caller's own key store (only the request leaves it).
    pub fn sso_certificate(
        &mut self,
        csr: &str,
        key_protection: mdm_core::device_sso::KeyProtection,
    ) -> Result<mdm_core::device_sso::CertificateResponse> {
        let mut req = Request::new(self.v, Op::SsoCertificate);
        req.csr = Some(csr.to_string());
        req.key_protection = Some(key_protection);
        self.call_req(req)?
            .sso_certificate
            .context("the agent sent no answer")
    }

    /// The person's answer to `Status::prompt` (contract §56.6): `later` is the chosen `kind`,
    /// `None` means now. The inner error is the service's refusal: `gone` (no longer open) or
    /// `others` (ask again, then send `others_ok`).
    pub fn prompt_answer(
        &mut self,
        id: &str,
        later: Option<&str>,
        others_ok: bool,
    ) -> Result<std::result::Result<(), LocalError>> {
        let mut req = Request::new(self.v, Op::PromptAnswer);
        req.id = Some(id.to_string());
        req.answer = Some(if later.is_some() { "later" } else { "now" }.to_string());
        req.later = later.map(String::from);
        req.others_ok = others_ok;
        Ok(match self.send_req(req)?.error {
            Some(e) => Err(e),
            None => Ok(()),
        })
    }

    /// Restart the computer for an app of the store that waits for it. The inner error is the
    /// service's refusal: `others` (ask again, then send `others_ok`), `gone`, `refused`, `failed`.
    pub fn restart_now(&mut self, others_ok: bool) -> Result<std::result::Result<(), LocalError>> {
        let mut req = Request::new(self.v, Op::RestartNow);
        req.others_ok = others_ok;
        Ok(match self.send_req(req)?.error {
            Some(e) => Err(e),
            None => Ok(()),
        })
    }

    pub fn install_app(&mut self, id: &str) -> Result<InstallAccepted> {
        let mut req = Request::new(self.v, Op::InstallApp);
        req.id = Some(id.to_string());
        self.call_req(req)?
            .install
            .context("the agent sent no answer")
    }
}

/// One answer line. On Unix the socket's read timeout (set in `open`) bounds it.
#[cfg(unix)]
fn read_answer(
    r: &mut BufReader<Stream>,
    answer: &mut String,
    _timeout: std::time::Duration,
) -> Result<usize> {
    r.read_line(answer).context("reading from the agent")
}

/// One answer line. A named pipe opened as a file has no read timeout, so a watchdog thread
/// cancels this thread's blocked read (`CancelSynchronousIo`) when the agent doesn't answer in
/// time. The lock makes the watchdog act only while this read is still pending: once the read
/// returns, it is disarmed before this thread does any other I/O.
#[cfg(windows)]
fn read_answer(
    r: &mut BufReader<Stream>,
    answer: &mut String,
    timeout: std::time::Duration,
) -> Result<usize> {
    use std::sync::{Arc, Condvar, Mutex};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    const THREAD_TERMINATE: u32 = 0x0001;

    let thread = unsafe { OpenThread(THREAD_TERMINATE, 0, GetCurrentThreadId()) };
    if thread.is_null() {
        // Without a handle to cancel with, read without the watchdog.
        return r.read_line(answer).context("reading from the agent");
    }
    // (armed, timed out)
    let state = Arc::new((Mutex::new((true, false)), Condvar::new()));
    let watch = {
        let state = state.clone();
        let thread = thread as usize;
        std::thread::spawn(move || {
            let (lock, cv) = &*state;
            let g = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (mut g, _) = cv
                .wait_timeout_while(g, timeout, |s| s.0)
                .unwrap_or_else(|e| e.into_inner());
            if g.0 {
                g.1 = true;
                unsafe { CancelSynchronousIo(thread as _) };
            }
        })
    };
    let res = r.read_line(answer);
    let timed_out = {
        let (lock, cv) = &*state;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = false;
        cv.notify_one();
        g.1
    };
    let _ = watch.join();
    unsafe { CloseHandle(thread) };
    if timed_out {
        bail!("the agent didn't answer within {} s", timeout.as_secs_f32());
    }
    res.context("reading from the agent")
}

#[cfg(unix)]
fn open(addr: &str, check_server: bool, timeout: std::time::Duration) -> Result<Stream> {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::Path::new(addr);
    if check_server {
        // Only root can create the socket in /run/mdm.
        let dir = path.parent().context("socket path has no directory")?;
        let m = std::fs::metadata(dir).context("the agent service isn't running")?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            bail!("{} is not owned by root; refusing it", dir.display());
        }
        let s = std::fs::symlink_metadata(path).context("the agent service isn't running")?;
        if s.uid() != 0 {
            bail!("{} is not owned by root; refusing it", path.display());
        }
    }
    let s = Stream::connect(path).context("the agent service isn't running")?;
    s.set_read_timeout(Some(timeout))?;
    Ok(s)
}

#[cfg(windows)]
fn open(addr: &str, check_server: bool, _timeout: std::time::Duration) -> Result<Stream> {
    use std::os::windows::io::AsRawHandle;
    let mut tries = 0;
    let f = loop {
        // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION: whoever serves the pipe may learn who
        // we are but can't act as us (or as an admin running `mydm-tray --print` elevated), even
        // before the session check below runs.
        use std::os::windows::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(0x0010_0000 | 0x0001_0000)
            .open(addr)
        {
            Ok(f) => break f,
            // ERROR_PIPE_BUSY: every instance is taken for a moment.
            Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e).context("the agent service isn't running"),
        }
    };
    if check_server {
        // The pipe's own record of the server's session: ProcessIdToSessionId would need to open
        // the SYSTEM process, which a standard user may not (found on the Windows 11 VM).
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerSessionId;
        let mut session = u32::MAX;
        let ok = unsafe { GetNamedPipeServerSessionId(f.as_raw_handle() as _, &mut session) != 0 };
        if !ok || session != 0 {
            bail!("the pipe {addr} isn't served by the agent service; refusing it");
        }
    }
    Ok(f)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A pipe server that accepts one client and never answers: the client must give up at its
    /// answer timeout instead of hanging (the tray would freeze on a stuck agent).
    #[test]
    fn a_silent_agent_times_out() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW};
        let name = format!(r"\\.\pipe\mydm-test-silent-{}", std::process::id());
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // PIPE_ACCESS_DUPLEX, byte mode, blocking, one instance.
        let pipe =
            unsafe { CreateNamedPipeW(wide.as_ptr(), 3, 0, 1, 4096, 4096, 0, std::ptr::null()) };
        assert!(
            !pipe.is_null() && pipe as isize != -1,
            "creating the test pipe: {}",
            std::io::Error::last_os_error()
        );
        let pipe = pipe as usize;
        let server = std::thread::spawn(move || {
            unsafe { ConnectNamedPipe(pipe as _, std::ptr::null_mut()) };
            std::thread::sleep(Duration::from_secs(3));
            unsafe { CloseHandle(pipe as _) };
        });
        let t = Instant::now();
        let err = match Client::connect_with_timeout(&name, false, Duration::from_millis(400)) {
            Ok(_) => panic!("a silent agent must not complete the handshake"),
            Err(e) => format!("{e:#}"),
        };
        assert!(err.contains("didn't answer"), "{err}");
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "took {:?}",
            t.elapsed()
        );
        server.join().unwrap();
    }
}
