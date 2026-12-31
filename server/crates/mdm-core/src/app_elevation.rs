// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.app_elevation@1` (docs/design/app-elevation.md, contract §87): chosen programs of an app
//! that MyDM installed start with administrator rights for a standard user, without Windows' prompt.
//! **Security-relevant** (owner's review): this decides who gets an administrator token.
//!
//! In one place for the server (what a policy may say, [`problem`]) and the agent (whether one
//! start may go ahead, [`decide`]): every check is a plain function, tested on every platform.
//! The agent's Windows code only gathers the [`Facts`] and starts the program.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SETTING_TYPE: &str = "windows.app_elevation@1";
pub const TYPE_NAME: &str = "windows.app_elevation";
/// Programs one setting may name.
pub const MAX_PROGRAMS: usize = 8;
/// The permission that adds or changes such a setting (Owner and Admin).
pub const PERMISSION: &str = "policy.app_elevation";
/// The agent's local request a launcher sends (`agent_local@1`).
pub const OP: &str = "start_elevated";
/// What the launcher (`mydm-tray.exe`) is started with by the redirect; Windows adds the program
/// and its arguments after it.
pub const LAUNCHER_ARG: &str = "--start-elevated";
/// The name of MyDM's own redirect below a program's Image File Execution Options key.
pub const IFEO_FILTER: &str = "MyDM";
/// Privileges the program keeps; the others are taken out of its token. Loading a driver stays:
/// hardware tools need it, and it is why they ask for administrator rights.
pub const KEPT_PRIVILEGES: &[&str] = &["SeChangeNotifyPrivilege", "SeLoadDriverPrivilege"];
/// Environment variables the program gets (case-insensitive); everything else is left out, so a
/// person's own `PATH`, `COR_PROFILER` or `__COMPAT_LAYER` can't load their code into it. `Path`
/// is the computer's own, not the person's.
pub const KEPT_ENV: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "COMPUTERNAME",
    "ComSpec",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PUBLIC",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

/// One program of the app that may start elevated: its file name in the app's folder, and the
/// signature it must carry (as the admin saw it when switching it on).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub file: String,
    pub publisher: String,
    pub product: String,
}

/// The setting's value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Elevation {
    /// The app's name, for people (filled in by the server from the catalog).
    #[serde(default)]
    pub app: Option<String>,
    pub mdm: Mdm,
    pub programs: Vec<Program>,
    /// Why the admin switched it on (shown in the console and the audit log).
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mdm {
    pub app_id: uuid::Uuid,
}

pub fn parse(v: &Value) -> Result<Elevation, String> {
    serde_json::from_value(v.clone()).map_err(|e| format!("not a valid value: {e}"))
}

/// Program files that are never started this way, by file name (lowercase): they run anything,
/// install anything, open the internet, change any file or are administration tools.
const REFUSED_FILES: &[&str] = &[
    // Shells, terminals, script hosts and interpreters.
    "cmd.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "wt.exe",
    "windowsterminal.exe",
    "conhost.exe",
    "openconsole.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "bash.exe",
    "wsl.exe",
    "wslhost.exe",
    "sh.exe",
    "py.exe",
    "pyw.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "perl.exe",
    "ruby.exe",
    "php.exe",
    "lua.exe",
    "tclsh.exe",
    "wish.exe",
    "autohotkey.exe",
    "autoit3.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msbuild.exe",
    "installutil.exe",
    // Installers and package managers.
    "msiexec.exe",
    "winget.exe",
    "choco.exe",
    "scoop.exe",
    "appinstaller.exe",
    "dism.exe",
    // Windows' administration tools.
    "regedit.exe",
    "regedt32.exe",
    "taskmgr.exe",
    "mmc.exe",
    "explorer.exe",
    "control.exe",
    "services.exe",
    "sc.exe",
    "schtasks.exe",
    "net.exe",
    "net1.exe",
    "netsh.exe",
    "bcdedit.exe",
    "diskpart.exe",
    "takeown.exe",
    "icacls.exe",
    "eventvwr.exe",
    "compmgmt.exe",
    "procexp.exe",
    "procexp64.exe",
    "autoruns.exe",
    "autoruns64.exe",
    "psexec.exe",
    "psexec64.exe",
    // Editors, file managers and archive programs.
    "notepad.exe",
    "wordpad.exe",
    "write.exe",
    "notepad++.exe",
    "code.exe",
    "devenv.exe",
    "sublime_text.exe",
    "vim.exe",
    "gvim.exe",
    "emacs.exe",
    "7zfm.exe",
    "7zg.exe",
    "7z.exe",
    "winrar.exe",
    "rar.exe",
    "peazip.exe",
    "totalcmd.exe",
    "totalcmd64.exe",
    "doublecmd.exe",
    "filezilla.exe",
    "winscp.exe",
    "everything.exe",
    // Browsers, mail and chat.
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "iexplore.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "outlook.exe",
    "thunderbird.exe",
    "teams.exe",
    "ms-teams.exe",
    "slack.exe",
    "discord.exe",
    "telegram.exe",
    "whatsapp.exe",
    "zoom.exe",
    // Remote control.
    "mstsc.exe",
    "anydesk.exe",
    "teamviewer.exe",
    "vncviewer.exe",
    "tvnviewer.exe",
    "rustdesk.exe",
    "parsec.exe",
    "putty.exe",
    "kitty.exe",
    "mobaxterm.exe",
];

/// Words in a program's file name that mark an installer, updater or uninstaller.
const REFUSED_WORDS: &[&str] = &["setup", "install", "update", "unins", "uninst", "python"];

/// Why a program may never start elevated, by its file name; `None`: it may, after the warning.
pub fn refused_file(file: &str) -> Option<&'static str> {
    let f = file.to_ascii_lowercase();
    if REFUSED_FILES.contains(&f.as_str()) {
        return Some(
            "shells, script hosts, installers, administration tools, editors, file managers, \
             browsers, mail, chat and remote control programs can't start as administrator",
        );
    }
    if REFUSED_WORDS.iter().any(|w| f.contains(w)) {
        return Some("installers, updaters and interpreters can't start as administrator");
    }
    None
}

/// A plain program file name: `cpuz.exe`, never a path, a stream or a device name.
pub fn valid_file(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    (5..=100).contains(&file.len())
        && lower.ends_with(".exe")
        && !file.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !file.starts_with('.')
        && !file.chars().any(char::is_control)
}

fn text_ok(s: &str, max: usize) -> bool {
    let t = s.trim();
    !t.is_empty() && t.len() <= max && !t.chars().any(char::is_control)
}

/// What a policy may say: `None` when the value is fine.
pub fn problem(v: &Value) -> Option<String> {
    let e = match parse(v) {
        Ok(e) => e,
        Err(e) => return Some(e),
    };
    if e.programs.is_empty() || e.programs.len() > MAX_PROGRAMS {
        return Some(format!(
            "`programs` names 1 to {MAX_PROGRAMS} program files"
        ));
    }
    if !text_ok(&e.reason, 500) {
        return Some(
            "`reason` (1 to 500 characters) says why the app starts as administrator".into(),
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in &e.programs {
        if !valid_file(&p.file) {
            return Some(format!(
                "`{}` is not a program file name (`name.exe`)",
                p.file
            ));
        }
        if !seen.insert(p.file.to_ascii_lowercase()) {
            return Some(format!("`{}` is named twice", p.file));
        }
        if let Some(why) = refused_file(&p.file) {
            return Some(format!("`{}`: {why}", p.file));
        }
        if !text_ok(&p.publisher, 200) || !text_ok(&p.product, 200) {
            return Some(format!(
                "`{}`: an unsigned program can't start as administrator (publisher and product of \
                 its signature are needed)",
                p.file
            ));
        }
    }
    None
}

/// What the agent found about one start (gathered by its Windows code, decided here).
#[derive(Debug, Clone, Default)]
pub struct Facts<'a> {
    /// The program's full path as the launcher named it.
    pub path: &'a str,
    /// The setting's program with this file name, if any.
    pub program: Option<&'a Program>,
    /// MyDM installed the app for everyone, from an approved version (its origin record).
    pub installed_by_mydm: bool,
    /// The path and SHA-256 recorded right after that install, if the program is among them.
    pub recorded_sha256: Option<&'a str>,
    /// The file's SHA-256 now.
    pub sha256_now: Option<&'a str>,
    /// Every program in the app's folders was looked at after the install (`AppTrace::hashed`).
    pub folder_complete: bool,
    /// Programs and libraries added or changed in the app's folders since the install.
    pub changed_since: usize,
    /// The file's valid Authenticode signature now: (publisher, product).
    pub signature: Option<(&'a str, &'a str)>,
    /// Only administrators can change the file, its folder and every folder above.
    pub admins_only: bool,
    /// The person asking is signed in to that desktop session and is not an administrator.
    pub standard_user_on_desktop: bool,
}

/// Why a start is refused, in words the person and the audit log see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotInPolicy,
    Refused(&'static str),
    NotInstalledByMydm,
    NotRecorded,
    Changed,
    FolderNotChecked,
    FolderChanged(usize),
    Unsigned,
    OtherSignature,
    Writable,
    NotTheDesktopUser,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NotInPolicy => "not_in_policy",
            Refusal::Refused(_) => "refused_program",
            Refusal::NotInstalledByMydm => "not_installed_by_mydm",
            Refusal::NotRecorded => "not_recorded",
            Refusal::Changed => "file_changed",
            Refusal::FolderNotChecked => "folder_not_checked",
            Refusal::FolderChanged(_) => "folder_changed",
            Refusal::Unsigned => "unsigned",
            Refusal::OtherSignature => "other_signature",
            Refusal::Writable => "writable",
            Refusal::NotTheDesktopUser => "not_desktop_user",
        }
    }

    pub fn words(&self) -> String {
        match self {
            Refusal::NotInPolicy => "no policy lets this program start as administrator".into(),
            Refusal::Refused(w) => (*w).into(),
            Refusal::NotInstalledByMydm => "MyDM didn't install this app for everyone".into(),
            Refusal::NotRecorded => {
                "the program isn't one MyDM recorded when it installed the app".into()
            }
            Refusal::Changed => "the program changed since MyDM installed it".into(),
            Refusal::FolderNotChecked => "the app's folder couldn't be checked completely".into(),
            Refusal::FolderChanged(n) => format!(
                "{n} program file(s) in the app's folder were added or changed since the install"
            ),
            Refusal::Unsigned => "the program has no valid signature".into(),
            Refusal::OtherSignature => {
                "the program's signature isn't the one the policy names".into()
            }
            Refusal::Writable => {
                "someone other than an administrator can change the program or a folder above it"
                    .into()
            }
            Refusal::NotTheDesktopUser => {
                "only a standard user signed in at this desktop can start it this way".into()
            }
        }
    }
}

fn same(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Whether this start may go ahead. Every check must hold; the first that doesn't is the answer.
pub fn decide(f: &Facts) -> Result<(), Refusal> {
    let Some(program) = f.program else {
        return Err(Refusal::NotInPolicy);
    };
    let file = f.path.rsplit(['\\', '/']).next().unwrap_or_default();
    if !same(file, &program.file) {
        return Err(Refusal::NotInPolicy);
    }
    if let Some(why) = refused_file(file) {
        return Err(Refusal::Refused(why));
    }
    if !f.standard_user_on_desktop {
        return Err(Refusal::NotTheDesktopUser);
    }
    if !f.installed_by_mydm {
        return Err(Refusal::NotInstalledByMydm);
    }
    let Some(recorded) = f.recorded_sha256 else {
        return Err(Refusal::NotRecorded);
    };
    if !f.sha256_now.is_some_and(|now| same(now, recorded)) {
        return Err(Refusal::Changed);
    }
    if !f.folder_complete {
        return Err(Refusal::FolderNotChecked);
    }
    if f.changed_since > 0 {
        return Err(Refusal::FolderChanged(f.changed_since));
    }
    let Some((publisher, product)) = f.signature else {
        return Err(Refusal::Unsigned);
    };
    if !same(publisher, &program.publisher) || !same(product, &program.product) {
        return Err(Refusal::OtherSignature);
    }
    if !f.admins_only {
        return Err(Refusal::Writable);
    }
    Ok(())
}

/// The program of `settings` (values of this type) for a file name, if any setting names it.
pub fn program_for<'a>(
    settings: &'a [Elevation],
    file: &str,
) -> Option<(&'a Elevation, &'a Program)> {
    settings.iter().find_map(|e| {
        e.programs
            .iter()
            .find(|p| same(&p.file, file))
            .map(|p| (e, p))
    })
}

/// Environment variable names the program gets.
pub fn keep_env(name: &str) -> bool {
    name.eq_ignore_ascii_case("Path") || KEPT_ENV.iter().any(|k| k.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn value() -> Value {
        json!({"app": "CPU-Z", "mdm": {"app_id": "01a2a8e2-391a-7525-8701-8e2bca6f371f"},
            "programs": [{"file": "cpuz.exe", "publisher": "CPUID S.A.R.L.U.", "product": "CPU-Z"}],
            "reason": "Sensor readings for the hardware team"})
    }

    #[test]
    fn what_a_policy_may_say() {
        assert_eq!(problem(&value()), None);
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = value();
            f(&mut v);
            problem(&v).unwrap()
        };
        assert!(with(&|v| v["programs"] = json!([])).contains("1 to 8"));
        assert!(with(&|v| v["reason"] = json!(" ")).contains("reason"));
        assert!(
            with(&|v| v["programs"][0]["file"] = json!(r"C:\x\cpuz.exe"))
                .contains("not a program file")
        );
        assert!(
            with(&|v| v["programs"][0]["file"] = json!("cpuz.txt")).contains("not a program file")
        );
        assert!(with(&|v| v["programs"][0]["file"] = json!("cpuz.exe:alt"))
            .contains("not a program file"));
        assert!(with(&|v| v["programs"][0]["publisher"] = json!("")).contains("unsigned"));
        assert!(
            with(&|v| v["programs"][0]["file"] = json!("PowerShell.exe")).contains("can't start")
        );
        assert!(
            with(&|v| v["programs"][0]["file"] = json!("GPU-Z_Setup.exe")).contains("installers")
        );
        assert!(with(&|v| v["programs"][0]["file"] = json!("chrome.exe")).contains("browsers"));
        assert!(with(&|v| {
            v["programs"] = json!([{"file": "a.exe", "publisher": "P", "product": "Q"},
                                   {"file": "A.EXE", "publisher": "P", "product": "Q"}])
        })
        .contains("twice"));
        assert!(with(&|v| v["mdm"] = json!({})).contains("not a valid value"));
    }

    #[test]
    fn hardware_tools_are_not_refused() {
        for f in [
            "cpuz.exe",
            "GPU-Z.2.72.0.exe",
            "HWMonitor_x64.exe",
            "hwmonitor.exe",
            "CrystalDiskInfo.exe",
        ] {
            assert_eq!(refused_file(f), None, "{f}");
        }
    }

    fn program() -> Program {
        Program {
            file: "cpuz.exe".into(),
            publisher: "CPUID S.A.R.L.U.".into(),
            product: "CPU-Z".into(),
        }
    }

    fn good(p: &Program) -> Facts<'_> {
        Facts {
            path: r"C:\Program Files\CPUID\CPU-Z\cpuz.exe",
            program: Some(p),
            installed_by_mydm: true,
            recorded_sha256: Some("ab"),
            sha256_now: Some("AB"),
            folder_complete: true,
            changed_since: 0,
            signature: Some(("cpuid s.a.r.l.u.", "CPU-Z")),
            admins_only: true,
            standard_user_on_desktop: true,
        }
    }

    #[test]
    fn a_start_goes_ahead_only_when_every_check_holds() {
        let p = program();
        assert_eq!(decide(&good(&p)), Ok(()));
        let no = |f: &dyn Fn(&mut Facts)| {
            let mut x = good(&p);
            f(&mut x);
            decide(&x).unwrap_err()
        };
        assert_eq!(no(&|x| x.program = None), Refusal::NotInPolicy);
        // A renamed copy is another file.
        assert_eq!(
            no(&|x| x.path = r"C:\Program Files\CPUID\CPU-Z\cpuz2.exe"),
            Refusal::NotInPolicy
        );
        assert_eq!(
            no(&|x| x.standard_user_on_desktop = false),
            Refusal::NotTheDesktopUser
        );
        assert_eq!(
            no(&|x| x.installed_by_mydm = false),
            Refusal::NotInstalledByMydm
        );
        // A portable copy in Downloads was never recorded.
        assert_eq!(no(&|x| x.recorded_sha256 = None), Refusal::NotRecorded);
        assert_eq!(no(&|x| x.sha256_now = Some("cd")), Refusal::Changed);
        assert_eq!(no(&|x| x.sha256_now = None), Refusal::Changed);
        assert_eq!(
            no(&|x| x.folder_complete = false),
            Refusal::FolderNotChecked
        );
        // A DLL put beside it (CPUID, April 2026: CRYPTBASE.dll).
        assert_eq!(no(&|x| x.changed_since = 1), Refusal::FolderChanged(1));
        assert_eq!(no(&|x| x.signature = None), Refusal::Unsigned);
        assert_eq!(
            no(&|x| x.signature = Some(("Someone Else", "CPU-Z"))),
            Refusal::OtherSignature
        );
        assert_eq!(
            no(&|x| x.signature = Some(("CPUID S.A.R.L.U.", "HWMonitor"))),
            Refusal::OtherSignature
        );
        assert_eq!(no(&|x| x.admins_only = false), Refusal::Writable);
        for r in [
            Refusal::NotInPolicy,
            Refusal::Writable,
            Refusal::FolderChanged(2),
        ] {
            assert!(!r.code().is_empty() && !r.words().is_empty());
        }
    }

    #[test]
    fn a_refused_program_stays_refused_on_the_device() {
        let p = Program {
            file: "cmd.exe".into(),
            ..program()
        };
        let mut f = good(&p);
        f.path = r"C:\Windows\System32\cmd.exe";
        assert!(matches!(decide(&f), Err(Refusal::Refused(_))));
    }

    #[test]
    fn programs_are_found_by_file_name_and_the_environment_is_short() {
        let e = parse(&value()).unwrap();
        let list = vec![e];
        assert!(program_for(&list, "CPUZ.EXE").is_some());
        assert!(program_for(&list, "hwmonitor.exe").is_none());
        assert!(keep_env("PATH") && keep_env("systemroot") && keep_env("LocalAppData"));
        assert!(
            !keep_env("COR_PROFILER") && !keep_env("__COMPAT_LAYER") && !keep_env("PSModulePath")
        );
    }
}
