// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Uninstalling Windows programs (docs/design/remove-installed-apps.md): how names match, which
//! switches an admin may give an uninstaller, and how an uninstall command is taken apart. Shared by
//! the server, which checks a policy, and the agent, which checks again before it runs anything.

/// What the inventory says about a program's uninstaller (`uninstall` of an app; absent = not reported).
pub const SILENT: &str = "silent";
/// Made with NSIS, which knows the switch `/S`.
pub const NSIS: &str = "nsis";
/// It has an uninstaller that asks questions.
pub const ASKS: &str = "asks";
/// It registered no uninstaller.
pub const NONE: &str = "none";

/// Most switches for one program, and the longest one.
pub const MAX_SWITCHES: usize = 10;
pub const MAX_SWITCH_LEN: usize = 64;

/// Programs that run other programs or scripts: never an uninstaller of their own.
const HOSTS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "wmic.exe",
    "bash.exe",
    "wsl.exe",
];

/// Whether a name matches a pattern of `windows.remove_apps@1`: `*` is any text, case ignored
/// (PowerShell's `-like` on the device; the schema allows none of its other wildcards).
pub fn like(name: &str, pattern: &str) -> bool {
    let (name, pattern) = (name.to_lowercase(), pattern.to_lowercase());
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for p in middle {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// A switch for an uninstaller: one word of letters, digits and `-_/=.:`.
pub fn valid_switch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SWITCH_LEN
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_/=.:".contains(c))
}

/// An uninstall command as the registry holds it, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: String,
    pub args: Vec<String>,
}

/// Take an uninstall command apart: `"C:\a b\u.exe" /x` or `C:\a b\u.exe /x`.
pub fn split(command: &str) -> Option<Command> {
    let c = command.trim();
    let (program, rest) = if let Some(q) = c.strip_prefix('"') {
        q.split_once('"')?
    } else {
        let lower = c.to_ascii_lowercase();
        let end = lower
            .match_indices(".exe")
            .map(|(i, _)| i + 4)
            .find(|e| lower[*e..].is_empty() || lower[*e..].starts_with([' ', '\t']));
        match end {
            Some(e) => c.split_at(e),
            None => c.split_once(' ').unwrap_or((c, "")),
        }
    };
    (!program.trim().is_empty()).then(|| Command {
        program: program.trim().to_string(),
        args: rest.split_whitespace().map(unquoted).collect(),
    })
}

/// `/x:"a"` is `/x:a` to the program that gets it. A quoted text with spaces came apart into words
/// with one quote each; those keep it, and no check lets them pass.
fn unquoted(word: &str) -> String {
    if word.matches('"').count() == 2 {
        word.replace('"', "")
    } else {
        word.to_string()
    }
}

/// A plain full path to a program on a drive: `C:\Program Files\App\uninstall.exe`.
pub fn full_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 7
        && p.len() <= 240
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && p.to_ascii_lowercase().ends_with(".exe")
        && !p[2..].contains(['/', ':', '"', '*', '?', '<', '>', '|', '%'])
        && !p.chars().any(char::is_control)
        && p[3..].split('\\').all(|part| {
            !part.is_empty() && !part.ends_with(['.', ' ']) && part != "." && part != ".."
        })
}

/// The program and switches the agent starts for an uninstaller that asks questions, or why not:
/// the registry's own command with the admin's switches added. Who may change the file is the
/// agent's to check.
pub fn with_switches(
    command: &str,
    switches: &[String],
    windows: &str,
) -> Result<Command, &'static str> {
    if switches.is_empty()
        || switches.len() > MAX_SWITCHES
        || !switches.iter().all(|s| valid_switch(s))
    {
        return Err("the policy's switches for its uninstaller aren't allowed");
    }
    let mut c = own_program(command, windows)?;
    for s in switches {
        if !c.args.contains(s) {
            c.args.push(s.clone());
        }
    }
    Ok(c)
}

/// The uninstaller a program registered, if it is a program of its own with plain parameters.
fn own_program(command: &str, windows: &str) -> Result<Command, &'static str> {
    let c = split(command).ok_or("it registered no uninstaller")?;
    if !full_path(&c.program) {
        return Err("its uninstaller isn't a program with a full path");
    }
    let lower = c.program.to_ascii_lowercase();
    let file = lower.rsplit('\\').next().unwrap_or_default();
    let root = format!("{}\\", windows.trim_end_matches('\\').to_ascii_lowercase());
    if lower.starts_with(&root) || HOSTS.contains(&file) {
        return Err("its uninstaller is a part of Windows or runs other programs");
    }
    if c.args.len() > MAX_SWITCHES || !c.args.iter().all(|s| valid_switch(s)) {
        return Err("the command it registered has parameters MyDM doesn't pass on");
    }
    Ok(c)
}

/// What the person at the PC opens to uninstall a program themselves: the command it registered,
/// as Windows' own list of installed apps starts it. Windows Installer is named by its full path
/// and gets nothing but the package's ID.
pub fn attended(command: &str, windows: &str) -> Result<Command, &'static str> {
    let c = split(command).ok_or("it registered no uninstaller")?;
    let file = c.program.to_ascii_lowercase();
    let file = file.rsplit('\\').next().unwrap_or_default();
    if file != "msiexec.exe" && file != "msiexec" {
        return own_program(command, windows);
    }
    let mut args = c.args.into_iter();
    let package = args.next().unwrap_or_default();
    let id = ["/i{", "/x{"].iter().any(|p| {
        package.is_char_boundary(3)
            && package[..3.min(package.len())].eq_ignore_ascii_case(p)
            && package.len() == 40
            && package.ends_with('}')
            && package[3..39]
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == '-')
    });
    let rest: Vec<String> = args.collect();
    if !id || !(rest.is_empty() || rest == ["REMOVE=ALL"]) {
        return Err("the command it registered has parameters MyDM doesn't pass on");
    }
    Ok(Command {
        program: format!("{}\\System32\\msiexec.exe", windows.trim_end_matches('\\')),
        args: std::iter::once(package).chain(rest).collect(),
    })
}

/// Antivirus programs for homes, as PC makers preinstall them, whose uninstallers want a person:
/// tried on Windows 11 on 25 Dec 2026 (docs/design/remove-installed-apps.md, part 3); McAfee's as
/// McAfee describes it.
const WANTS_A_PERSON: &[&str] = &[
    "Avast*",
    "AVG *",
    "Bitdefender*",
    "ESET *",
    "Kaspersky*",
    "McAfee*",
    "Norton *",
    "WebAdvisor by McAfee*",
];

pub fn wants_a_person(name: &str) -> bool {
    WANTS_A_PERSON.iter().any(|p| like(name.trim(), p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_like_the_device() {
        assert!(like("Notepad++ (64-bit x64)", "notepad++ (64-bit x64)"));
        assert!(!like("Notepad++ (64-bit x64)", "Notepad++"));
        assert!(like("WinMerge 2.16.60.2 x64", "WinMerge * x64"));
        assert!(!like("WinMerge 2.16.60.2 x86", "WinMerge * x64"));
        assert!(like("Tool", "Tool*"));
        assert!(like("a b c b d", "a*b*d"));
        // The end must come after what the middle used.
        assert!(!like("abc", "abc*bc"));
    }

    #[test]
    fn commands_come_apart() {
        let c = |p: &str, a: &[&str]| {
            Some(Command {
                program: p.into(),
                args: a.iter().map(|s| s.to_string()).collect(),
            })
        };
        let vlc = r"C:\Program Files\VideoLAN\VLC\uninstall.exe";
        assert_eq!(split(&format!("\"{vlc}\"")), c(vlc, &[]));
        assert_eq!(split(&format!("{vlc} /x  /y")), c(vlc, &["/x", "/y"]));
        assert_eq!(
            split(r"C:\a.exe.old\u.EXE -r"),
            c(r"C:\a.exe.old\u.EXE", &["-r"])
        );
        assert_eq!(split("MsiExec.exe /X{1}"), c("MsiExec.exe", &["/X{1}"]));
        assert_eq!(split("\"C:\\never closed"), None);
        assert_eq!(split("  "), None);
    }

    #[test]
    fn only_plain_uninstallers_get_switches() {
        let s = vec!["/S".to_string()];
        let run = |c: &str| with_switches(c, &s, r"C:\Windows");
        let ok = run(r#""C:\Program Files\VideoLAN\VLC\uninstall.exe""#).unwrap();
        assert_eq!(ok.args, ["/S"]);
        // The program's own switches stay, and none comes twice.
        let ok = run(r#""C:\P\setup.exe" --uninstall --channel=stable /S"#).unwrap();
        assert_eq!(ok.args, ["--uninstall", "--channel=stable", "/S"]);
        for bad in [
            "",
            "uninstall.exe",
            r"..\uninstall.exe",
            r"C:\P\..\Windows\x.exe",
            r"\\server\share\u.exe",
            r"C:/P/u.exe",
            r"%ProgramFiles%\u.exe",
            r"C:\P\u.bat",
            r"C:\P\u.exe:x.exe",
            r"C:\P \u.exe",
            r"C:\Windows\System32\net.exe user",
            r"c:\windows\u.exe",
            r"D:\Tools\cmd.exe /c",
            r#""C:\P\u.exe" "a b""#,
            r"C:\P\u.exe C:\x",
            r"C:\P\u.exe &calc",
        ] {
            assert!(run(bad).is_err(), "{bad}");
        }
        // Bitdefender's: quotes around one word mean nothing.
        let ok = run(r#""C:\P\installer.exe" /setup-folder:"CL-27-C8""#).unwrap();
        assert_eq!(ok.args, ["/setup-folder:CL-27-C8", "/S"]);
        for bad in [
            vec![],
            vec!["a b".into()],
            vec!["/x\"".into()],
            vec!["/S".into(); 11],
        ] {
            assert!(with_switches(r"C:\P\u.exe", &bad, r"C:\Windows").is_err());
        }
    }

    #[test]
    fn what_a_person_opens() {
        let run = |c: &str| attended(c, r"C:\Windows");
        const ID: &str = "{16CC2349-A571-39B5-A2A9-50F985F49B62}";
        let k = run(&format!("MsiExec.exe /I{ID} REMOVE=ALL")).unwrap();
        assert_eq!(k.program, r"C:\Windows\System32\msiexec.exe");
        assert_eq!(k.args, [format!("/I{ID}"), "REMOVE=ALL".into()]);
        assert_eq!(run(&format!("msiexec /x{ID}")).unwrap().args.len(), 1);
        let n = run(r#""C:\Program Files\Common Files\Norton\Icarus\norton-suite\icarus.exe" /manual_update /uninstall:norton-suite /package:-suite"#).unwrap();
        assert_eq!(n.args.len(), 3);
        let b = run(r#""C:\P\installer.exe" /setup-folder:"CL-27-C8""#).unwrap();
        assert_eq!(b.args, ["/setup-folder:CL-27-C8"]);
        for bad in [
            "MsiExec.exe".to_string(),
            r"MsiExec.exe /i C:\x.msi".into(),
            r"MsiExec.exe /I\\server\share\x.msi".into(),
            format!("MsiExec.exe /I{ID} TRANSFORMS=x"),
            format!("MsiExec.exe /J{ID}"),
            "MsiExec.exe /Ié".into(),
            r"C:\Windows\System32\cmd.exe /c x".into(),
            "u.exe".into(),
        ] {
            assert!(run(&bad).is_err(), "{bad}");
        }
        assert!(wants_a_person("Norton 360") && wants_a_person("AVG AntiVirus Free"));
        assert!(wants_a_person("Bitdefender Total Security") && !wants_a_person("Average"));
    }
}
