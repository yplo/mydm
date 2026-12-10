// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-sync`: the settings sync command line, run as the signed-in person
//! (docs/design/user-settings-sync.md, "Where the code runs").
//!
//! Passwords, recovery codes and token values are read from the terminal without echo, or from
//! standard input with `--stdin`, never from an argument (the process list shows arguments).
//! `git-credential` and `env` work from the kept key and the local state while the agent can't be
//! reached; what they change is uploaded at the next round.

use anyhow::{bail, Context, Result};
use mdm_core::user_sync::wire::LinkRequest;
use mdm_user_sync::choices;
use mdm_user_sync::engine::{Offline, Report, Session};
use mdm_user_sync::providers::{
    self, env_tokens, firefox_logins, git, keepass, profiles, win_credentials,
};
use mdm_user_sync::transport::{Agent, Refused, Transport};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};

/// Vault-backed values: provider -> key -> value.
type Values = BTreeMap<String, BTreeMap<String, Value>>;

const USAGE: &str = "mydm-sync: sync your settings and developer credentials between your devices

  status                      what is synced, storage used, conflicts
  link [--code]               link this account to your MyDM user (sign-in or a one-time code)
  setup [--no-recovery]       turn sync on: choose a sync password (shows a recovery code once)
  unlock [--recovery]         open sync on this device with your sync password or recovery code
  sync                        one round now
  watch                       keep syncing: a round on every change from another device
  apply-now                   Windows: restart Explorer so synced taskbar pins show now
                              (open File Explorer windows close)
  conflicts                   changes made on two devices that you decide
  resolve <id> mine|theirs    keep this device's value or the other device's
  git-credential get|store|erase   git credential helper (git config credential.helper)
  env [sh|fish|powershell|cmd]     print the synced tokens for your shell to evaluate
  env list | set NAME | unset NAME
  choices                     what you can switch on or off for sync (within your organisation's policy)
  choose PART on|off [--here]   switch a part on or off on all your devices, or only on this one
  credentials [pick TARGET | unpick TARGET]   Windows Credential Manager entries to sync
  keepass [add FILE [--key-file KEYFILE] | remove NAME]   KeePass databases to sync
  keepass merge NAME                     merge the copies of your changes kept beside a database
                                         (KeePassXC asks for the master password itself)
  profiles                    browser profiles: which sync, and synced ones not on this PC
  profiles add|remove BROWSER NAME [--everywhere]   tick or untick a profile (firefox, edge, chrome, chromium)
  profiles use ID NAME | skip ID   match a synced profile to one here, or don't sync it here
  exec -- <command> [args]    run one program with the synced tokens set
  change-password             choose a new sync password
  recovery                    make a new recovery code (the old one stops working)
  forget                      forget the kept key on this device
  reset --yes                 delete all your synced data on every device (a forgotten password)
  about                       version, copyright and licence

  --stdin       read passwords, codes and values from standard input, one per line
  --remember    keep the opened key on this device (Credential Manager, the keyring)
  --firefox-password   ask for Firefox's primary password for this run (sync, watch, unlock),
                       for saved Firefox logins; kept in memory only";

struct Opts {
    stdin: bool,
    remember: bool,
    firefox_password: bool,
    args: Vec<String>,
}

fn main() {
    let mut stdin = false;
    let mut remember = false;
    let mut firefox_password = false;
    let mut args = vec![];
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--stdin" => stdin = true,
            "--remember" => remember = true,
            "--firefox-password" => firefox_password = true,
            "--" => {
                args.push(a);
                args.extend(it.by_ref());
            }
            _ => args.push(a),
        }
    }
    let o = Opts {
        stdin,
        remember,
        firefox_password,
        args,
    };
    match run(&o) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("mydm-sync: {e:#}");
            std::process::exit(match e.downcast_ref::<Refused>() {
                Some(Refused::NotLinked) => 3,
                Some(Refused::Disabled) | Some(Refused::Unavailable) => 4,
                _ => 1,
            });
        }
    }
}

/// Reads one secret line: from standard input with `--stdin`, else from the terminal without echo.
fn secret(o: &Opts, prompt: &str) -> Result<zeroize::Zeroizing<String>> {
    let s = if o.stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    } else {
        rpassword::prompt_password(prompt)?
    };
    if s.is_empty() {
        bail!("nothing typed");
    }
    Ok(zeroize::Zeroizing::new(s))
}

fn new_password(o: &Opts) -> Result<zeroize::Zeroizing<String>> {
    let p = secret(o, "New sync password: ")?;
    if !o.stdin {
        let again = secret(o, "Type it again: ")?;
        if *again != *p {
            bail!("the two passwords differ");
        }
    }
    if p.chars().count() < 10 {
        bail!("choose at least 10 characters (it protects everything you sync)");
    }
    Ok(p)
}

fn session() -> Result<Session<Agent>> {
    Session::open(Agent::connect()?)
}

/// An open session whose key is unlocked.
fn unlocked_session() -> Result<Session<Agent>> {
    let s = session()?;
    if !s.has_vault() {
        bail!("sync isn't set up yet: run `mydm-sync setup`");
    }
    if s.unlocked.is_none() {
        bail!("sync is locked on this device: run `mydm-sync unlock`");
    }
    Ok(s)
}

fn print_report(r: &Report) {
    println!(
        "{} uploaded, {} downloaded, {} merged, {} conflict(s), {} waiting for an app to close",
        r.uploaded, r.downloaded, r.merged, r.conflicts, r.waiting
    );
    if r.elsewhere > 0 {
        println!(
            "{} item(s) for a browser, profile or app this device doesn't have: kept for when it does",
            r.elsewhere
        );
    }
    for e in &r.errors {
        eprintln!("  {e}");
    }
    if r.limit > 0 {
        println!("storage: {} of {}", size(r.used), size(r.limit));
    }
}

fn size(b: i64) -> String {
    if b >= 1 << 20 {
        format!("{:.1} MB", b as f64 / (1 << 20) as f64)
    } else {
        format!("{} KB", (b + 1023) / 1024)
    }
}

fn sync_round(s: &mut Session<Agent>) -> Result<Report> {
    let chosen = narrowed(s);
    let ps = providers::enabled(&s.status.setting, &chosen);
    s.sync(&ps)
}

/// Narrows the session's policy setting by the person's own choices (`choices::narrow`), so the
/// providers run only what both allow. Returns no further choice for `providers::enabled`.
fn narrowed<T: Transport>(s: &mut Session<T>) -> Vec<String> {
    if let Ok(local) = s.local() {
        s.status.setting = choices::narrow(&s.status.setting, &choices::effective(&local));
    }
    vec![]
}

/// Runs `f` on the vault-backed values (online when the agent answers, else offline) and saves
/// them; then tries a round so the change reaches the other devices.
fn edit_local<R>(f: impl FnOnce(&mut BTreeMap<String, BTreeMap<String, Value>>) -> R) -> Result<R> {
    match unlocked_session() {
        Ok(mut s) => {
            let r = s.update_local(f)?;
            if let Ok(rep) = sync_round(&mut s) {
                if rep.uploaded + rep.downloaded + rep.merged > 0 || !rep.errors.is_empty() {
                    print_report(&rep);
                }
            }
            Ok(r)
        }
        Err(e) => {
            let mut off = Offline::open().ok_or(e)?;
            let mut v = off.local()?;
            let r = f(&mut v);
            off.set_local(&v)?;
            Ok(r)
        }
    }
}

/// The vault-backed values for reading: offline first (no round trip), else online.
fn read_local() -> Result<(Values, Value)> {
    if let Some(off) = Offline::open() {
        // The policy as last seen is not kept offline; the env allow-list is checked online.
        return Ok((off.local()?, Value::Null));
    }
    let s = unlocked_session()?;
    Ok((s.local()?, s.status.setting.clone()))
}

fn run(o: &Opts) -> Result<i32> {
    let a: Vec<&str> = o.args.iter().map(String::as_str).collect();
    if o.firefox_password {
        firefox_logins::set_primary_password(secret(o, "Firefox primary password: ")?);
    }
    match a.as_slice() {
        [] | ["help"] | ["--help"] | ["-h"] => println!("{USAGE}"),
        ["about"] | ["--version"] => {
            use mdm_ui_core::about;
            println!(
                "mydm-sync {}\n{}, {}\n{}",
                about::VERSION,
                about::COPYRIGHT,
                about::LICENCE,
                about::PROJECT_URL
            );
        }
        ["status"] => status()?,
        ["link", rest @ ..] => return link(o, rest.contains(&"--code")),
        ["setup", rest @ ..] => {
            let mut s = session()?;
            let recovery =
                !rest.contains(&"--no-recovery") || s.status.setting["recovery_code"] == "required";
            let pw = new_password(o)?;
            let code = s.create(&pw, recovery)?;
            if let Some(c) = code {
                println!("Your recovery code (write it down; it is shown only now):\n\n    {c}\n");
            }
            if o.remember {
                println!("Key kept in {}", s.remember(false)?);
            }
            print_report(&sync_round(&mut s)?);
        }
        ["unlock", rest @ ..] => {
            let mut s = session()?;
            if rest.contains(&"--recovery") {
                let c = secret(o, "Recovery code: ")?;
                s.unlock_recovery(&c)?;
                println!("Opened with the recovery code: choose a new sync password now.");
                let pw = new_password(o)?;
                s.change_password(&pw)?;
            } else {
                let pw = secret(o, "Sync password: ")?;
                s.unlock(&pw)?;
            }
            if o.remember {
                println!("Key kept in {}", s.remember(false)?);
            }
            print_report(&sync_round(&mut s)?);
        }
        ["sync"] => print_report(&sync_round(&mut unlocked_session()?)?),
        ["apply-now"] => {
            mdm_user_sync::providers::shell_layout::apply_now()?;
            println!("Explorer restarted with your synced taskbar pins.");
        }
        ["watch"] => watch()?,
        ["conflicts"] => {
            let s = unlocked_session()?;
            let c = s.conflicts();
            if c.is_empty() {
                println!("No conflicts.");
            }
            for (id, ours, theirs) in c {
                println!(
                    "{}  {}  {}\n    this device: changed {}\n    other device ({}): changed {}",
                    &id[..id.len().min(16)],
                    ours.provider,
                    ours.key.replace('\n', " as "),
                    ours.modified_at,
                    theirs.device,
                    theirs.modified_at
                );
            }
        }
        ["resolve", id, which @ ("mine" | "theirs")] => {
            let mut s = unlocked_session()?;
            let full = s
                .state
                .conflicts
                .keys()
                .filter(|k| k.starts_with(id))
                .cloned()
                .collect::<Vec<_>>();
            let [full] = full.as_slice() else {
                bail!("no single conflict starts with {id}");
            };
            let chosen = narrowed(&mut s);
            let ps = providers::enabled(&s.status.setting, &chosen);
            s.resolve(&ps, full, *which == "mine")?;
            print_report(&s.sync(&ps)?);
        }
        ["git-credential", op] => return git_credential(op),
        ["env"] => env_print(env_tokens::Shell::native())?,
        ["env", "list"] => {
            let (v, _) = read_local()?;
            for name in v.get(env_tokens::NAME).into_iter().flat_map(|m| m.keys()) {
                println!("{name}");
            }
        }
        ["env", "set", name] => {
            let s = unlocked_session()?;
            if !env_tokens::allowed(&s.status.setting, name) {
                bail!("{name} isn't on your organisation's list of variables that sync");
            }
            drop(s);
            let val = secret(o, &format!("Value of {name}: "))?;
            let (n, v) = (name.to_string(), val.to_string());
            edit_local(move |m| {
                m.entry(env_tokens::NAME.into())
                    .or_default()
                    .insert(n, json!({"value": v}));
            })?;
        }
        ["env", "unset", name] => {
            let n = name.to_string();
            let found = edit_local(move |m| {
                m.get_mut(env_tokens::NAME)
                    .and_then(|x| x.remove(&n))
                    .is_some()
            })?;
            if !found {
                bail!("{name} isn't synced");
            }
        }
        ["choices"] => {
            let s = unlocked_session()?;
            let local = s.local()?;
            for p in choices::parts(&s.status.setting, &local, &s.status.platform) {
                println!(
                    "{} {}{}",
                    if p.on { "[on] " } else { "[off]" },
                    p.id,
                    if p.here {
                        "  (only on this device)"
                    } else {
                        ""
                    }
                );
            }
        }
        ["choose", part, state @ ("on" | "off"), rest @ ..] if matches!(rest, [] | ["--here"]) => {
            let s = unlocked_session()?;
            let local = s.local()?;
            if !choices::parts(&s.status.setting, &local, &s.status.platform)
                .iter()
                .any(|p| p.id == *part)
            {
                bail!("{part} isn't something your organisation's policy syncs here (see `mydm-sync choices`)");
            }
            drop(s);
            let (p, on, here) = (part.to_string(), *state == "on", !rest.is_empty());
            edit_local(move |m| choices::set(m, &p, on, here))?;
        }
        ["credentials"] => {
            let (v, setting) = read_local()?;
            let chosen: Vec<String> = v
                .get(win_credentials::CHOSEN)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            for (target, user, on) in win_credentials::overview(&setting, &chosen)? {
                println!(
                    "{} {target}  {user}",
                    if on { "[synced]" } else { "        " }
                );
            }
        }
        ["credentials", "pick", target] => {
            if win_credentials::never(target) {
                bail!("{target} never syncs (a Windows or Microsoft sign-in, or owned by another part of MyDM)");
            }
            let t = target.to_string();
            edit_local(move |m| {
                m.entry(win_credentials::CHOSEN.into())
                    .or_default()
                    .insert(t, json!(true));
            })?;
        }
        ["credentials", "unpick", target] => {
            let t = target.to_string();
            edit_local(move |m| {
                if let Some(x) = m.get_mut(win_credentials::CHOSEN) {
                    x.remove(&t);
                }
            })?;
        }
        ["keepass"] => {
            let (v, _) = read_local()?;
            let picked = v.get(keepass::PICKED).cloned().unwrap_or_default();
            if picked.is_empty() {
                println!("No database picked (your organisation's policy may still name some).");
            }
            for (name, p) in picked {
                println!(
                    "{name}  {}{}",
                    p["path"].as_str().unwrap_or_default(),
                    p["key_file"]
                        .as_str()
                        .map(|k| format!("  (key file {k})"))
                        .unwrap_or_default()
                );
            }
        }
        ["keepass", "add", file, rest @ ..] => {
            let key = match rest {
                [] => None,
                ["--key-file", k] => {
                    let s = unlocked_session()?;
                    if s.status.setting["keepass_key_files"] != "person_chooses" {
                        bail!("your organisation's policy doesn't let key files sync (a key file is a second factor)");
                    }
                    Some(std::path::PathBuf::from(k))
                }
                _ => {
                    eprintln!("{USAGE}");
                    return Ok(2);
                }
            };
            let path = std::path::PathBuf::from(file);
            let name = edit_local(move |m| keepass::pick(m, &path, key.as_deref()))??;
            println!("{name} syncs now. MyDM never opens it: it stays encrypted under its own master password.");
        }
        ["keepass", "merge", name] => {
            let (v, setting) = read_local()?;
            let kp = keepass::KeePass::from_setting(&setting, providers::apps::Env::from_os());
            let Some((db, key)) = kp.databases_in(&v).remove(*name) else {
                bail!("{name} isn't a database that syncs here");
            };
            let copies = keepass::conflict_copies(&db);
            if copies.is_empty() {
                println!("Nothing to merge: there is no copy of your changes beside {name}.");
                return Ok(0);
            }
            let Some(cli) = keepass::keepassxc_cli() else {
                for c in &copies {
                    println!("{}", c.display());
                }
                bail!(
                    "KeePassXC isn't installed. Open {name} in KeePass and use File > Synchronize \
                     with each copy above (KeePassXC: Database > Merge from database), then delete the copy."
                );
            };
            for c in copies {
                if keepass::is_saving(&db) {
                    bail!("KeePass is saving {name}; try again in a moment");
                }
                println!("Merging {} into {name}", c.display());
                // KeePassXC asks for the master password on this terminal; MyDM never sees it.
                let ok = std::process::Command::new(&cli)
                    .args(keepass::merge_args(&db, &c, key.as_deref()))
                    .status()
                    .is_ok_and(|s| s.success());
                if !ok {
                    bail!("KeePassXC didn't merge {}; the copy is kept", c.display());
                }
                std::fs::remove_file(&c)?;
            }
            println!("{name} is merged and syncs with your changes at the next round.");
        }
        ["keepass", "remove", name] => {
            let n = name.to_string();
            let found = edit_local(move |m| {
                m.get_mut(keepass::PICKED)
                    .and_then(|x| x.remove(&n))
                    .is_some()
            })?;
            if !found {
                bail!("{name} isn't a database you picked");
            }
            println!("{name} no longer syncs, on your other devices either; the files stay where they are.");
        }
        ["profiles"] => {
            let (v, setting) = read_local()?;
            let p = profiles::Profiles::new(providers::apps::Env::from_os());
            for r in p.rows(&setting, &v) {
                match r {
                    profiles::Row::Here {
                        browser,
                        name,
                        default,
                        on,
                        ..
                    } => println!(
                        "{browser:9} {name}  {}",
                        if default {
                            "default profile, syncs"
                        } else if on {
                            "syncs"
                        } else {
                            "not synced"
                        }
                    ),
                    profiles::Row::NotHere {
                        id,
                        browser,
                        name,
                        skipped,
                    } => println!(
                        "{browser:9} {name}  {} (ID {id})",
                        if skipped {
                            "from another device, not synced here"
                        } else {
                            "from another device, not on this PC: `profiles use` or `profiles skip`"
                        }
                    ),
                }
            }
        }
        ["profiles", op @ ("add" | "remove"), browser, name, rest @ ..] => {
            let everywhere = match rest {
                [] => false,
                ["--everywhere"] if *op == "remove" => true,
                _ => {
                    eprintln!("{USAGE}");
                    return Ok(2);
                }
            };
            let s = unlocked_session()?;
            if *op == "add" && s.status.setting["browser_profiles"] == "default" {
                bail!("your organisation's policy syncs only each browser's default profile");
            }
            let p = profiles::Profiles::new(providers::apps::Env::from_os());
            let (b, n, add) = (browser.to_string(), name.to_string(), *op == "add");
            edit_local(move |m| {
                if add {
                    p.add(m, &b, &n)
                } else {
                    p.remove(m, &b, &n, everywhere)
                }
            })??;
            println!(
                "{}",
                match (*op, everywhere) {
                    ("add", _) => "The profile syncs now.",
                    (_, false) => "The profile no longer syncs on this device.",
                    _ => "The profile left sync on all your devices; no profile was deleted.",
                }
            );
        }
        ["profiles", "use", id, name] => {
            let p = profiles::Profiles::new(providers::apps::Env::from_os());
            let (i, n) = (id.to_string(), name.to_string());
            edit_local(move |m| p.use_for(m, &i, &n))??;
            println!("Matched: its bookmarks, settings and logins sync into {name}.");
        }
        ["profiles", "skip", id] => {
            let p = profiles::Profiles::new(providers::apps::Env::from_os());
            let i = id.to_string();
            edit_local(move |m| p.skip(m, &i))??;
            println!("That profile won't sync on this device.");
        }
        ["env", shell] => env_print(
            env_tokens::Shell::parse(shell)
                .context("shells: sh, bash, zsh, fish, powershell, cmd")?,
        )?,
        ["exec", "--", cmd, args @ ..] => {
            let (v, _) = read_local()?;
            let mut c = std::process::Command::new(cmd);
            c.args(args);
            for (name, val) in tokens(&v) {
                c.env(name, val);
            }
            let st = c.status().with_context(|| format!("starting {cmd}"))?;
            return Ok(st.code().unwrap_or(1));
        }
        ["change-password"] => {
            let mut s = unlocked_session()?;
            let pw = new_password(o)?;
            s.change_password(&pw)?;
            println!("Sync password changed. Other devices keep working with the key they hold.");
        }
        ["recovery"] => {
            let mut s = unlocked_session()?;
            let c = s.new_recovery()?;
            println!("Your new recovery code (the old one no longer works):\n\n    {c}\n");
        }
        ["forget"] => {
            if let Some(off) = Offline::open() {
                mdm_user_sync::keystore::forget(off.owner.user);
            } else {
                let s = session()?;
                mdm_user_sync::keystore::forget(s.owner.user);
            }
            println!("The sync key is no longer kept on this device.");
        }
        ["reset", "--yes"] => {
            let mut s = session()?;
            s.reset()?;
            println!("All your synced data is deleted. Run `mydm-sync setup` to start again.");
        }
        ["reset"] => {
            bail!("this deletes everything you sync, on every device: run `mydm-sync reset --yes`")
        }
        _ => {
            eprintln!("{USAGE}");
            return Ok(2);
        }
    }
    Ok(0)
}

fn status() -> Result<()> {
    let mut s = session()?;
    println!("account:   {}", s.status.os_account);
    println!(
        "sync:      {}",
        if !s.has_vault() {
            "not set up (run `mydm-sync setup`)"
        } else if s.unlocked.is_none() {
            "locked on this device (run `mydm-sync unlock`)"
        } else {
            "on"
        }
    );
    if let Some(t) = &s.state.last_sync {
        println!("last sync: {t}");
    }
    if s.state.limit > 0 {
        println!(
            "storage:   {} of {}",
            size(s.state.used),
            size(s.state.limit)
        );
    }
    let ps = {
        let c = narrowed(&mut s);
        providers::enabled(&s.status.setting, &c)
    };
    println!(
        "syncing:   {}",
        ps.iter().map(|p| p.name()).collect::<Vec<_>>().join(", ")
    );
    if !s.state.conflicts.is_empty() {
        println!(
            "conflicts: {} (run `mydm-sync conflicts`)",
            s.state.conflicts.len()
        );
    }
    Ok(())
}

fn link(o: &Opts, code: bool) -> Result<i32> {
    let mut a = Agent::connect()?;
    let st = a.status()?;
    let req = if code {
        LinkRequest {
            os_account: st.os_account.clone(),
            username: None,
            password: None,
            code: Some(secret(o, "One-time code: ")?.to_string()),
        }
    } else {
        let user = if o.stdin {
            let mut l = String::new();
            std::io::stdin().read_line(&mut l)?;
            l.trim().to_string()
        } else {
            print!("MyDM user name: ");
            std::io::stdout().flush()?;
            let mut l = String::new();
            std::io::stdin().read_line(&mut l)?;
            l.trim().to_string()
        };
        LinkRequest {
            os_account: st.os_account.clone(),
            username: Some(user),
            password: Some(secret(o, "MyDM password: ")?.to_string()),
            code: None,
        }
    };
    let r = a.link(&req)?;
    match r.result.as_str() {
        "ok" => {
            println!(
                "Linked {} to {}.",
                st.os_account,
                r.username.unwrap_or_default()
            );
            Ok(0)
        }
        "locked" => bail!(
            "too many tries: wait {} seconds",
            r.retry_after_secs.unwrap_or(60)
        ),
        "bad_credentials" => bail!("that user name and password don't match"),
        other => bail!("not linked ({other})"),
    }
}

fn watch() -> Result<()> {
    loop {
        let mut s = unlocked_session()?;
        let r = sync_round(&mut s)?;
        if r.uploaded + r.downloaded + r.merged > 0 || !r.errors.is_empty() {
            print_report(&r);
        }
        let cursor = s.state.cursor;
        // Waits for a nudge (another device pushed) or about 25 minutes, then a round anyway so
        // local changes are picked up.
        if s.t.wait(cursor).is_err() {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
}

fn tokens(v: &BTreeMap<String, BTreeMap<String, Value>>) -> Vec<(String, String)> {
    v.get(env_tokens::NAME)
        .into_iter()
        .flat_map(|m| m.iter())
        .filter(|(n, _)| env_tokens::valid_name(n))
        .filter_map(|(n, x)| Some((n.clone(), x["value"].as_str()?.to_string())))
        .collect()
}

fn env_print(shell: env_tokens::Shell) -> Result<()> {
    let (v, setting) = read_local()?;
    for (n, val) in tokens(&v) {
        // Offline the policy isn't known: names that synced were allowed when they were set.
        if setting.is_null() || env_tokens::allowed(&setting, &n) {
            println!("{}", shell.line(&n, &val));
        }
    }
    Ok(())
}

/// git's credential helper protocol. Never fails loudly: git then asks the next helper.
fn git_credential(op: &str) -> Result<i32> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let q = git::Cred::parse(&input);
    if !q.syncable() {
        return Ok(0);
    }
    match op {
        "get" => {
            let Ok((v, _)) = read_local() else {
                return Ok(0);
            };
            let empty = BTreeMap::new();
            if let Some(c) = git::find(v.get(git::NAME).unwrap_or(&empty), &q) {
                print!("{}", c.answer());
            }
        }
        "store" => {
            if q.username.is_none() || q.password.is_none() {
                return Ok(0);
            }
            let (key, value) = (q.key(), q.to_value());
            let unchanged = read_local()
                .ok()
                .and_then(|(v, _)| v.get(git::NAME).and_then(|m| m.get(&key)).cloned())
                == Some(value.clone());
            if !unchanged {
                let _ = edit_local(move |m| {
                    m.entry(git::NAME.into()).or_default().insert(key, value);
                });
            }
        }
        "erase" => {
            // git erases a login it was refused with: only that one.
            let _ = edit_local(|m| {
                if let Some(x) = m.get_mut(git::NAME) {
                    x.retain(|_, v| {
                        let c = git::Cred::parse(&format!(
                            "protocol={}\nhost={}\n{}username={}\npassword={}\n",
                            v["protocol"].as_str().unwrap_or(""),
                            v["host"].as_str().unwrap_or(""),
                            v["path"]
                                .as_str()
                                .map(|p| format!("path={p}\n"))
                                .unwrap_or_default(),
                            v["username"].as_str().unwrap_or(""),
                            v["password"].as_str().unwrap_or(""),
                        ));
                        !(c.protocol == q.protocol
                            && c.host.eq_ignore_ascii_case(&q.host)
                            && c.path == q.path
                            && q.username
                                .as_ref()
                                .is_none_or(|u| c.username.as_ref() == Some(u))
                            && q.password
                                .as_ref()
                                .is_none_or(|p| c.password.as_ref() == Some(p)))
                    });
                }
            });
        }
        _ => {}
    }
    Ok(0)
}
