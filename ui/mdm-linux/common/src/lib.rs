// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the native Linux apps share (GNOME, KDE, Xfce): the requests to the agent (`agent_local@1`), the
//! MyDM window's content from the tray, and the words for an app's state. Nothing here draws, and
//! everything may block: call it off the window's thread.

use chrono::{Local, NaiveDate};
use mdm_core::local::{Op, Request, Response, StoreApp, StoreState};
use mdm_core::store::{
    CatalogApp, HistoryAction, HistoryEntry, PackageRef, RequestState, StoreFilter, StorePage,
};
use mdm_ui_core::i18n::{tr, trf};
use mdm_ui_core::info::Info;
use mdm_ui_core::text;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(feature = "gtk")]
pub mod gtk4;

pub use mdm_ui_core::store::{categories, category_gone};

/// The window a program was started for.
#[derive(Debug, Clone, PartialEq)]
pub enum Open {
    /// The App Store, with a search.
    Store(String),
    /// The MyDM window, at a tab.
    Info(String),
}

impl Open {
    /// `--store [--search <text>]` or `--info [tab]`; `None` after answering `--version`.
    pub fn from_args(program: &str) -> Option<Open> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.iter().any(|a| a == "--version") {
            println!("{program} {}", mdm_ui_core::about::VERSION);
            return None;
        }
        Some(Self::parse(&args))
    }

    fn parse(args: &[String]) -> Open {
        let after = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .filter(|v| !v.starts_with("--"))
                .cloned()
        };
        if args.iter().any(|a| a == "--info") {
            Open::Info(after("--info").unwrap_or_else(|| "status".into()))
        } else {
            Open::Store(after("--search").unwrap_or_default())
        }
    }

    /// The launcher in the applications menu, without `.desktop`
    /// (`agent/packaging/build-linux.sh`), whose name and icon the window takes.
    pub fn launcher(&self) -> &'static str {
        match self {
            Open::Store(_) => "mydm-store",
            Open::Info(_) => "mydm-tray",
        }
    }

    /// The application id: one window of each kind. The launchers name it as `StartupWMClass`.
    pub fn app_id(&self) -> &'static str {
        match self {
            Open::Store(_) => "io.github.yplo.mydm.Store",
            Open::Info(_) => "io.github.yplo.mydm.Status",
        }
    }
}

/// Apps asked for at a time.
pub const PAGE: u32 = 48;

/// What the store shows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct View {
    pub query: String,
    pub category: Option<String>,
    pub filter: Option<StoreFilter>,
}

fn request(op: Op) -> Request {
    let mut r = Request::new(1, op);
    // So the automatic icon set follows the desktop.
    r.desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .ok()
        .filter(|d| !d.is_empty() && d.len() <= 64);
    r
}

/// One request; the error is a sentence for the person.
fn call(mut req: Request) -> Result<Response, String> {
    let unreachable = |_| tr("The store can't reach the MyDM agent.");
    let mut c = mdm_ui_core::Client::connect().map_err(unreachable)?;
    req.v = c.request(Op::Hello).v;
    let a = c.send_req(req).map_err(unreachable)?;
    match a.error {
        Some(e) if e.message.contains("turned off") => {
            Err(tr("The app store is turned off on this device."))
        }
        Some(e) => Err(e.message),
        None => Ok(a),
    }
}

pub fn list(view: &View, offset: u32, limit: u32) -> Result<StorePage, String> {
    let mut r = request(Op::StoreList);
    r.query = Some(view.query.clone());
    r.category = view.category.clone();
    r.filter = view.filter;
    r.offset = Some(offset);
    r.limit = Some(limit);
    call(r).map(|a| a.store.unwrap_or_default())
}

/// The first `limit` apps of a view. The agent caps a page, so this asks for as many as it takes.
pub fn list_from_start(view: &View, limit: u32) -> Result<StorePage, String> {
    let mut p = list(view, 0, PAGE)?;
    while (p.apps.len() as u32) < limit.min(p.total) {
        let more = list(view, p.apps.len() as u32, PAGE)?.apps;
        if more.is_empty() {
            break;
        }
        p.apps.extend(more);
    }
    Ok(p)
}

/// The newest `limit` changes of the last year that match, and how many there are.
pub fn history(query: &str, limit: u32) -> Result<(Vec<HistoryEntry>, u32), String> {
    let mut all = Vec::new();
    loop {
        let mut r = request(Op::StoreHistory);
        r.query = Some(query.to_string());
        r.offset = Some(all.len() as u32);
        r.limit = Some(PAGE);
        let p = call(r)?.history.unwrap_or_default();
        let last = p.items.is_empty();
        all.extend(p.items);
        if last || all.len() as u32 >= limit.min(p.total) {
            return Ok((all, p.total));
        }
    }
}

/// Why the history is empty.
pub fn no_history(query: &str) -> String {
    if query.is_empty() {
        tr("Nothing was installed, updated or removed yet.")
    } else {
        tr("No apps match.")
    }
}

/// The line above the history.
pub fn history_note() -> String {
    tr("What was installed, updated and removed on this device in the last year.")
}

/// Why a list is empty.
pub fn nothing(p: &StorePage, view: &View) -> String {
    if p.counts.all == 0 && view.query.is_empty() && view.category.is_none() {
        tr("Your organization hasn't offered any apps yet.")
    } else {
        tr("No apps match.")
    }
}

pub fn install(id: &str) -> Result<(), String> {
    let mut r = request(Op::InstallApp);
    r.id = Some(id.to_string());
    call(r).map(|_| ())
}

/// The words of the **Install all updates** button over this page, when it shows: on All and
/// Updates only (not on a category, since it asks for more than the category), and only while the
/// agent counts at least one update the policy leaves to the person (`policy_updates`, over the
/// whole list; absent from older agents, which then get no button). Contract §85,
/// docs/design/store-update-all.md.
pub fn update_all(p: &StorePage, view: &View) -> Option<String> {
    let n = p.policy_updates.filter(|n| *n >= 1)?;
    let here = matches!(view.filter, None | Some(StoreFilter::Updates)) && view.category.is_none();
    here.then(|| trf("Install all updates ({n})", &[("n", &n)]))
}

fn install_updates_request() -> Request {
    request(Op::InstallUpdates)
}

/// Ask for every update the button covers; how many the agent asked for.
pub fn install_updates() -> Result<u32, String> {
    call(install_updates_request()).map(|a| a.asked.unwrap_or_default())
}

/// Restart the computer for an app that waits for it. `true`: not done, because somebody else is
/// signed in too; ask the person again, then send `others_ok`.
pub fn restart(others_ok: bool) -> Result<bool, String> {
    let unreachable = |_| tr("The store can't reach the MyDM agent.");
    let mut c = mdm_ui_core::Client::connect().map_err(unreachable)?;
    match c.restart_now(others_ok).map_err(unreachable)? {
        Ok(()) => Ok(false),
        Err(e) if e.code == "others" && !others_ok => Ok(true),
        Err(e) => Err(trf("Failed: {reason}", &[("reason", &e.message)])),
    }
}

/// Unapproved apps from the server's catalogues, and how many match.
pub fn catalog(query: &str, offset: u32) -> Result<(Vec<CatalogApp>, u32), String> {
    let mut r = request(Op::StoreCatalog);
    r.query = Some(query.to_string());
    r.offset = Some(offset);
    r.limit = Some(PAGE);
    call(r).map(|a| a.catalog.map(|c| (c.items, c.total)).unwrap_or_default())
}

/// Ask IT for an unapproved app.
pub fn ask(app: &CatalogApp, reason: &str) -> Result<(), String> {
    let mut r = request(Op::StoreRequest);
    r.package = Some(PackageRef {
        feed_id: app.feed_id,
        package_id: app.package_id.clone(),
    });
    r.reason = Some(reason.chars().take(mdm_core::store::MAX_REASON).collect());
    call(r).map(|_| ())
}

/// An app's picture: its own, else MyDM's icon for its category.
pub fn icon(app: &StoreApp, set: Option<&str>) -> Vec<u8> {
    if app.has_icon {
        if let Some(b) = picture(&app.id) {
            return b;
        }
    }
    category_icon(&app.name, app.category.as_deref(), set)
}

/// The picture of an app in the history, which may no longer be in the store.
pub fn history_icon(e: &HistoryEntry, set: Option<&str>) -> Vec<u8> {
    picture(&e.id).unwrap_or_else(|| category_icon(&e.name, e.kind.as_deref(), set))
}

/// The picture of an unapproved app: the one that comes with the list, else the picture for its kind
/// (older servers name neither).
pub fn catalog_icon(c: &CatalogApp, set: Option<&str>) -> Vec<u8> {
    use base64::Engine;
    use mdm_core::store_icons as icons;
    let sent = c.icon.as_ref().and_then(|i| {
        let small = i.data.len() <= mdm_core::store::MAX_CATALOG_ICON;
        let b = small.then(|| base64::engine::general_purpose::STANDARD.decode(&i.data));
        b?.ok().filter(|b| b.starts_with(b"\x89PNG"))
    });
    sent.unwrap_or_else(|| {
        let named = c.icon_kind.as_deref().and_then(icons::Picture::parse);
        let p = named.unwrap_or_else(|| icons::picture_for_app(&c.name, None));
        icons::png_in(set.unwrap_or_default(), p.kind).to_vec()
    })
}

pub fn category_icon(name: &str, category: Option<&str>, set: Option<&str>) -> Vec<u8> {
    let kind = mdm_core::store_icons::kind_for_app(name, category);
    mdm_core::store_icons::png_in(set.unwrap_or_default(), kind).to_vec()
}

/// A picture the agent knows by id.
pub fn picture(id: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let mut r = request(Op::StoreIcon);
    r.id = Some(id.to_string());
    let i = call(r).ok()?.icon?;
    base64::engine::general_purpose::STANDARD
        .decode(i.data)
        .ok()
        .filter(|b| !b.is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Good,
    Attention,
    Bad,
}

/// An app's state in words.
pub fn state_line(a: &StoreApp) -> (String, Tone) {
    let or = |v: &Option<String>| {
        v.clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "?".into())
    };
    match a.state {
        _ if a.restart.is_some() => (text::restart_state(a), Tone::Attention),
        StoreState::Installed => (
            dotted([
                Some(tr(if a.required {
                    "Installed by your organization"
                } else {
                    "Installed"
                })),
                a.installed_version.clone(),
                None,
            ]),
            Tone::Good,
        ),
        StoreState::UpdateAvailable => (
            trf(
                "Installed {installed}, offered {version}",
                &[
                    ("installed", &or(&a.installed_version)),
                    ("version", &or(&a.version)),
                ],
            ),
            Tone::Attention,
        ),
        StoreState::Installing => (
            mdm_ui_core::step::of(a, &text::format_size).full(),
            Tone::Plain,
        ),
        StoreState::Failed => (text::store_failed(a), Tone::Bad),
        StoreState::Available if a.required => (tr("Waiting to be installed"), Tone::Plain),
        _ => (
            match &a.version {
                Some(v) => trf("Version {version}", &[("version", v)]),
                None => tr("Not installed"),
            },
            Tone::Plain,
        ),
    }
}

/// Being installed now, with a bar that moves; not while it waits for a restart.
pub fn installing(a: &StoreApp) -> bool {
    a.state == StoreState::Installing && a.restart.is_none()
}

/// What the button does, when there is something to do.
pub fn action(a: &StoreApp) -> Option<String> {
    match a.state {
        _ if a.restart.is_some() => Some(tr("Restart now")),
        // The organization installs it by itself: the agent refuses to be asked.
        _ if a.required => None,
        StoreState::Available => Some(tr("Install")),
        StoreState::UpdateAvailable => Some(tr("Update")),
        StoreState::Failed => Some(tr("Try again")),
        _ => None,
    }
}

/// Publisher, what kind of thing it is, and category.
pub fn meta_line(a: &StoreApp) -> String {
    dotted([
        a.publisher.clone(),
        text::update_kind(a.kind.as_deref()),
        a.category.clone(),
    ])
}

/// What an app's details show beside its state: everything known about it, uncut.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct About {
    /// The app's id in its list ([`catalog_key`] for an unapproved one).
    pub id: String,
    pub name: String,
    pub line: String,
    /// Plain text.
    pub description: String,
    /// What each fact is, and the fact.
    pub facts: Vec<(String, String)>,
    /// An `https://` address.
    pub website: Option<String>,
}

fn facts<const N: usize>(all: [(&str, Option<String>); N]) -> Vec<(String, String)> {
    all.into_iter()
        .filter_map(|(k, v)| Some((tr(k), v.filter(|v| !v.is_empty())?)))
        .collect()
}

pub fn about(a: &StoreApp) -> About {
    About {
        id: a.id.clone(),
        name: a.name.clone(),
        line: meta_line(a),
        description: a.description.clone().unwrap_or_default(),
        facts: facts([
            ("Publisher", a.publisher.clone()),
            ("Category", a.category.as_deref().map(text::category)),
            (
                "Version",
                a.version.clone().or_else(|| a.installed_version.clone()),
            ),
        ]),
        website: a.website.clone().filter(|w| w.starts_with("https://")),
    }
}

pub fn catalog_about(c: &CatalogApp) -> About {
    About {
        id: catalog_key(c),
        name: c.name.clone(),
        line: catalog_line(c),
        description: c.description.clone().unwrap_or_default(),
        facts: facts([
            ("Publisher", c.publisher.clone()),
            ("Version", c.version.clone()),
            ("Source", c.source.clone()),
        ]),
        website: None,
    }
}

pub fn catalog_key(c: &CatalogApp) -> String {
    format!("{}/{}", c.feed_id, c.package_id)
}

/// What happened to an app, with its versions.
pub fn history_line(e: &HistoryEntry) -> (String, Tone) {
    let tone = match e.action {
        HistoryAction::Installed | HistoryAction::Updated => Tone::Good,
        HistoryAction::Failed => Tone::Bad,
        _ => Tone::Plain,
    };
    let words = dotted([
        Some(text::history_action(e)),
        Some(text::history_version(e)),
        None,
    ]);
    (words, tone)
}

/// The time of day, what kind of thing it is, and whether the organization asks for it.
pub fn history_about(e: &HistoryEntry) -> String {
    dotted([
        Some(e.at.with_timezone(&Local).format("%H:%M").to_string()),
        text::update_kind(e.kind.as_deref()),
        e.required.then(|| tr("Managed by your organization")),
    ])
}

/// The day a change happened, as the heading above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Day {
    /// Today or yesterday, in words.
    Word(String),
    /// Written the way the person's language writes dates.
    Date(NaiveDate),
}

pub fn history_day(e: &HistoryEntry) -> Day {
    day(
        e.at.with_timezone(&Local).date_naive(),
        Local::now().date_naive(),
    )
}

fn day(d: NaiveDate, today: NaiveDate) -> Day {
    match (today - d).num_days() {
        0 => Day::Word(tr("Today")),
        1 => Day::Word(tr("Yesterday")),
        _ => Day::Date(d),
    }
}

fn dotted(parts: [Option<String>; 3]) -> String {
    parts
        .into_iter()
        .flatten()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Publisher, version and source of an unapproved app.
pub fn catalog_line(c: &CatalogApp) -> String {
    let source = c.source.as_ref();
    dotted([
        c.publisher.clone(),
        c.version.clone(),
        source.map(|s| trf("From {source}", &[("source", s)])),
    ])
}

/// Where this device's request for an unapproved app stands, once there is one.
pub fn request_line(c: &CatalogApp) -> Option<(String, Tone)> {
    Some(match c.request.as_ref()?.state {
        RequestState::Pending => (tr("Requested"), Tone::Attention),
        RequestState::Approved => (tr("Approved, being prepared"), Tone::Good),
        RequestState::Denied => (tr("Denied"), Tone::Bad),
        RequestState::Unknown => (String::new(), Tone::Plain),
    })
}

/// IT's answer to a request, when there is one.
pub fn request_note(c: &CatalogApp) -> Option<String> {
    let note = c.request.as_ref()?.note.as_ref()?;
    Some(trf("Note from IT: {note}", &[("note", note)]))
}

/// Whether the person can ask for it: not asked yet, or denied before.
pub fn can_request(c: &CatalogApp) -> bool {
    c.request
        .as_ref()
        .is_none_or(|r| r.state == RequestState::Denied)
}

/// The tray, installed beside this app.
fn tray() -> Command {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("mydm-tray")))
        .filter(|p| p.is_file());
    let mut c = Command::new(beside.unwrap_or_else(|| PathBuf::from("/usr/bin/mydm-tray")));
    c.stdin(Stdio::null());
    c
}

/// The MyDM window's tabs.
pub fn info() -> Option<Info> {
    let out = tray().arg("--info-json").output().ok()?;
    serde_json::from_slice(&out.stdout).ok()
}

/// A switch (`choose:…`) of the MyDM window.
pub fn info_action(action: &str) -> bool {
    tray()
        .args(["--info-action", action])
        .status()
        .is_ok_and(|s| s.success())
}

/// Links the window may open.
pub fn safe_link(l: &str) -> bool {
    mdm_ui_core::menu::safe_link(l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let parse = |a: &[&str]| Open::parse(&a.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(parse(&[]), Open::Store(String::new()));
        assert_eq!(
            parse(&["--store", "--search", "a b"]),
            Open::Store("a b".into())
        );
        assert_eq!(parse(&["--info"]), Open::Info("status".into()));
        assert_eq!(parse(&["--info", "sync"]), Open::Info("sync".into()));
    }

    #[test]
    fn pictures_of_unapproved_apps() {
        let app = |more: serde_json::Value| {
            let mut v = serde_json::json!({
                "feed_id": "00000000-0000-0000-0000-000000000000", "package_id": "a", "name": "A",
            });
            v.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            catalog_icon(&serde_json::from_value(v).unwrap(), None)
        };
        let icon =
            |data: &str| serde_json::json!({"icon": {"media_type": "image/png", "data": data}});
        let kind = |k: &str| mdm_core::store_icons::png_in("", k).to_vec();
        assert_eq!(app(icon("iVBORw==")), b"\x89PNG");
        // Not a picture, or none: the one for its kind.
        assert_eq!(app(icon("AAAA")), kind("apps"));
        assert_eq!(app(serde_json::json!({})), kind("apps"));
        assert_eq!(
            app(serde_json::json!({"icon_kind": "games"})),
            kind("games")
        );
    }

    #[test]
    fn details() {
        mdm_ui_core::i18n::set_language("en");
        let a = StoreApp {
            name: "htop".into(),
            publisher: Some("Hisham".into()),
            installed_version: Some("3.3.0".into()),
            description: Some("<b>One</b>\nTwo".into()),
            website: Some("http://htop.dev".into()),
            ..Default::default()
        };
        let d = about(&a);
        assert_eq!(d.description, "<b>One</b>\nTwo");
        assert_eq!(
            d.facts,
            [
                ("Publisher".to_string(), "Hisham".to_string()),
                ("Version".into(), "3.3.0".into())
            ]
        );
        assert_eq!(d.website, None);
    }

    #[test]
    fn states_in_words() {
        mdm_ui_core::i18n::set_language("en");
        let mut a = StoreApp {
            name: "htop".into(),
            version: Some("3.3.0".into()),
            ..Default::default()
        };
        assert_eq!(state_line(&a), ("Version 3.3.0".into(), Tone::Plain));
        assert_eq!(action(&a).as_deref(), Some("Install"));
        a.required = true;
        assert_eq!(state_line(&a).0, "Waiting to be installed");
        assert_eq!(action(&a), None);
        a.state = StoreState::Installed;
        a.installed_version = Some("3.3.0".into());
        assert_eq!(state_line(&a).0, "Installed by your organization · 3.3.0");
        a.required = false;
        assert_eq!(state_line(&a).0, "Installed · 3.3.0");
        a.state = StoreState::UpdateAvailable;
        a.installed_version = Some("3.2.0".into());
        assert_eq!(state_line(&a).0, "Installed 3.2.0, offered 3.3.0");
        a.state = StoreState::Installing;
        assert_eq!(state_line(&a).0, "Getting ready");
        a.progress = Some(mdm_core::local::InstallProgress {
            phase: mdm_core::local::InstallPhase::Downloading,
            done_bytes: 1,
            total_bytes: Some(4),
            ..Default::default()
        });
        assert_eq!(state_line(&a).0, "Downloading: 1 byte of 4 bytes (25 %)");
        assert_eq!(action(&a), None);
        assert!(installing(&a));
        a.restart = Some(mdm_core::local::StoreRestart::Finish);
        assert_eq!(
            state_line(&a),
            ("Restart to finish".into(), Tone::Attention)
        );
        assert_eq!(action(&a).as_deref(), Some("Restart now"));
        assert!(!installing(&a));
        a.restart = None;
        a.state = StoreState::Failed;
        assert_eq!(state_line(&a), ("Failed: ?".into(), Tone::Bad));
        a.detail = Some("installer exited 1603: ".into());
        a.retry_waits = true;
        assert_eq!(
            state_line(&a).0,
            "Failed: the installer ended with error 1603 · Waiting to try again"
        );
        a.required = true;
        assert_eq!(action(&a), None);
    }

    #[test]
    fn install_all_updates_button() {
        mdm_ui_core::i18n::set_language("en");
        let page = |n: Option<u32>| StorePage {
            policy_updates: n,
            ..Default::default()
        };
        let two = page(Some(2));
        let on = |filter: Option<StoreFilter>, category: Option<&str>| View {
            filter,
            category: category.map(String::from),
            ..Default::default()
        };
        // An older agent, or nothing to ask for: no button.
        assert_eq!(update_all(&page(None), &on(None, None)), None);
        assert_eq!(
            update_all(&page(Some(0)), &on(Some(StoreFilter::Updates), None)),
            None
        );
        let words = Some("Install all updates (2)".to_string());
        assert_eq!(update_all(&two, &on(None, None)), words);
        assert_eq!(
            update_all(&two, &on(Some(StoreFilter::Updates), None)),
            words
        );
        assert_eq!(
            update_all(&two, &on(Some(StoreFilter::Installed), None)),
            None
        );
        assert_eq!(
            update_all(&two, &on(Some(StoreFilter::Available), None)),
            None
        );
        assert_eq!(update_all(&two, &on(None, Some("games"))), None);
    }

    #[test]
    fn install_all_updates_request() {
        let mut r = install_updates_request();
        r.desktop = None;
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::json!({"v": 1, "op": "install_updates"})
        );
    }

    #[test]
    fn history_in_words() {
        mdm_ui_core::i18n::set_language("en");
        let mut e: HistoryEntry = serde_json::from_str(
            r#"{"at":"2026-12-25T12:00:00Z","action":"updated","id":"a","name":"A",
                "version":"2","from_version":"1","kind":"driver","required":true}"#,
        )
        .unwrap();
        assert_eq!(history_line(&e), ("Updated · 1 → 2".into(), Tone::Good));
        assert!(history_about(&e).ends_with(" · Driver update · Managed by your organization"));
        e.action = HistoryAction::Removed;
        assert_eq!(history_line(&e), ("Removed · 2".into(), Tone::Plain));
        let d = |s: &str| s.parse::<NaiveDate>().unwrap();
        let today = d("2026-03-01");
        assert_eq!(day(today, today), Day::Word("Today".into()));
        assert_eq!(day(d("2026-02-28"), today), Day::Word("Yesterday".into()));
        assert_eq!(day(d("2026-02-27"), today), Day::Date(d("2026-02-27")));
    }
}
