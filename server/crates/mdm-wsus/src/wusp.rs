// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Server side of the Windows Update client protocol (MS-WUSP), the part that needs no database:
//! which catalog revisions to offer, reading the client's SOAP requests and writing the answers
//! (PLAN.md, "Distribution through the WSUS channel"; build plan phase 14).
//!
//! The metadata is Microsoft's, taken unchanged from `wsusscn2.cab` ([`crate::Catalog::fragments`]):
//! the MDM only chooses which revisions a computer sees. Learned from a Windows 11 25H2 client
//! (protocol 2.90, spike of 29 Nov 2026, `server/deploy/lab-wsus-spike.py`):
//!
//! - The client walks the prerequisite chain over several `SyncUpdates` rounds, reporting what
//!   it found installed in `InstalledNonLeafUpdateIDs`; an update is offered once all of its
//!   prerequisites are in that list ([`OfferSet::next_round`]).
//! - A last `SyncUpdates` carries the device list (`SystemSpec`): the driver round. Offering
//!   software again there fails the scan (0x80240013), so it gets nothing.
//! - `GetExtendedUpdateInfo` asks for the bundle only; its children travel with it
//!   ([`OfferSet::with_children`]).
//! - The catalog has no localized properties for bundled children, and the COM API refuses an
//!   update without them (0x8024001D): the caller lends the child its bundle's.

use crate::{Package, Update};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::{BTreeMap, BTreeSet};

pub const CLIENT_NS: &str = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService";
pub const AUTH_NS: &str =
    "http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService";
pub const REPORTING_NS: &str = "http://www.microsoft.com/SoftwareDistribution";

/// Paths the client calls, relative to the configured `WUServer`.
pub const CLIENT_PATH: &str = "/ClientWebService/client.asmx";
pub const AUTH_PATH: &str = "/SimpleAuthWebService/SimpleAuth.asmx";
pub const REPORTING_PATH: &str = "/ReportingWebService/ReportingWebService.asmx";

/// The deployment action a revision is offered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Approved for install.
    Install,
    /// Part of an approved bundle.
    Bundle,
    /// A category or detectoid the client evaluates on the way.
    Evaluate,
    /// Approved for removal (rolling an update back).
    Uninstall,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Install => "Install",
            Action::Bundle => "Bundle",
            Action::Evaluate => "Evaluate",
            Action::Uninstall => "Uninstall",
        }
    }
}

/// One revision the computer may see.
#[derive(Debug, Clone)]
pub struct Offered {
    pub update: Update,
    pub action: Action,
    /// How an approved update is offered; `None` = required, no deadline.
    pub deployment: Option<Deployment>,
}

/// How an approved update is offered to Windows Update.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deployment {
    /// Offered but not selected for automatic install (Windows Update's optional updates).
    pub optional: bool,
    /// Install by this time (protocol time format, [`time`]).
    pub deadline: Option<String>,
}

/// The approved updates with everything they pull in: bundled children and every prerequisite
/// down to the root categories.
#[derive(Debug, Clone, Default)]
pub struct OfferSet {
    pub by_rev: BTreeMap<u64, Offered>,
    /// Lower-case update id -> revision id, for the revisions in the set.
    by_uid: BTreeMap<String, u64>,
    /// Approved update ids the catalog doesn't have.
    pub unknown: Vec<String>,
}

/// Newest revision of every update id in the catalog.
pub fn newest_by_uid(pkg: &Package) -> BTreeMap<String, &Update> {
    let mut by_id: BTreeMap<String, &Update> = BTreeMap::new();
    for u in &pkg.updates {
        let e = by_id.entry(u.update_id.to_lowercase()).or_insert(u);
        if u.revision_number > e.revision_number {
            *e = u;
        }
    }
    by_id
}

impl OfferSet {
    /// The set for these approved update ids.
    pub fn build(pkg: &Package, approved: &[String]) -> OfferSet {
        let by_id = newest_by_uid(pkg);
        let mut set = OfferSet::default();
        let mut todo: Vec<(&Update, Action)> = Vec::new();
        for a in approved {
            let Some(u) = by_id.get(&a.to_lowercase()) else {
                set.unknown.push(a.clone());
                continue;
            };
            todo.push((u, Action::Install));
            for child in pkg
                .updates
                .iter()
                .filter(|c| c.bundled_by.contains(&u.revision_id))
            {
                todo.push((child, Action::Bundle));
            }
        }
        while let Some((u, action)) = todo.pop() {
            if let Some(have) = set.by_rev.get_mut(&u.revision_id) {
                // An approved update that is also someone's prerequisite stays approved.
                if action == Action::Install {
                    have.action = Action::Install;
                }
                continue;
            }
            for p in &u.prerequisites {
                match by_id.get(&p.to_lowercase()) {
                    Some(q) => todo.push((q, Action::Evaluate)),
                    // A prerequisite the catalog lacks: the update can never be offered.
                    None => set.unknown.push(p.clone()),
                }
            }
            set.by_uid.insert(u.update_id.to_lowercase(), u.revision_id);
            set.by_rev.insert(
                u.revision_id,
                Offered {
                    update: u.clone(),
                    action,
                    deployment: None,
                },
            );
        }
        set.unknown.sort();
        set.unknown.dedup();
        set
    }

    /// Change what an approved update (by ID) is offered for: `Uninstall` to roll it back, or
    /// `Evaluate` when it can't be removed (the client then only checks it).
    pub fn set_action(&mut self, update_id: &str, action: Action) {
        if let Some(rev) = self.by_uid.get(&update_id.to_lowercase()) {
            if let Some(o) = self.by_rev.get_mut(rev) {
                if matches!(o.action, Action::Install | Action::Uninstall) {
                    o.action = action;
                }
            }
        }
    }

    /// Revision of an update in the set, by ID.
    pub fn revision_of(&self, update_id: &str) -> Option<u64> {
        self.by_uid.get(&update_id.to_lowercase()).copied()
    }

    /// Set how an approved update (by ID) is offered.
    pub fn set_deployment(&mut self, update_id: &str, d: Deployment) {
        if let Some(rev) = self.by_uid.get(&update_id.to_lowercase()) {
            if let Some(o) = self.by_rev.get_mut(rev) {
                if o.action == Action::Install {
                    o.deployment = Some(d);
                }
            }
        }
    }

    /// What to send in this `SyncUpdates` round: revisions the client doesn't hold yet whose
    /// prerequisites it reports installed.
    pub fn next_round(&self, installed: &BTreeSet<u64>, cached: &BTreeSet<u64>) -> Vec<&Offered> {
        self.by_rev
            .iter()
            .filter(|(rev, _)| !installed.contains(rev) && !cached.contains(rev))
            .filter(|(_, o)| {
                o.update.prerequisites.iter().all(|p| {
                    self.by_uid
                        .get(&p.to_lowercase())
                        .is_some_and(|r| installed.contains(r))
                })
            })
            .map(|(_, o)| o)
            .collect()
    }

    /// The requested revisions that are in the set, plus the children of requested bundles.
    pub fn with_children(&self, requested: &BTreeSet<u64>) -> BTreeSet<u64> {
        let mut out: BTreeSet<u64> = requested
            .iter()
            .copied()
            .filter(|r| self.by_rev.contains_key(r))
            .collect();
        for (rev, o) in &self.by_rev {
            if o.update.bundled_by.iter().any(|b| requested.contains(b)) {
                out.insert(*rev);
            }
        }
        out
    }
}

/// A parsed SOAP request: the body's first element and every element's text by local name.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    /// (path of local names from the body element down, text)
    texts: Vec<(Vec<String>, String)>,
}

impl Request {
    pub fn parse(body: &[u8]) -> Option<Request> {
        let mut r = Reader::from_reader(body);
        r.config_mut().trim_text(true);
        let mut buf = vec![];
        let mut stack: Vec<String> = vec![];
        let mut in_body: Option<usize> = None;
        let mut req = Request::default();
        loop {
            match r.read_event_into(&mut buf).ok()? {
                Event::Start(e) => {
                    let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                    stack.push(name.clone());
                    match in_body {
                        None if name == "Body" => in_body = Some(stack.len()),
                        Some(depth) if stack.len() == depth + 1 && req.method.is_empty() => {
                            req.method = name
                        }
                        _ => {}
                    }
                }
                Event::Empty(e) => {
                    if in_body == Some(stack.len()) && req.method.is_empty() {
                        req.method = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                    }
                }
                Event::End(_) => {
                    if in_body == Some(stack.len()) {
                        in_body = None;
                    }
                    stack.pop();
                }
                Event::Text(t) => {
                    if let (Some(depth), Ok(text)) = (in_body, t.decode()) {
                        let path = stack[depth..].to_vec();
                        let text = quick_xml::escape::unescape(&text)
                            .map(|c| c.into_owned())
                            .unwrap_or_else(|_| text.into_owned());
                        req.texts.push((path, text));
                    }
                }
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }
        (!req.method.is_empty()).then_some(req)
    }

    /// Text of the first element with this local name.
    pub fn text(&self, tag: &str) -> Option<&str> {
        self.texts
            .iter()
            .find(|(p, _)| p.last().is_some_and(|l| l == tag))
            .map(|(_, t)| t.as_str())
    }

    /// Every text inside an element with this local name.
    pub fn texts_within(&self, parent: &str) -> Vec<&str> {
        self.texts
            .iter()
            .filter(|(p, _)| p[..p.len().saturating_sub(1)].iter().any(|n| n == parent))
            .map(|(_, t)| t.as_str())
            .collect()
    }

    /// The `<int>` values inside an element with this local name.
    pub fn ints_within(&self, parent: &str) -> BTreeSet<u64> {
        self.texts
            .iter()
            .filter(|(p, _)| {
                p.last().is_some_and(|l| l == "int") && p[..p.len() - 1].iter().any(|n| n == parent)
            })
            .filter_map(|(_, t)| t.parse().ok())
            .collect()
    }

    /// Whether any element with this local name has content (e.g. the driver round's `SystemSpec`).
    pub fn has(&self, tag: &str) -> bool {
        self.texts.iter().any(|(p, _)| p.iter().any(|n| n == tag))
    }
}

/// Whether Windows Update can remove an update: the extended metadata of the update or one of
/// its bundled children has an `UninstallationBehavior`.
pub fn removable<'a>(extended: impl IntoIterator<Item = &'a [u8]>) -> bool {
    extended.into_iter().any(|x| {
        x.windows(b"<UninstallationBehavior".len())
            .any(|w| w == b"<UninstallationBehavior")
    })
}

/// XML text escaping for element content.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// A metadata fragment as text for an `<Xml>` element: UTF-8, byte order mark dropped, escaped.
pub fn fragment_text(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    escape(s.trim_start_matches('\u{feff}'))
}

pub fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
         xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\"><soap:Body>{body}</soap:Body></soap:Envelope>"
    )
}

/// A SOAP fault, for requests the server can't or won't answer.
pub fn fault(code: &str, message: &str) -> String {
    envelope(&format!(
        "<soap:Fault><faultcode>soap:{}</faultcode><faultstring>{}</faultstring></soap:Fault>",
        escape(code),
        escape(message)
    ))
}

/// Time as the protocol writes it.
pub fn time(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn get_config(last_change: &str) -> String {
    let props = [
        ("MaxExtendedUpdatesPerRequest", "50"),
        ("PackageServerShaHashSupport", "yes"),
        ("IsInventoryRequired", "0"),
        ("ClientReportingLevel", "2"),
        ("ProtocolVersion", "1.20"),
    ];
    let p: String = props
        .iter()
        .map(|(k, v)| {
            format!(
                "<ConfigurationProperty><Name>{k}</Name><Value>{v}</Value></ConfigurationProperty>"
            )
        })
        .collect();
    let events: String = (1..400).map(|i| format!("<int>{i}</int>")).collect();
    envelope(&format!(
        "<GetConfigResponse xmlns=\"{CLIENT_NS}\"><GetConfigResult>\
         <LastChange>{last_change}</LastChange><IsRegistrationRequired>true</IsRegistrationRequired>\
         <AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID>\
         <ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl><Parameter /></AuthPlugInInfo></AuthInfo>\
         <AllowedEventIds>{events}</AllowedEventIds><Properties>{p}</Properties>\
         </GetConfigResult></GetConfigResponse>"
    ))
}

pub fn authorization_cookie(data_b64: &str) -> String {
    envelope(&format!(
        "<GetAuthorizationCookieResponse xmlns=\"{AUTH_NS}\"><GetAuthorizationCookieResult>\
         <PlugInId>SimpleTargeting</PlugInId><CookieData>{}</CookieData>\
         </GetAuthorizationCookieResult></GetAuthorizationCookieResponse>",
        escape(data_b64)
    ))
}

/// The inside of a `Cookie`: expiry and the server's opaque data.
pub fn cookie(expiration: &str, data_b64: &str) -> String {
    format!(
        "<Expiration>{}</Expiration><EncryptedData>{}</EncryptedData>",
        escape(expiration),
        escape(data_b64)
    )
}

pub fn get_cookie(cookie_xml: &str) -> String {
    envelope(&format!(
        "<GetCookieResponse xmlns=\"{CLIENT_NS}\"><GetCookieResult>{cookie_xml}</GetCookieResult></GetCookieResponse>"
    ))
}

pub fn register_computer() -> String {
    envelope(&format!(
        "<RegisterComputerResponse xmlns=\"{CLIENT_NS}\" />"
    ))
}

/// One `UpdateInfo` of a `SyncUpdates` answer. Required approved updates are selected and
/// downloaded automatically (AutoSelect and AutoDownload 1); optional ones only offered (0), as
/// WSUS does. Categories, detectoids and bundled children are never selected themselves.
pub fn update_info(o: &Offered, core: &[u8], last_change: &str) -> String {
    let rev = o.update.revision_id;
    let auto = match (&o.action, &o.deployment) {
        (Action::Install, Some(d)) if d.optional => 0,
        (Action::Install, _) | (Action::Uninstall, _) => 1,
        _ => 0,
    };
    let deadline = o
        .deployment
        .as_ref()
        .and_then(|d| d.deadline.as_deref())
        .map(|d| format!("<Deadline>{}</Deadline>", escape(d)))
        .unwrap_or_default();
    format!(
        "<UpdateInfo><ID>{rev}</ID><Deployment><ID>{}</ID><Action>{}</Action>\
         <IsAssigned>true</IsAssigned><LastChangeTime>{}</LastChangeTime><AutoSelect>{auto}</AutoSelect>\
         <AutoDownload>{auto}</AutoDownload><SupersedenceBehavior>0</SupersedenceBehavior>{deadline}</Deployment>\
         <IsLeaf>{}</IsLeaf><Xml>{}</Xml></UpdateInfo>",
        deployment_id(rev),
        o.action.as_str(),
        escape(&last_change[..last_change.len().min(10)]),
        o.update.is_leaf,
        fragment_text(core)
    )
}

/// A stable deployment id per revision (the client only needs it to be unique and repeatable).
fn deployment_id(rev: u64) -> u64 {
    100_000 + rev % 1_000_000_000
}

pub fn sync_updates(update_infos: &[String], new_cookie_xml: &str) -> String {
    let new = if update_infos.is_empty() {
        "<NewUpdates />".to_string()
    } else {
        format!("<NewUpdates>{}</NewUpdates>", update_infos.concat())
    };
    envelope(&format!(
        "<SyncUpdatesResponse xmlns=\"{CLIENT_NS}\"><SyncUpdatesResult>{new}\
         <Truncated>false</Truncated><NewCookie>{new_cookie_xml}</NewCookie>\
         <DriverSyncNotNeeded>true</DriverSyncNotNeeded></SyncUpdatesResult></SyncUpdatesResponse>"
    ))
}

/// `GetExtendedUpdateInfo` answer: `(revision, fragment)` pairs and `(SHA-1 digest, URL)` file
/// locations.
pub fn extended_update_info(fragments: &[(u64, Vec<u8>)], files: &[(String, String)]) -> String {
    let ups: String = fragments
        .iter()
        .map(|(r, x)| {
            format!(
                "<Update><ID>{r}</ID><Xml>{}</Xml></Update>",
                fragment_text(x)
            )
        })
        .collect();
    let locs: String = files
        .iter()
        .map(|(d, u)| {
            format!(
                "<FileLocation><FileDigest>{}</FileDigest><Url>{}</Url></FileLocation>",
                escape(d),
                escape(u)
            )
        })
        .collect();
    envelope(&format!(
        "<GetExtendedUpdateInfoResponse xmlns=\"{CLIENT_NS}\"><GetExtendedUpdateInfoResult>\
         <Updates>{ups}</Updates><FileLocations>{locs}</FileLocations>\
         </GetExtendedUpdateInfoResult></GetExtendedUpdateInfoResponse>"
    ))
}

pub fn report_event_batch() -> String {
    envelope(&format!(
        "<ReportEventBatchResponse xmlns=\"{REPORTING_NS}\"><ReportEventBatchResult>true</ReportEventBatchResult></ReportEventBatchResponse>"
    ))
}

/// One event from `ReportEventBatch`, the fields the MDM keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedEvent {
    pub event_id: u32,
    pub update_id: Option<String>,
    pub hresult: i64,
    pub time: Option<String>,
}

/// The events of a `ReportEventBatch` request, from its raw XML.
pub fn reported_events(body: &[u8]) -> Vec<ReportedEvent> {
    let mut r = Reader::from_reader(body);
    r.config_mut().trim_text(true);
    let mut buf = vec![];
    let mut stack: Vec<String> = vec![];
    let mut out = vec![];
    let mut cur: Option<ReportedEvent> = None;
    loop {
        match r.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "ReportingEvent" {
                    cur = Some(ReportedEvent {
                        event_id: 0,
                        update_id: None,
                        hresult: 0,
                        time: None,
                    });
                }
                stack.push(name);
            }
            Ok(Event::End(_)) => {
                if stack.pop().as_deref() == Some("ReportingEvent") {
                    out.extend(cur.take());
                }
            }
            Ok(Event::Text(t)) => {
                let (Some(ev), Some(name), Ok(text)) = (cur.as_mut(), stack.last(), t.decode())
                else {
                    buf.clear();
                    continue;
                };
                let parent = stack.len().checked_sub(2).and_then(|i| stack.get(i));
                match name.as_str() {
                    "EventID" => ev.event_id = text.parse().unwrap_or(0),
                    "Win32HResult" => ev.hresult = text.parse().unwrap_or(0),
                    "TimeAtTarget" => ev.time = Some(text.into_owned()),
                    "UpdateID"
                        if parent.is_some_and(|p| p == "UpdateID")
                            && text != "00000000-0000-0000-0000-000000000000" =>
                    {
                        ev.update_id = Some(text.to_lowercase());
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upd(uid: &str, rev: u64, prereq: &[&str], bundled_by: &[u64], leaf: bool) -> Update {
        Update {
            update_id: uid.into(),
            revision_number: 100,
            revision_id: rev,
            is_leaf: leaf,
            prerequisites: prereq.iter().map(|s| s.to_string()).collect(),
            bundled_by: bundled_by.to_vec(),
            ..Default::default()
        }
    }

    /// The chain the Windows 11 client walked for KB5127690 in the spike.
    fn pkg() -> Package {
        Package {
            updates: vec![
                upd("SECURITY-CLASS", 5, &[], &[], false),
                upd("windows", 16, &["microsoft"], &[], false),
                upd("rs3-detectoid", 171, &[], &[], false),
                upd(
                    "bundle",
                    432,
                    &["windows11", "security-class", "netfx", "rs3-detectoid"],
                    &[],
                    false,
                ),
                upd("netfx", 532, &["microsoft"], &[], false),
                upd(
                    "child",
                    687,
                    &["windows11", "security-class", "netfx", "rs3-detectoid"],
                    &[432],
                    true,
                ),
                upd("microsoft", 256244, &[], &[], false),
                upd("windows11", 35588465, &["windows"], &[], false),
                upd("unrelated", 9, &[], &[], true),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn rounds_follow_the_prerequisite_chain() {
        let set = OfferSet::build(&pkg(), &["BUNDLE".into()]);
        assert_eq!(set.by_rev.len(), 8, "everything but the unrelated update");
        assert!(set.unknown.is_empty());
        assert_eq!(set.by_rev[&432].action, Action::Install);
        assert_eq!(set.by_rev[&687].action, Action::Bundle);
        assert_eq!(set.by_rev[&5].action, Action::Evaluate);
        let revs = |v: Vec<&Offered>| v.iter().map(|o| o.update.revision_id).collect::<Vec<_>>();
        let mut installed = BTreeSet::new();
        let none = BTreeSet::new();
        assert_eq!(
            revs(set.next_round(&installed, &none)),
            vec![5, 171, 256244]
        );
        installed.extend([5, 171, 256244]);
        assert_eq!(revs(set.next_round(&installed, &none)), vec![16, 532]);
        installed.extend([16, 532]);
        assert_eq!(revs(set.next_round(&installed, &none)), vec![35588465]);
        installed.insert(35588465);
        assert_eq!(revs(set.next_round(&installed, &none)), vec![432, 687]);
        let cached: BTreeSet<u64> = [432, 687].into();
        assert!(set.next_round(&installed, &cached).is_empty());
        assert_eq!(set.with_children(&[432].into()), BTreeSet::from([432, 687]));
        assert_eq!(
            set.with_children(&[9].into()),
            BTreeSet::new(),
            "only offered revisions"
        );
    }

    #[test]
    fn unknown_approvals_and_prerequisites_are_listed() {
        let mut p = pkg();
        p.updates.push(upd("orphan", 77, &["missing"], &[], true));
        let set = OfferSet::build(&p, &["orphan".into(), "nope".into()]);
        assert_eq!(set.unknown, vec!["missing".to_string(), "nope".to_string()]);
        assert!(set
            .next_round(&BTreeSet::new(), &BTreeSet::new())
            .is_empty());
    }

    #[test]
    fn newest_revision_wins() {
        let mut p = pkg();
        let mut newer = upd("netfx", 900, &["microsoft"], &[], false);
        newer.revision_number = 200;
        p.updates.push(newer);
        let set = OfferSet::build(&p, &["bundle".into()]);
        assert!(set.by_rev.contains_key(&900) && !set.by_rev.contains_key(&532));
    }

    #[test]
    fn parses_recorded_requests() {
        let sync = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"><cookie><Expiration>2026-12-04T04:17:19Z</Expiration><EncryptedData>YWJj</EncryptedData></cookie><parameters><ExpressQuery>false</ExpressQuery><InstalledNonLeafUpdateIDs><int>5</int><int>171</int></InstalledNonLeafUpdateIDs><OtherCachedUpdateIDs><int>687</int></OtherCachedUpdateIDs><SkipSoftwareSync>false</SkipSoftwareSync></parameters></SyncUpdates></s:Body></s:Envelope>"#;
        let r = Request::parse(sync).unwrap();
        assert_eq!(r.method, "SyncUpdates");
        assert_eq!(
            r.ints_within("InstalledNonLeafUpdateIDs"),
            BTreeSet::from([5, 171])
        );
        assert_eq!(r.ints_within("OtherCachedUpdateIDs"), BTreeSet::from([687]));
        assert_eq!(r.text("EncryptedData"), Some("YWJj"));
        assert!(!r.has("SystemSpec"));
        let auth = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetAuthorizationCookie xmlns="http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService"><clientId>6588c257-5064-42f2-a52b-028c39aad58a</clientId><dnsName>mdm-win11</dnsName></GetAuthorizationCookie></s:Body></s:Envelope>"#;
        let r = Request::parse(auth).unwrap();
        assert_eq!(r.method, "GetAuthorizationCookie");
        assert_eq!(
            r.text("clientId"),
            Some("6588c257-5064-42f2-a52b-028c39aad58a")
        );
        let empty = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetConfig xmlns="x"><protocolVersion>2.90</protocolVersion></GetConfig></s:Body></s:Envelope>"#;
        assert_eq!(
            Request::parse(empty).unwrap().text("protocolVersion"),
            Some("2.90")
        );
        assert!(Request::parse(b"not xml at all").is_none());
    }

    #[test]
    fn parses_reported_events() {
        let body = br#"<s:Envelope xmlns:s="x"><s:Body><ReportEventBatch xmlns="y"><eventBatch><ReportingEvent><BasicData><TargetID><Sid>abc</Sid></TargetID><TimeAtTarget>2026-11-29T04:26:57.177Z</TimeAtTarget><EventID>183</EventID><UpdateID><UpdateID>70AC95C1-9E68-467D-9F66-16B186DFB8B2</UpdateID><RevisionNumber>100</RevisionNumber></UpdateID><Win32HResult>0</Win32HResult></BasicData></ReportingEvent><ReportingEvent><BasicData><EventID>147</EventID><UpdateID><UpdateID>00000000-0000-0000-0000-000000000000</UpdateID></UpdateID><Win32HResult>-2145124333</Win32HResult></BasicData></ReportingEvent></eventBatch></ReportEventBatch></s:Body></s:Envelope>"#;
        let ev = reported_events(body);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].event_id, 183);
        assert_eq!(
            ev[0].update_id.as_deref(),
            Some("70ac95c1-9e68-467d-9f66-16b186dfb8b2")
        );
        assert_eq!(ev[1].update_id, None);
        assert_eq!(ev[1].hresult, -2145124333);
    }

    #[test]
    fn fragments_are_escaped_without_bom() {
        assert_eq!(
            fragment_text("\u{feff}<a x=\"1\">&</a>".as_bytes()),
            "&lt;a x=&quot;1&quot;&gt;&amp;&lt;/a&gt;"
        );
        let mut o = Offered {
            update: upd("u", 7, &[], &[], true),
            action: Action::Install,
            deployment: None,
        };
        let x = update_info(&o, b"<UpdateIdentity/>", "2026-11-01T00:00:00Z");
        assert!(x.contains("<ID>7</ID>") && x.contains("<Action>Install</Action>"));
        assert!(x.contains("<LastChangeTime>2026-11-01</LastChangeTime>"));
        assert!(x.contains("<IsLeaf>true</IsLeaf><Xml>&lt;UpdateIdentity/&gt;</Xml>"));
        assert!(x.contains("<AutoSelect>1</AutoSelect><AutoDownload>1</AutoDownload>"));
        assert!(!x.contains("Deadline"));
        o.deployment = Some(Deployment {
            optional: true,
            deadline: Some("2026-12-31T00:00:00Z".into()),
        });
        let x = update_info(&o, b"<UpdateIdentity/>", "2026-11-01T00:00:00Z");
        assert!(x.contains("<AutoSelect>0</AutoSelect><AutoDownload>0</AutoDownload>"));
        assert!(x.contains("<Deadline>2026-12-31T00:00:00Z</Deadline></Deployment>"));
    }
}
