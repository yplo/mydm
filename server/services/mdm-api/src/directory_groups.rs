// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The daily check of device users' groups at Microsoft Entra ID (docs/design/user-groups.md, "The
//! daily check at the directory"; setting `identity.groups_check_daily`, off by default), and
//! `/api/v1/directory-groups/check`: how the last round went, and Check now. It asks Microsoft
//! Graph through the identity provider's own app registration (`oidc.rs`), one person after the
//! other. Security path: the answers decide which policies people's devices get, so only a clear
//! answer changes anything; an error, a refusal or half a list leaves everybody's groups alone.
//! Console accounts aren't checked: their role is worked out at each sign-in.

use crate::oidc::{self, GraphError};
use crate::user_groups::unscoped;
use crate::{rbac, AppState};
use axum::{extract::State, http::StatusCode, Json};
use chrono::Utc;
use mdm_db::directory_check::{self as db, Check};
use mdm_db::{audit, oidc::Provider};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::json;
use std::time::{Duration, Instant};
use uuid::Uuid;

const ACTOR: &str = "system:directory";
/// How often each server looks whether a round is due.
const TICK: Duration = Duration::from_secs(60);
/// People read from the database at a time.
const PAGE: i64 = 200;
/// Between two people, so thousands of them never crowd out the organization's other uses of
/// Graph: at most ten a second.
const PAUSE: Duration = Duration::from_millis(100);
/// How often progress is written and the lease (15 minutes) renewed.
const RENEW: Duration = Duration::from_secs(20);
/// The longest wait Graph may ask for before the round stops and goes on an hour later.
const LONGEST_WAIT: u64 = 300;
/// Attempts for one person while Graph is busy.
const TRIES: u32 = 4;
/// People in a row without a clear answer after which the round stops.
const FAILURES_IN_A_ROW: u32 = 5;
/// People named in the audit entry of a round.
const NAMED: usize = 200;

// ---- problems ----------------------------------------------------------------------

/// Why no round can run, or why one stopped, in words for the admin.
pub fn problem_text(code: &str) -> &'static str {
    match code {
        "not_entra" => "The check needs single sign-on through OpenID Connect with Microsoft Entra ID, with people identified by Entra tenant and object ID.",
        "tenant" => "MyDM can't tell which Entra tenant to ask: set the Graph tenant ID to the tenant of the issuer address.",
        "no_secret" => "The app registration has no client secret or certificate in MyDM, so MyDM can't ask Microsoft Graph.",
        "token" => "Microsoft Entra ID gave MyDM no access token. The client secret or certificate may be wrong or have expired, or the address can't be reached.",
        "permission" => "Microsoft Graph refused: give the app registration the application permissions GroupMember.Read.All and User.Read.All, and grant admin consent.",
        "busy" => "Microsoft Graph asked MyDM to come back later. The check goes on by itself.",
        "unreachable" => "Microsoft Graph gave no usable answer. Nobody's groups were changed because of that; the check goes on by itself.",
        "many_missing" => "The directory doesn't know an unusually large part of the people, so MyDM left their groups alone. If they really are gone, disable or delete them under Device users.",
        "off" => "The daily check was turned off while it ran.",
        _ => "The check stopped because of an error on the MyDM server; its log says more.",
    }
}

/// The tenant whose people can be asked about, or the problem in the way.
fn ready(p: Option<&Provider>) -> Result<String, &'static str> {
    let p = p
        .filter(|p| p.kind == "oidc" && p.subject_mode == "entra_oid")
        .ok_or("not_entra")?;
    // `https://login.microsoftonline.com/<tenant>/v2.0`, also in the national clouds.
    let issuer = reqwest::Url::parse(&p.issuer)
        .ok()
        .and_then(|u| {
            u.path_segments()
                .and_then(|mut s| s.next().map(String::from))
        })
        .filter(|s| db::is_object_id(s));
    let tenant = match (issuer, p.graph_tenant_id.as_deref().map(str::trim)) {
        (Some(i), Some(g)) if !i.eq_ignore_ascii_case(g) => return Err("tenant"),
        (Some(i), _) => i,
        (None, Some(g)) if oidc::is_oid(g) => g.to_string(),
        _ => return Err("tenant"),
    };
    if !oidc::can_ask_graph(p) {
        return Err("no_secret");
    }
    Ok(tenant.to_ascii_lowercase())
}

/// Whether so many people unknown to the directory lose groups at once that it is more likely a
/// fault than people leaving: nobody at all was found, or it is more than five and a fifth of all.
fn too_many_missing(losing: usize, missing: i64, people: i64) -> bool {
    losing > 0 && (missing >= people || (losing > 5 && losing as i64 * 5 > people))
}

// ---- the round ---------------------------------------------------------------------

/// Why the round stopped before everybody was asked.
struct Stop {
    problem: &'static str,
    detail: String,
}

fn stop(problem: &'static str, detail: impl ToString) -> Stop {
    Stop {
        problem,
        detail: detail.to_string().chars().take(500).collect(),
    }
}

/// A clear answer, or none.
enum Answer {
    Groups(Vec<String>, Option<&'static str>),
    NotFound,
    Unclear(String),
}

struct Round<'a> {
    st: &'a AppState,
    p: &'a Provider,
    lease: Uuid,
    client: reqwest::Client,
    token: String,
    c: Check,
    renewed: Instant,
    /// People whose groups changed in this server's part of the round.
    changed: Vec<Uuid>,
}

async fn enabled(st: &AppState) -> ApiResult<bool> {
    Ok(st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .bool(db::SETTING))
}

impl Round<'_> {
    /// Show how far the round is and keep it; stops when the check was turned off or another
    /// server took over.
    async fn renew(&mut self, now: bool) -> ApiResult<Option<Stop>> {
        if !now && self.renewed.elapsed() < RENEW {
            return Ok(None);
        }
        if !db::renew(&self.st.pool, self.st.tenant_id, self.lease, &self.c).await? {
            return Ok(Some(stop("error", "another server took the round over")));
        }
        self.renewed = Instant::now();
        if !enabled(self.st).await? {
            return Ok(Some(stop("off", "")));
        }
        Ok(None)
    }

    /// Ask about one person, waiting where Graph says so and with a new token where the old one
    /// ran out. `Ok(Err(_))` stops the round.
    async fn ask(&mut self, oid: &str) -> ApiResult<Result<Answer, Stop>> {
        let p = self.p;
        let base = &p.graph_base_url;
        let (mut tries, mut new_token) = (0, false);
        let groups = loop {
            match oidc::graph_member_groups(&self.client, base, &self.token, oid).await {
                Ok((groups, true)) => break groups,
                Ok((_, false)) => {
                    return Ok(Ok(Answer::Unclear(
                        "Graph listed more groups than MyDM reads".into(),
                    )))
                }
                Err(GraphError::NotFound) => return Ok(Ok(Answer::NotFound)),
                Err(e @ GraphError::Denied(_)) => return Ok(Err(stop("permission", e))),
                Err(GraphError::Unauthorized) if !new_token => {
                    new_token = true;
                    match oidc::graph_access(self.st, self.p).await {
                        Ok(t) => self.token = t,
                        Err(e) => return Ok(Err(stop("token", e))),
                    }
                }
                Err(e @ GraphError::Unauthorized) => return Ok(Err(stop("token", e))),
                Err(GraphError::Busy(after)) => {
                    tries += 1;
                    let wait = after.unwrap_or(5 << tries);
                    if tries >= TRIES || wait > LONGEST_WAIT {
                        return Ok(Err(stop("busy", format!("asked to wait {wait} seconds"))));
                    }
                    if let Some(s) = self.renew(true).await? {
                        return Ok(Err(s));
                    }
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                }
                Err(GraphError::Failed(m)) => return Ok(Ok(Answer::Unclear(m))),
            }
        };
        // Only shown to the admin, so whatever goes wrong here doesn't matter to the groups.
        let mut state = None;
        if self.c.accounts_readable {
            match oidc::graph_account_enabled(&self.client, base, &self.token, oid).await {
                Ok(Some(true)) => state = Some("active"),
                Ok(Some(false)) => state = Some("disabled"),
                Err(GraphError::Denied(_)) => self.c.accounts_readable = false,
                _ => {}
            }
        }
        Ok(Ok(Answer::Groups(groups, state)))
    }

    fn note(&mut self, user: Uuid, stored: &db::Stored) {
        if stored.groups_changed {
            self.c.changed += 1;
            self.changed.push(user);
        }
        self.c.devices += stored.devices.len() as i32;
    }

    /// Everybody who is still to be asked. `None`: nobody is left.
    async fn everybody(&mut self, prefix: &str) -> ApiResult<Option<Stop>> {
        let (st, since) = (self.st, self.c.round_started_at.unwrap_or_else(Utc::now));
        let due = db::count_due(&st.pool, st.tenant_id, prefix, since).await?;
        self.c.people_total = self.c.people + due as i32;
        if due == 0 {
            return Ok(None);
        }
        match oidc::graph_access(st, self.p).await {
            Ok(t) => self.token = t,
            Err(e) => return Ok(Some(stop("token", e))),
        }
        let (mut after, mut in_a_row, mut clear) = (None, 0, false);
        let mut last_failure = String::new();
        loop {
            let page = db::due(&st.pool, st.tenant_id, prefix, since, after, PAGE).await?;
            let Some(last) = page.last() else { break };
            after = Some(last.id);
            for person in &page {
                if let Some(s) = self.renew(false).await? {
                    return Ok(Some(s));
                }
                let oid = &person.idp_subject[prefix.len()..];
                let asked = Utc::now();
                let answer = if oidc::is_oid(oid) {
                    match self.ask(oid).await? {
                        Ok(a) => a,
                        Err(s) => return Ok(Some(s)),
                    }
                } else {
                    Answer::Unclear("not an object ID".into())
                };
                match answer {
                    Answer::Groups(groups, state) => {
                        let mut tx = st.pool.begin().await?;
                        let stored = db::store_groups(
                            &mut tx,
                            st.tenant_id,
                            person.id,
                            &groups,
                            asked,
                            state,
                        )
                        .await?;
                        tx.commit().await?;
                        self.note(person.id, &stored);
                        self.c.people += 1;
                        self.c.disabled += i32::from(state == Some("disabled"));
                        (in_a_row, clear) = (0, true);
                    }
                    Answer::NotFound => {
                        db::mark_missing(&st.pool, st.tenant_id, person.id, asked).await?;
                        self.c.people += 1;
                        (in_a_row, clear) = (0, true);
                    }
                    Answer::Unclear(m) => {
                        self.c.failed += 1;
                        in_a_row += 1;
                        last_failure = m;
                        if in_a_row >= FAILURES_IN_A_ROW {
                            return Ok(Some(stop("unreachable", last_failure)));
                        }
                    }
                }
                tokio::time::sleep(PAUSE).await;
            }
        }
        if !clear {
            return Ok(Some(stop("unreachable", last_failure)));
        }
        Ok(None)
    }

    /// Take the groups from the people the directory doesn't know, unless there are too many.
    async fn unknown_people(&mut self, prefix: &str) -> ApiResult<Option<Stop>> {
        let st = self.st;
        let (missing, losing) = db::missing(&st.pool, st.tenant_id, prefix).await?;
        self.c.missing = missing as i32;
        if too_many_missing(losing.len(), missing, self.c.people.into()) {
            let detail = format!("{missing} of {} people", self.c.people);
            return Ok(Some(stop("many_missing", detail)));
        }
        for user in losing {
            if let Some(s) = self.renew(false).await? {
                return Ok(Some(s));
            }
            let mut tx = st.pool.begin().await?;
            let stored = db::clear_missing(&mut tx, st.tenant_id, user).await?;
            tx.commit().await?;
            self.note(user, &stored);
        }
        Ok(None)
    }

    async fn walk(&mut self, prefix: &str) -> ApiResult<Option<Stop>> {
        if let Some(s) = self.everybody(prefix).await? {
            return Ok(Some(s));
        }
        self.unknown_people(prefix).await
    }
}

/// Carry out a claimed round and write down how it ended: one audit entry for the round, not one
/// per person.
async fn run(st: &AppState, p: &Provider, tenant: &str, lease: Uuid, c: Check) -> ApiResult<()> {
    let before = c.problem.clone();
    let mut r = Round {
        st,
        p,
        lease,
        client: oidc::http(),
        token: String::new(),
        c,
        renewed: Instant::now(),
        changed: Vec::new(),
    };
    let ended = match r.walk(&format!("oid:{tenant}:")).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = ?e, "directory group check");
            Some(stop("error", ""))
        }
    };
    // Everybody was asked, only people unknown to the directory were left alone.
    let stopped = ended.as_ref().is_some_and(|s| s.problem != "many_missing");
    let problem = ended.as_ref().map(|s| (s.problem, s.detail.as_str()));
    let mut tx = st.pool.begin().await?;
    if !db::finish(&mut tx, st.tenant_id, lease, &r.c, problem, stopped).await? {
        return Ok(());
    }
    // A round that can't go on tries again every hour: say so once, not every hour.
    let news = before.as_deref() != problem.map(|p| p.0);
    if !stopped || !r.changed.is_empty() || news {
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "identity.groups_check",
            "identity_provider",
            json!({"completed": !stopped, "started_by": r.c.started_by, "problem": problem.map(|p| p.0),
                "detail": problem.map(|p| p.1), "people": r.c.people, "groups_changed": r.c.changed,
                "not_in_directory": r.c.missing, "disabled_in_directory": r.c.disabled,
                "no_answer": r.c.failed, "devices_told": r.c.devices,
                "changed_people": r.changed.iter().take(NAMED).collect::<Vec<_>>()}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Run a round when the check is on and one is due. Returns whether this server ran one.
pub async fn run_if_due(st: &AppState) -> ApiResult<bool> {
    if !enabled(st).await? {
        return Ok(false);
    }
    let p = mdm_db::oidc::get(&st.pool, st.tenant_id).await?;
    let Ok(tenant) = ready(p.as_ref()) else {
        return Ok(false); // the console says why
    };
    // Nothing is due most of the time: look before writing.
    let due = db::get(&st.pool, st.tenant_id)
        .await?
        .is_none_or(|c| !c.running && c.next_at <= Utc::now());
    let (true, Some(p)) = (due, p) else {
        return Ok(false);
    };
    let lease = Uuid::now_v7();
    let mut tx = st.pool.begin().await?;
    let claimed = db::claim(&mut tx, st.tenant_id, lease, ACTOR, false).await?;
    tx.commit().await?;
    let Some(c) = claimed else {
        return Ok(false);
    };
    run(st, &p, &tenant, lease, c).await?;
    Ok(true)
}

/// The daily check, looked at once a minute.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(TICK);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if let Err(e) = run_if_due(&st).await {
                tracing::warn!(error = ?e, "directory group check failed");
            }
        }
    });
}

// ---- routes ------------------------------------------------------------------------

/// The daily check as the console shows it.
#[derive(Serialize)]
pub struct DirectoryCheck {
    /// The setting `identity.groups_check_daily`.
    enabled: bool,
    /// What the check lacks to run at all: `not_entra`, `tenant` or `no_secret`.
    unavailable: Option<&'static str>,
    /// What is in the way, or why the last round stopped, in words.
    message: Option<&'static str>,
    /// The running, unfinished or last round; null before the first.
    check: Option<Check>,
}

async fn current(st: &AppState) -> ApiResult<DirectoryCheck> {
    let p = mdm_db::oidc::get(&st.pool, st.tenant_id).await?;
    let unavailable = ready(p.as_ref()).err();
    let check = db::get(&st.pool, st.tenant_id).await?;
    let problem = check.as_ref().and_then(|c| c.problem.as_deref());
    Ok(DirectoryCheck {
        enabled: enabled(st).await?,
        message: unavailable.or(problem).map(problem_text),
        unavailable,
        check,
    })
}

/// `GET /api/v1/directory-groups/check`: whether people's groups are checked at the directory
/// every day, how the last round went and when the next one starts.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<DirectoryCheck>> {
    unscoped()?;
    Ok(Json(current(&st).await?))
}

/// `POST /api/v1/directory-groups/check`: check everybody now (202). Refused while the daily check
/// is off, can't run, or runs already.
pub async fn start(State(st): State<AppState>) -> ApiResult<(StatusCode, Json<DirectoryCheck>)> {
    unscoped()?;
    if !enabled(&st).await? {
        return Err(ApiError::Conflict(
            "the daily check of groups is turned off; an Owner can turn it on in the settings"
                .into(),
        ));
    }
    let p = mdm_db::oidc::get(&st.pool, st.tenant_id).await?;
    let tenant = ready(p.as_ref()).map_err(|c| ApiError::Conflict(problem_text(c).into()))?;
    let p = p.ok_or(ApiError::NotFound)?;
    let (actor, lease) = (rbac::actor(), Uuid::now_v7());
    let mut tx = st.pool.begin().await?;
    let c = db::claim(&mut tx, st.tenant_id, lease, &actor, true)
        .await?
        .ok_or_else(|| ApiError::Conflict("a check is running already".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "identity.groups_check_start",
        "identity_provider",
        json!({}),
    )
    .await?;
    tx.commit().await?;
    let answer = current(&st).await?;
    tokio::spawn(async move {
        if let Err(e) = run(&st, &p, &tenant, lease, c).await {
            tracing::warn!(error = ?e, "directory group check failed");
        }
    });
    Ok((StatusCode::ACCEPTED, Json(answer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    fn provider(issuer: &str, graph_tenant: Option<&str>) -> Provider {
        Provider {
            tenant_id: Uuid::nil(),
            issuer: issuer.into(),
            client_id: "app".into(),
            client_secret_enc: Some("sealed".into()),
            redirect_uri: String::new(),
            groups_claim: "groups".into(),
            role_mappings: json!([]),
            updated_by: String::new(),
            updated_at: Utc::now(),
            kind: "oidc".into(),
            subject_mode: "entra_oid".into(),
            roles_claim: "roles".into(),
            graph_tenant_id: graph_tenant.map(Into::into),
            graph_base_url: oidc::DEFAULT_GRAPH_URL.into(),
            client_auth: "client_secret".into(),
        }
    }

    #[test]
    fn only_with_entra_and_one_tenant() {
        let entra = format!("https://login.microsoftonline.com/{T}/v2.0");
        assert_eq!(ready(None), Err("not_entra"));
        assert_eq!(ready(Some(&provider(&entra, None))), Ok(T.into()));
        assert_eq!(ready(Some(&provider(&entra, Some(T)))), Ok(T.into()));
        assert_eq!(
            ready(Some(&provider(
                &entra,
                Some("00000000-0000-0000-0000-000000000001")
            ))),
            Err("tenant")
        );
        let other = "https://idp.example";
        assert_eq!(ready(Some(&provider(other, Some(T)))), Ok(T.into()));
        assert_eq!(ready(Some(&provider(other, None))), Err("tenant"));
        for (change, problem) in [
            ("saml", "not_entra"),
            ("sub", "not_entra"),
            ("", "no_secret"),
        ] {
            let mut p = provider(&entra, None);
            match change {
                "saml" => p.kind = change.into(),
                "sub" => p.subject_mode = change.into(),
                _ => p.client_secret_enc = None,
            }
            assert_eq!(ready(Some(&p)), Err(problem));
        }
        // The client certificate stands in for the secret.
        let mut p = provider(&entra, None);
        (p.client_secret_enc, p.client_auth) = (None, "private_key_jwt".into());
        assert_eq!(ready(Some(&p)), Ok(T.into()));
    }

    #[test]
    fn many_people_gone_at_once_is_a_fault() {
        assert!(!too_many_missing(0, 40, 40), "nobody has groups to lose");
        assert!(!too_many_missing(1, 1, 3));
        assert!(!too_many_missing(5, 5, 10));
        assert!(too_many_missing(6, 6, 20));
        assert!(!too_many_missing(6, 6, 30));
        assert!(too_many_missing(1, 1, 1), "nobody at all was found");
    }
}
