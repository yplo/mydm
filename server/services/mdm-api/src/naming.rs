// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device naming rules (docs/design/device-naming-rules.md): `/api/v1/naming-rules`, and the round
//! that names devices by them once a minute. Policies carry rules as `mdm.device_naming@1`; the default
//! rule, on from the start, is for devices whose policies have none. A rule renames like
//! `POST /devices/{id}/rename`: the same checks, the same signed command, the same audit action. A
//! name an admin chose always wins.

use crate::name_template::{
    examples, short_names, Example, Facts, Filled, Template, FIELDS, PRESETS,
};
use crate::policy::issue_command;
use crate::{effective, rbac, AppState};
use axum::extract::{Path, State};
use axum::Json;
use mdm_core::device_name::{self, SetHostname};
use mdm_core::platform::Platform;
use mdm_core::policy::{CommandType, Setting};
use mdm_db::naming::{self as db, NamingDevice, NamingRule, PolicyRule};
use mdm_db::{audit, devices};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use uuid::Uuid;

const ROUND: Duration = Duration::from_secs(60);
/// How often a repeated name is tried with another suffix before the device waits.
const TRIES: usize = 500;
/// Devices listed in one preview.
const PREVIEW_ROWS: usize = 200;

#[derive(Serialize)]
pub struct NamingRules {
    items: Vec<NamingRule>,
    /// Ready-made templates, each with example names.
    presets: Vec<Suggestion>,
    /// Placeholders a template may use.
    placeholders: &'static [&'static str],
}

#[derive(Serialize)]
pub struct Suggestion {
    id: &'static str,
    name: &'static str,
    template: &'static str,
    examples: Vec<Example>,
}

#[derive(Deserialize)]
pub struct ExampleBody {
    template: String,
}

#[derive(Serialize)]
pub struct Examples {
    /// What the template would call a made-up laptop and phone.
    items: Vec<Example>,
    /// Why Windows computer names from this template can't fit.
    hostname_problem: Option<String>,
}

#[derive(Deserialize)]
pub struct RuleBody {
    /// Off: devices without a rule in their policies aren't named.
    #[serde(default = "yes")]
    enabled: bool,
    template: String,
    /// Windows, Linux and FreeBSD: change the computer's own host name too, once.
    #[serde(default)]
    change_hostname: bool,
    /// Windows, with `change_hostname`: restart when the update schedule allows it.
    #[serde(default)]
    restart: bool,
}

#[derive(Deserialize)]
pub struct PreviewBody {
    /// The rule whose devices are listed; absent: the default rule's.
    #[serde(default)]
    rule_id: Option<Uuid>,
    template: String,
    #[serde(default)]
    change_hostname: bool,
}

/// `mdm.device_naming@1` in a policy.
pub const SETTING: &str = "mdm.device_naming";
/// The default rule's template, and the setting's.
const DEFAULT_TEMPLATE: &str = PRESETS[0].template;

#[derive(Deserialize)]
struct Naming {
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "default_template")]
    template: String,
    #[serde(default)]
    change_hostname: bool,
    #[serde(default)]
    restart: bool,
}

fn yes() -> bool {
    true
}

fn default_template() -> String {
    DEFAULT_TEMPLATE.into()
}

/// Why a policy with this setting can't be published.
pub fn problem(s: &Setting) -> Option<String> {
    if s.type_name() != SETTING {
        return None;
    }
    let n: Naming = serde_json::from_value(s.value.clone()).ok()?;
    let windows = s.platforms.is_empty() || s.platforms.contains(&Platform::Windows);
    let e = Template::parse(&n.template)
        .and_then(|t| t.check_length(n.change_hostname && windows))
        .err()?;
    Some(format!("{} `{}`: {e}", s.setting_type, s.id))
}

/// What each group's policies say, read again only when a group's signed manifest changed.
async fn policy_rules(st: &AppState) -> ApiResult<Vec<PolicyRule>> {
    type Seen = HashMap<Uuid, (i64, Vec<PolicyRule>)>;
    static SEEN: LazyLock<Mutex<Seen>> = LazyLock::new(Default::default);
    let mut out = vec![];
    for (group, revision) in db::revisions(&st.pool, st.tenant_id).await? {
        let held = SEEN
            .lock()
            .unwrap()
            .get(&group)
            .filter(|(r, _)| *r == revision)
            .map(|(_, v)| v.clone());
        let rules = match held {
            Some(v) => v,
            None => {
                let v = group_rules(st, group).await?;
                SEEN.lock().unwrap().insert(group, (revision, v.clone()));
                v
            }
        };
        out.extend(rules);
    }
    Ok(out)
}

async fn group_rules(st: &AppState, group: Uuid) -> ApiResult<Vec<PolicyRule>> {
    let mut out: Vec<PolicyRule> = vec![];
    for (platform, since, m) in effective::group_setting(st, group, SETTING).await? {
        // A later major this server doesn't know counts as no rule.
        if m.setting.setting_type != format!("{SETTING}@1") {
            continue;
        }
        let Ok(n) = serde_json::from_value::<Naming>(m.setting.value) else {
            continue;
        };
        let platform = platform.as_str().to_string();
        if let Some(r) = out
            .iter_mut()
            .find(|r| r.policy_id == m.policy_id && r.setting_id == m.setting.id)
        {
            r.platforms.push(platform);
            continue;
        }
        out.push(PolicyRule {
            device_group_id: group,
            policy_id: m.policy_id,
            setting_id: m.setting.id,
            platforms: vec![platform],
            enabled: n.enabled,
            template: n.template.trim().to_string(),
            change_hostname: n.change_hostname,
            restart: n.change_hostname && n.restart,
            since,
        });
    }
    Ok(out)
}

/// The rules as they are now: the default, and what the policies say.
async fn current(st: &AppState) -> ApiResult<Vec<NamingRule>> {
    let from_policies = policy_rules(st).await?;
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx).await?;
    db::ensure_default(&mut tx, st.tenant_id, DEFAULT_TEMPLATE).await?;
    db::sync_policy_rules(&mut tx, st.tenant_id, &from_policies).await?;
    tx.commit().await?;
    Ok(db::rules(&st.pool, st.tenant_id).await?)
}

#[derive(Deserialize)]
pub struct ApplyBody {
    /// Change the host names of these computers too.
    #[serde(default)]
    change_hostname: bool,
    #[serde(default)]
    restart: bool,
}

#[derive(Serialize)]
pub struct NamePreview {
    /// The devices the rule covers, at most 200 of them.
    items: Vec<PreviewRow>,
    /// Every device the rule covers.
    total: usize,
    /// Devices that keep the name an admin chose; not in the list.
    named_by_admin: usize,
}

#[derive(Serialize)]
pub struct PreviewRow {
    device_id: Uuid,
    platform: String,
    /// The name shown now.
    current: Option<String>,
    /// The name the rule gives; absent while something is missing.
    name: Option<String>,
    /// The host name the rule gives; absent where it can't be changed or nothing usable is left.
    hostname: Option<String>,
    /// Placeholders nothing is known for yet.
    missing: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct Applied {
    /// Devices renamed now.
    renamed: usize,
}

/// Rules change what devices are called and may send commands, so they need both permissions; a
/// caller limited to device groups touches only the rules of those.
fn may_edit(group: Option<Uuid>) -> ApiResult<()> {
    if !rbac::grants("device.command") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "naming rules rename devices: this needs the permission device.command",
        });
    }
    match (rbac::scope(), group) {
        (None, _) => Ok(()),
        (Some(s), Some(g)) if s.contains(&g) => Ok(()),
        (Some(_), Some(_)) => Err(ApiError::NotFound),
        (Some(_), None) => Err(ApiError::Forbidden {
            code: "forbidden",
            message: "the default rule needs an account that isn't limited to device groups",
        }),
    }
}

/// The default naming rule and those of the policies, with the ready-made templates and the placeholders.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<NamingRules>> {
    let mut items = current(&st).await?;
    if let Some(s) = rbac::scope() {
        items.retain(|r| r.device_group_id.is_none_or(|g| s.contains(&g)));
    }
    Ok(Json(NamingRules {
        items,
        presets: PRESETS
            .iter()
            .map(|p| Suggestion {
                id: p.id,
                name: p.name,
                template: p.template,
                examples: Template::parse(p.template)
                    .map(|t| examples(&t))
                    .unwrap_or_default(),
            })
            .collect(),
        placeholders: FIELDS,
    }))
}

fn checked(template: &str, windows_host: bool) -> ApiResult<Template> {
    check_len("template", Some(template), 1024)?;
    let t = Template::parse(template).map_err(ApiError::BadRequest)?;
    t.check_length(windows_host).map_err(ApiError::BadRequest)?;
    Ok(t)
}

/// Example names of a template, for a made-up laptop and phone. Reads no device.
pub async fn example(Json(b): Json<ExampleBody>) -> ApiResult<Json<Examples>> {
    let t = checked(&b.template, false)?;
    Ok(Json(Examples {
        items: examples(&t),
        hostname_problem: t.check_length(true).err(),
    }))
}

/// Change the default rule or turn it off; policies carry the others. Devices already enrolled
/// keep their names until it is applied to them.
pub async fn save(
    State(st): State<AppState>,
    Json(b): Json<RuleBody>,
) -> ApiResult<Json<NamingRule>> {
    may_edit(None)?;
    checked(&b.template, b.change_hostname)?;
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::ensure_default(&mut tx, st.tenant_id, DEFAULT_TEMPLATE).await?;
    let id = db::save_default(
        &mut tx,
        st.tenant_id,
        &db::SaveRule {
            enabled: b.enabled,
            template: b.template.trim(),
            change_hostname: b.change_hostname,
            restart: b.change_hostname && b.restart,
            by: &actor,
        },
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "naming_rule.save",
        &format!("naming_rule:{id}"),
        json!({"enabled": b.enabled, "template": b.template.trim(),
               "change_hostname": b.change_hostname, "restart": b.change_hostname && b.restart}),
    )
    .await?;
    let rule = db::rule(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(Json(rule))
}

/// What a rule would call the devices it covers. Changes nothing.
pub async fn preview(
    State(st): State<AppState>,
    Json(b): Json<PreviewBody>,
) -> ApiResult<Json<NamePreview>> {
    let template = checked(&b.template, false)?;
    let rules = current(&st).await?;
    let rule = rules
        .iter()
        .find(|r| b.rule_id.map_or(r.policy_id.is_none(), |id| r.id == id))
        .ok_or(ApiError::NotFound)?;
    may_edit(rule.device_group_id)?;
    let all = db::devices(&st.pool, st.tenant_id).await?;
    let covered = |d: &NamingDevice| db::rule_for(&rules, d).is_some_and(|r| r.id == rule.id);
    let named_by_admin = all.iter().filter(|d| covered(d) && by_admin(d)).count();
    let mine: Vec<&NamingDevice> = all.iter().filter(|d| covered(d) && !by_admin(d)).collect();
    let changing: HashSet<Uuid> = mine.iter().map(|d| d.id).collect();
    // Names and numbers of the others stay taken.
    let mut names: HashSet<String> = all
        .iter()
        .filter(|d| !changing.contains(&d.id))
        .filter_map(|d| d.shown.as_deref().map(str::to_lowercase))
        .collect();
    let mut hosts: HashSet<String> = all
        .iter()
        .filter(|d| !changing.contains(&d.id) && d.platform != "android")
        .filter_map(|d| d.reported_hostname.as_deref().map(first_label))
        .collect();
    let mut numbers: HashMap<String, i32> = HashMap::new();
    let organization = Organization::of(&st).await?;
    let mut conn = st.pool.acquire().await?;
    let mut items = vec![];
    for d in mine.iter().take(PREVIEW_ROWS) {
        let mut row = PreviewRow {
            device_id: d.id,
            platform: d.platform.clone(),
            current: d.shown.clone(),
            name: None,
            hostname: None,
            missing: vec![],
        };
        match template.fill(&facts(d, &organization)) {
            Err(missing) => row.missing = missing,
            Ok(filled) => {
                let key = filled.key();
                let filled = if !template.numbered() {
                    filled
                } else if let (Some(k), Some(n)) = (&d.name_key, d.number) {
                    if *k == key {
                        filled.with_number(n)
                    } else {
                        filled.with_number(count(&mut conn, st.tenant_id, &mut numbers, key).await?)
                    }
                } else {
                    filled.with_number(count(&mut conn, st.tenant_id, &mut numbers, key).await?)
                };
                row.name = (1..=TRIES)
                    .filter_map(|n| filled.name(n))
                    .find(|n| names.insert(n.to_lowercase()));
                let platform = platform(d);
                if b.change_hostname && can_host(d) != Some(false) {
                    row.hostname = (1..=TRIES)
                        .map_while(|n| filled.host(platform, n))
                        .find(|n| hosts.insert(n.to_lowercase()));
                }
            }
        }
        items.push(row);
    }
    Ok(Json(NamePreview {
        items,
        total: mine.len(),
        named_by_admin,
    }))
}

async fn count(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    numbers: &mut HashMap<String, i32>,
    key: String,
) -> ApiResult<i32> {
    let n = match numbers.get(&key) {
        Some(n) => n + 1,
        None => db::next_number(conn, tenant, &key).await?,
    };
    numbers.insert(key, n);
    Ok(n)
}

/// Rename the devices a rule covers now, except those an admin named.
pub async fn apply(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ApplyBody>,
) -> ApiResult<Json<Applied>> {
    let mut tx = st.pool.begin().await?;
    let rule = db::rule(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    may_edit(rule.device_group_id)?;
    if !rule.enabled {
        return Err(ApiError::BadRequest("this naming rule is off".into()));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "naming_rule.apply",
        &format!("naming_rule:{id}"),
        json!({"template": rule.template, "change_hostname": b.change_hostname,
               "restart": b.change_hostname && b.restart}),
    )
    .await?;
    tx.commit().await?;
    let renamed = run_once(
        &st,
        Some(&Apply {
            rule: id,
            host: b.change_hostname,
            restart: b.change_hostname && b.restart,
        }),
    )
    .await?;
    Ok(Json(Applied { renamed }))
}

/// Name new devices and follow changes, once a minute.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(ROUND);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if let Err(e) = run_once(&st, None).await {
                tracing::warn!(error = ?e, "device naming round failed");
            }
        }
    });
}

pub struct Apply {
    rule: Uuid,
    host: bool,
    restart: bool,
}

/// What to name a device with in this round.
struct Plan<'a> {
    rule: Uuid,
    template: &'a str,
    host: bool,
    restart: bool,
}

fn by_admin(d: &NamingDevice) -> bool {
    d.custom_name.is_some() && !d.by_rule
}

/// Which template names the device now, if any: none where its rule is off. A rule that was only saved names nothing that was
/// enrolled before it; a device that moved to another group takes that group's rule.
fn plan<'a>(
    d: &'a NamingDevice,
    rules: &'a [NamingRule],
    apply: Option<&Apply>,
) -> Option<Plan<'a>> {
    if by_admin(d) {
        return None;
    }
    let r = db::rule_for(rules, d).filter(|r| r.enabled)?;
    if let Some(a) = apply.filter(|a| a.rule == r.id) {
        return Some(Plan {
            rule: r.id,
            template: &r.template,
            host: a.host,
            restart: a.restart,
        });
    }
    if let (Some(template), Some(old)) = (&d.template, d.rule_id) {
        let moved = d.device_group_id != d.named_group;
        let (rule, template) = if moved && r.id != old {
            (r.id, r.template.as_str())
        } else {
            (old, template.as_str())
        };
        return Some(Plan {
            rule,
            template,
            host: d.host_pending == Some(true),
            restart: d.restart == Some(true),
        });
    }
    // `by_rule` without a template: an admin took their own name back.
    let new = !d.by_rule && d.enrolled_at >= r.started_at;
    (d.by_rule || new).then_some(Plan {
        rule: r.id,
        template: &r.template,
        host: new && r.change_hostname,
        restart: new && r.restart,
    })
}

/// What the settings say about the organization's names.
struct Organization {
    name: String,
    short: Arc<HashMap<String, String>>,
}

impl Organization {
    async fn of(st: &AppState) -> ApiResult<Organization> {
        let v = st.settings.get(&st.pool, st.tenant_id).await?;
        Ok(Organization {
            name: v.str("branding.organization"),
            short: Arc::new(short_names(&v.str("branding.short_names"))),
        })
    }
}

fn facts(d: &NamingDevice, o: &Organization) -> Facts {
    Facts {
        user: d.user_name.clone().or_else(|| d.username.clone()),
        username: d.username.clone(),
        department: d.department.clone(),
        model: d.model.clone(),
        manufacturer: d.manufacturer.clone(),
        serial: d.serial.clone(),
        asset: d.asset_tag.clone(),
        platform: d.platform.clone(),
        group: d.group_name.clone(),
        hostname: d.reported_hostname.clone(),
        organization: Some(o.name.clone()),
        short: o.short.clone(),
    }
}

fn platform(d: &NamingDevice) -> Platform {
    d.platform.parse().unwrap_or(Platform::Unknown)
}

fn first_label(h: &str) -> String {
    h.split('.').next().unwrap_or(h).to_lowercase()
}

/// Whether the device can change its host name; `None` until its agent said what it can do.
fn can_host(d: &NamingDevice) -> Option<bool> {
    if !device_name::can_change_host(platform(d)) {
        return Some(false);
    }
    d.mdm
        .as_ref()
        .map(|m| mdm_core::api::has_capability(m, device_name::CAPABILITY))
}

/// One round over every device in use; answers how many were renamed.
pub async fn run_once(st: &AppState, apply: Option<&Apply>) -> ApiResult<usize> {
    let rules = current(st).await?;
    let organization = Organization::of(st).await?;
    let mut renamed = 0;
    for d in db::devices(&st.pool, st.tenant_id).await? {
        let Some(p) = plan(&d, &rules, apply) else {
            continue;
        };
        // Saved templates were checked; one an older or newer server wrote may not parse here.
        let Ok(t) = Template::parse(p.template) else {
            continue;
        };
        let Ok(filled) = t.fill(&facts(&d, &organization)) else {
            continue;
        };
        let key = filled.key();
        let same_name = d.custom_name.is_some() && d.name_key.as_deref() == Some(&key);
        let same_row = same_name
            && d.rule_id == Some(p.rule)
            && d.template.as_deref() == Some(p.template)
            && d.named_group == d.device_group_id
            && d.host_pending == Some(p.host);
        if same_row && !p.host {
            continue;
        }
        // One device that fails doesn't stop the others.
        match name_device(st, &d, &p, &t, &filled, &key, same_name, same_row).await {
            Ok(true) => renamed += 1,
            Ok(false) => {}
            Err(e) => tracing::warn!(device = %d.id, error = ?e, "device not named by its rule"),
        }
    }
    Ok(renamed)
}

#[allow(clippy::too_many_arguments)]
async fn name_device(
    st: &AppState,
    d: &NamingDevice,
    p: &Plan<'_>,
    t: &Template,
    filled: &Filled,
    key: &str,
    same_name: bool,
    same_row: bool,
) -> ApiResult<bool> {
    let mut number = d.number.filter(|_| d.name_key.as_deref() == Some(key));
    let mut renamed = false;
    if !same_row {
        let mut tx = st.pool.begin().await?;
        db::lock(&mut tx).await?;
        if !db::unchanged(&mut tx, d).await? {
            return Ok(false);
        }
        if t.numbered() && number.is_none() {
            number = Some(db::next_number(&mut tx, st.tenant_id, key).await?);
        }
        if !same_name {
            let filled = number.map_or_else(|| filled.clone(), |n| filled.with_number(n));
            let mut name = None;
            for nth in 1..=TRIES {
                let Some(n) = filled.name(nth) else { break };
                if !db::name_taken(&mut tx, st.tenant_id, d.id, &n).await? {
                    name = Some(n);
                    break;
                }
            }
            let Some(name) = name else { return Ok(false) };
            devices::set_name(&mut tx, st.tenant_id, d.id, Some(&name)).await?;
            if d.custom_name.as_deref() != Some(&name) {
                renamed = true;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &rbac::actor(),
                    "device.rename",
                    &format!("device:{}", d.id),
                    json!({"name": name, "previous": d.shown, "reported": d.reported_hostname,
                           "naming_rule_id": p.rule, "change_hostname": false}),
                )
                .await?;
            }
        }
        db::set_named(
            &mut tx,
            st.tenant_id,
            d.id,
            &db::Named {
                rule_id: p.rule,
                device_group_id: d.device_group_id,
                template: p.template,
                name_key: key,
                number,
                host_pending: p.host,
                restart: p.restart,
            },
        )
        .await?;
        tx.commit().await?;
    }
    if p.host {
        let filled = number.map_or_else(|| filled.clone(), |n| filled.with_number(n));
        host_name(st, d, p, &filled).await?;
    }
    Ok(renamed)
}

/// Send the host name change once the agent said it can do it; done either way after that.
async fn host_name(st: &AppState, d: &NamingDevice, p: &Plan<'_>, f: &Filled) -> ApiResult<()> {
    let Some(can) = can_host(d) else {
        return Ok(());
    };
    if can && st.signer.is_none() {
        return Ok(());
    }
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx).await?;
    let platform = platform(d);
    // Another case is another name here: a rule may be there to fix just that.
    let now = d
        .reported_hostname
        .as_deref()
        .and_then(|h| h.split('.').next());
    let mut wanted = None;
    if can {
        for nth in 1..=TRIES {
            let Some(h) = f.host(platform, nth) else {
                break;
            };
            if now == Some(h.as_str()) {
                break;
            }
            if !devices::host_name_taken(&mut tx, st.tenant_id, d.id, &h).await?
                && !db::host_name_promised(&mut tx, st.tenant_id, d.id, &h).await?
            {
                wanted = Some(h);
                break;
            }
        }
    }
    if let Some(hostname) = wanted {
        let ttl = crate::settings::values(st)
            .await?
            .int("commands.expiry_days")
            * 86400;
        let params = json!(SetHostname {
            hostname: hostname.clone(),
            restart: p.restart,
        });
        let cmd = issue_command(st, &mut tx, d.id, CommandType::SetHostname, &params, ttl).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &rbac::actor(),
            "device.rename",
            &format!("device:{}", d.id),
            json!({"hostname": hostname, "reported": d.reported_hostname, "naming_rule_id": p.rule,
                   "change_hostname": true, "command_id": cmd.id}),
        )
        .await?;
    }
    db::host_done(&mut tx, st.tenant_id, d.id).await?;
    tx.commit().await?;
    Ok(())
}
