// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports in the admin API (docs/design/listening-ports.md): the ports devices listen
//! on, the use they recorded while training, and the exceptions MyDM proposes from it. Closing
//! ports is the device-side setting `ports.hardening` of a group, and opening one is a policy
//! with `desktop.port_exceptions@1`; neither is changed here.

use crate::{rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use mdm_core::policy::Setting;
use mdm_core::ports::{self as core, Rule};
use mdm_core::Platform;
use mdm_db::ports::{self as db, DevicePort, GroupRow, PortRow, Which};
use mdm_db::{audit, devices};
use mdm_http::{check_len, page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// The exceptions of a policy are published under an id of its own, so those of several policies
/// add up on a device instead of the highest one replacing the rest.
pub fn stamp(policy_id: Uuid, settings: &mut [Setting]) {
    for s in settings {
        if s.type_name() == core::SETTING_NAME && s.id == core::DEFAULT_ID {
            s.id = core::own_id(policy_id);
        }
    }
}

fn since(days: Option<i64>) -> NaiveDate {
    (Utc::now() - Duration::days(days.unwrap_or(30).clamp(1, 90))).date_naive()
}

#[derive(Deserialize)]
pub struct PortsQuery {
    #[serde(default)]
    platform: Option<Platform>,
    #[serde(default)]
    device_group_id: Option<Uuid>,
    /// `new`, `open`, `closed` or `exception`.
    #[serde(default)]
    state: Option<String>,
    /// Part of a program, service or path, or a port number.
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

/// A port with what an admin should know about it.
#[derive(Serialize)]
pub struct PortItem {
    #[serde(flatten)]
    row: PortRow,
    /// `remote_access`, `sensitive`, `user_folder`.
    flags: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct PortsAnswer {
    items: Vec<PortItem>,
    total: i64,
}

/// `GET /api/v1/ports`: ports devices listen on for other machines, new ones first.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<PortsQuery>,
) -> ApiResult<Json<PortsAnswer>> {
    check_len("q", q.q.as_deref(), 100)?;
    let state = q.state.as_deref().filter(|s| !s.is_empty());
    if state.is_some_and(|s| !matches!(s, "new" | "open" | "closed" | "exception")) {
        return Err(ApiError::BadRequest(
            "`state` is new, open, closed or exception".into(),
        ));
    }
    let scope = rbac::scope();
    let rows = db::list(
        &st.pool,
        st.tenant_id,
        &db::Filter {
            scope: scope.as_deref(),
            group: q.device_group_id,
            platform: q.platform.map(Platform::as_str),
            q: q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            state,
        },
        page_limit(q.limit),
        page_offset(q.offset),
    )
    .await?;
    Ok(Json(PortsAnswer {
        total: rows.first().map_or(0, |r| r.total),
        items: rows
            .into_iter()
            .map(|row| PortItem {
                flags: core::flags(row.port as u16, row.dynamic, row.path.as_deref(), &[]),
                row,
            })
            .collect(),
    }))
}

#[derive(Serialize)]
pub struct GroupsAnswer {
    items: Vec<GroupRow>,
    /// Days a group should train before its ports are closed (`ports.training_days`).
    training_days: i64,
}

/// `GET /api/v1/ports/groups`: per device group, how many devices train or close ports.
pub async fn groups(State(st): State<AppState>) -> ApiResult<Json<GroupsAnswer>> {
    let scope = rbac::scope();
    let training_days = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("ports.training_days");
    Ok(Json(GroupsAnswer {
        items: db::groups(&st.pool, st.tenant_id, scope.as_deref()).await?,
        training_days,
    }))
}

#[derive(Deserialize)]
pub struct PortKey {
    platform: Platform,
    protocol: String,
    /// 0: ports the system hands out anew.
    port: u16,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    service: Option<String>,
}

impl PortKey {
    fn which(&self) -> ApiResult<Which<'_>> {
        check_len("protocol", Some(&self.protocol), 3)?;
        check_len("program", self.program.as_deref(), 200)?;
        check_len("service", self.service.as_deref(), 200)?;
        Ok(Which {
            platform: self.platform.as_str(),
            protocol: &self.protocol,
            port: i32::from(self.port),
            program: self.program.as_deref(),
            service: self.service.as_deref(),
        })
    }
}

/// `GET /api/v1/ports/devices`: the devices that listen on one port, with its use in 30 days.
pub async fn holders(
    State(st): State<AppState>,
    Query(q): Query<PortKey>,
) -> ApiResult<Json<crate::answers::Items<DevicePort>>> {
    let scope = rbac::scope();
    let items = db::on_devices(
        &st.pool,
        st.tenant_id,
        scope.as_deref(),
        None,
        Some(&q.which()?),
        since(None),
    )
    .await?;
    Ok(Json(crate::answers::Items { items }))
}

/// `GET /api/v1/devices/{id}/ports`: what one device listens on, with its use in 30 days.
pub async fn device(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<crate::answers::Items<DevicePort>>> {
    devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let scope = rbac::scope();
    let items = db::on_devices(
        &st.pool,
        st.tenant_id,
        scope.as_deref(),
        Some(id),
        None,
        since(None),
    )
    .await?;
    Ok(Json(crate::answers::Items { items }))
}

#[derive(Serialize)]
pub struct Reviewed {
    devices: u64,
}

/// `POST /api/v1/ports/review`: a new port is known now. It says nothing about closing it.
pub async fn review(
    State(st): State<AppState>,
    Json(b): Json<PortKey>,
) -> ApiResult<Json<Reviewed>> {
    let w = b.which()?;
    let scope = rbac::scope();
    let me = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let devices = db::review(&mut tx, st.tenant_id, scope.as_deref(), &w, &me).await?;
    if devices > 0 {
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "port.reviewed",
            &format!("port:{}/{}", b.protocol, b.port),
            json!({"platform": b.platform, "program": b.program, "service": b.service,
                   "devices": devices}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(Reviewed { devices }))
}

#[derive(Deserialize)]
pub struct SuggestQuery {
    #[serde(default)]
    device_group_id: Option<Uuid>,
    /// Days back (default 30, at most 90).
    #[serde(default)]
    days: Option<i64>,
}

/// An exception training proposes, with what it is based on. Nothing is opened by it.
#[derive(Serialize)]
pub struct Suggestion {
    platform: String,
    rule: Rule,
    /// The networks connections came from, to limit the exception to.
    networks: Vec<String>,
    devices: i64,
    /// Devices where an exception covers it already.
    excepted: i64,
    connections: i64,
    /// Connections hardening dropped.
    blocked: i64,
    /// The program seen there, also when the rule names its service instead.
    program: Option<String>,
    path: Option<String>,
    first_day: NaiveDate,
    last_at: DateTime<Utc>,
    /// `remote_access`, `sensitive`, `user_folder`, `from_internet`, `one_device`.
    flags: Vec<&'static str>,
}

/// `None`: used, but nothing an exception could name.
fn suggest(u: db::UsedRow) -> Option<Suggestion> {
    let label = u
        .service
        .as_deref()
        .map(|s| s.trim_end_matches(".service"))
        .or(u.program.as_deref())
        .unwrap_or("Port");
    // Port 0: ports the system hands out anew. Only the program or service can name those.
    let dynamic = u.port == 0;
    let port = if dynamic {
        "ports".to_string()
    } else {
        u.port.to_string()
    };
    let name: String = format!("{label} {} {port}", u.protocol)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " ._()-/".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut flags = core::flags(u.port as u16, dynamic, u.path.as_deref(), &u.networks);
    if u.devices == 1 {
        flags.push("one_device");
    }
    let program = u.program.clone();
    let mut rule = Rule {
        name: name
            .chars()
            .rev()
            .take(core::MAX_NAME)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect(),
        protocol: u.protocol,
        ports: if dynamic { vec![] } else { vec![port] },
        // The service says more than its program where many share one (svchost.exe).
        program: if u.service.is_none() { u.program } else { None },
        service: u.service,
        ..Default::default()
    };
    // The kernel's own listeners have no program a rule could name.
    if rule.program.as_deref() == Some("system") {
        rule.program = None;
    }
    if rule.check().is_err() {
        // A program or service with a name no rule takes: the port alone.
        rule.program = None;
        rule.service = None;
        rule.check().ok()?;
    }
    Some(Suggestion {
        platform: u.platform,
        rule,
        networks: u.networks,
        devices: u.devices,
        excepted: u.excepted,
        connections: u.connections,
        blocked: u.blocked,
        program,
        path: u.path,
        first_day: u.first_day,
        last_at: u.last_at,
        flags,
    })
}

/// `GET /api/v1/ports/suggestions`: exceptions proposed from the incoming connections recorded.
pub async fn suggestions(
    State(st): State<AppState>,
    Query(q): Query<SuggestQuery>,
) -> ApiResult<Json<crate::answers::Items<Suggestion>>> {
    let scope = rbac::scope();
    let items = db::used(
        &st.pool,
        st.tenant_id,
        scope.as_deref(),
        q.device_group_id,
        since(q.days),
    )
    .await?
    .into_iter()
    .filter_map(suggest)
    .collect();
    Ok(Json(crate::answers::Items { items }))
}
