// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `POST /api/v1/boot/hosts/import`: register many machines for network installs at once
//! (docs/design/network-boot-installs-and-recovery-pxe.md, "New hardware registered in advance").
//! The console and `mydmctl` read the CSV file and send its rows, first with `dry_run`.
//!
//! A registered machine is erased at its next network boot, so a list never touches a machine that
//! is known already: one that is registered stays as it is, and one an enrolled device runs on is
//! refused (it is reinstalled from its device page). Every row is answered; one bad row never
//! stops the others.

use crate::{boot, rbac, AppState};
use axum::{extract::State, Json};
use mdm_db::{audit, boot as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Most machines one import may carry.
const MAX: usize = 500;

#[derive(Deserialize)]
pub struct Machine {
    #[serde(default)]
    serial: Option<String>,
    #[serde(default)]
    smbios_uuid: Option<String>,
    #[serde(default)]
    macs: Vec<String>,
    /// The boot profile it installs with.
    #[serde(default)]
    profile_id: Option<Uuid>,
    #[serde(default)]
    hostname: Option<String>,
}

#[derive(Deserialize)]
pub struct ImportBody {
    /// 1 to 500 machines.
    machines: Vec<Machine>,
    /// Check every row and register nothing.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Serialize)]
pub struct ImportRow {
    /// Position in `machines`, from 0.
    row: usize,
    /// `registered`, `exists` (already registered), `enrolled` (an enrolled device runs on it) or
    /// `invalid`.
    result: &'static str,
    /// Why it is `invalid`.
    error: Option<String>,
}

#[derive(Serialize)]
pub struct ImportResult {
    /// With `dry_run`: how many would be registered.
    registered: usize,
    existing: usize,
    enrolled: usize,
    invalid: usize,
    rows: Vec<ImportRow>,
}

/// Register many machines in advance; each installs with its boot profile at its next network boot
/// (its disk is erased). With `dry_run` nothing is registered.
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<ImportBody>,
) -> ApiResult<Json<ImportResult>> {
    if b.machines.is_empty() || b.machines.len() > MAX {
        return Err(ApiError::BadRequest(format!(
            "`machines` must hold 1 to {MAX} rows"
        )));
    }
    let mut out = ImportResult {
        registered: 0,
        existing: 0,
        enrolled: 0,
        invalid: 0,
        rows: Vec::with_capacity(b.machines.len()),
    };
    let mut done = Vec::new();
    // One transaction: a machine listed twice is found by its second row, also in a dry run.
    let mut tx = st.pool.begin().await?;
    for (row, m) in b.machines.iter().enumerate() {
        let (result, error) = match check(&st, m).await {
            Err(ApiError::BadRequest(e)) => ("invalid", Some(e)),
            Err(ApiError::Forbidden { message, .. }) => ("invalid", Some(message.into())),
            Err(e) => return Err(e),
            Ok((f, macs)) => {
                let (uuid, serial) = (f.smbios_uuid.as_deref(), f.serial.as_deref());
                match db::known_machine(&mut tx, st.tenant_id, uuid, serial, &macs).await? {
                    Some(db::Known::Enrolled) => ("enrolled", None),
                    Some(db::Known::Registered) => ("exists", None),
                    None => {
                        let h = db::register_host(
                            &mut tx,
                            st.tenant_id,
                            uuid,
                            serial,
                            &macs,
                            m.profile_id,
                            m.hostname.as_deref(),
                            None,
                        )
                        .await?;
                        done.push(
                            json!({"id": h.id, "serial": h.serial, "smbios_uuid": h.smbios_uuid,
                            "macs": h.macs, "profile_id": h.profile_id, "hostname": h.hostname}),
                        );
                        ("registered", None)
                    }
                }
            }
        };
        match result {
            "registered" => out.registered += 1,
            "exists" => out.existing += 1,
            "enrolled" => out.enrolled += 1,
            _ => out.invalid += 1,
        }
        out.rows.push(ImportRow { row, result, error });
    }
    if b.dry_run {
        tx.rollback().await?;
        return Ok(Json(out));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.host.import",
        "boot_hosts",
        json!({"registered": done, "existing": out.existing, "enrolled": out.enrolled, "invalid": out.invalid}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

/// The row's own mistakes: nothing to know the machine by, no or an unknown boot profile, one for
/// a group outside the caller's, a host name that isn't one.
async fn check(st: &AppState, m: &Machine) -> ApiResult<(db::Facts, Vec<String>)> {
    let known_by = boot::identity(m.smbios_uuid.as_deref(), m.serial.as_deref(), &m.macs)?;
    if m.profile_id.is_none() {
        return Err(ApiError::BadRequest("`profile_id` is required".into()));
    }
    boot::check_host_profile(st, m.profile_id, &m.hostname, None).await?;
    Ok(known_by)
}
