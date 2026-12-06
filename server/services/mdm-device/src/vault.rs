// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of the credential vault: `/device/v1/credentials/{escrow,applied,status}`
//! (PLAN.md, "Credential vault: rotating device admin accounts"; docs/contracts/v1.md §13).
//!
//! - **escrow**: the agent sends the next password sealed to the vault key. The server checks it
//!   opens (so a stored copy is usable before the device changes anything), stores it as the next
//!   version with a fresh counter and answers with that counter. The plaintext is never stored,
//!   logged or returned.
//! - **applied**: the agent reports whether it set that version.
//! - **status**: every round, the agent reports the version and epoch each managed account holds.
//!   The server compares them with the history: an older version means the device was rolled back
//!   (snapshot, backup), an unknown one means the vault lost track (server restore, lost agent
//!   state). Both are flagged and answered with "rotate now"; so are console requests and views
//!   whose grace period has passed.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use chrono::Utc;
use mdm_core::keys::KeyRole;
use mdm_core::vault::{
    self, AccountInstruction, AppliedRequest, EscrowRequest, EscrowResponse, RotateReason,
    StatusRequest, StatusResponse,
};
use mdm_db::{audit, keys, vault as db};
use mdm_http::{check_len, ApiError, ApiResult};
use serde_json::{json, Value};

const MAX_ACCOUNTS: usize = 32;

fn check_account(a: &str) -> ApiResult<()> {
    if vault::valid_account(a) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "`account` must be a local account name (letters, digits, _ - . $), `builtin`, `bitlocker:<volume guid>` or `luks:<uuid>`"
                .into(),
        ))
    }
}

/// BitLocker recovery key ID (`{GUID}`), normalised; `None` if absent, an error if malformed.
fn key_id(account: &str, id: Option<&str>) -> ApiResult<Option<String>> {
    match id {
        None => Ok(None),
        Some(_) if !vault::is_bitlocker_account(account) => Err(ApiError::BadRequest(
            "`key_id` is only for BitLocker accounts".into(),
        )),
        Some(i) => vault::normalize_key_id(i)
            .map(Some)
            .ok_or_else(|| ApiError::BadRequest("`key_id` must be a GUID".into())),
    }
}

fn check_label(label: Option<&str>) -> ApiResult<()> {
    check_len("label", label, 260)?;
    if label.is_some_and(|l| l.chars().any(char::is_control)) {
        return Err(ApiError::BadRequest(
            "`label` has control characters".into(),
        ));
    }
    Ok(())
}

fn check_epoch(e: &str) -> ApiResult<()> {
    if (16..=64).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "`epoch` must be 16-64 hex characters".into(),
        ))
    }
}

pub async fn escrow(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(r): Json<EscrowRequest>,
) -> ApiResult<Json<EscrowResponse>> {
    check_account(&r.account)?;
    check_epoch(&r.epoch)?;
    check_len("boot_id", r.boot_id.as_deref(), 100)?;
    check_len("sealed.kid", Some(&r.sealed.kid), 100)?;
    check_len("sealed.ct", Some(&r.sealed.ct), 2048)?;
    check_label(r.label.as_deref())?;
    let key_id = key_id(&r.account, r.key_id.as_deref())?;
    let bitlocker = vault::is_bitlocker_account(&r.account);
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("the vault is not configured (MDM_KEK)".into()))?;
    // Only a vault key devices may currently seal to (next, active or retiring; not revoked).
    let key = keys::get(&st.pool, dev.tenant_id, &r.sealed.kid)
        .await?
        .filter(|k| k.role == KeyRole::Vault.as_str())
        .filter(|k| matches!(k.status.as_str(), "next" | "active" | "retiring"))
        .ok_or_else(|| {
            ApiError::Conflict(format!(
                "`{}` is not a usable vault key; refresh the key manifest",
                r.sealed.kid
            ))
        })?;
    let secret = mdm_signer::vault_secret(&st.pool, kek, dev.tenant_id, &key.kid)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let aad = vault::aad(dev.tenant_id, dev.id, &r.account);
    let plain = vault::open(&secret, &r.sealed, &aad)
        .map_err(|e| ApiError::BadRequest(format!("sealed password rejected: {e}")))?;
    if vault::is_breakglass_account(&r.account) {
        // A break-glass code in the agent's shape (contract §27.3).
        if !std::str::from_utf8(&plain)
            .is_ok_and(|c| mdm_core::unlock::breakglass_normalise(c).as_deref() == Some(c))
        {
            return Err(ApiError::BadRequest(
                "sealed item is not a break-glass code (20 Crockford base32 characters)".into(),
            ));
        }
    } else if vault::is_luks_account(&r.account) {
        // A LUKS recovery key in the shape the agent makes (systemd-cryptenroll's).
        if !std::str::from_utf8(&plain).is_ok_and(vault::valid_luks_recovery_key) {
            return Err(ApiError::BadRequest(
                "sealed item is not a LUKS recovery key (8 groups of 8 modhex characters)".into(),
            ));
        }
    } else if bitlocker {
        // A BitLocker recovery password must have the shape Windows accepts, or the stored copy
        // would be useless at the recovery screen.
        if !std::str::from_utf8(&plain).is_ok_and(vault::valid_recovery_password) {
            return Err(ApiError::BadRequest(
                "sealed item is not a BitLocker recovery password (8 groups of 6 digits)".into(),
            ));
        }
    } else if !(8..=256).contains(&plain.len()) || std::str::from_utf8(&plain).is_err() {
        return Err(ApiError::BadRequest(
            "sealed password must be 8-256 bytes of UTF-8".into(),
        ));
    }
    drop(plain);
    let sealed = serde_json::to_value(&r.sealed).map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = st.pool.begin().await?;
    db::lock_account(&mut tx, dev.tenant_id, dev.id, &r.account).await?;
    if let Some(l) = r
        .label
        .as_deref()
        .filter(|_| vault::is_recovery_key_account(&r.account))
    {
        db::set_label(&mut tx, dev.tenant_id, dev.id, &r.account, l).await?;
    }
    let counter = db::insert_version(
        &mut tx,
        &db::NewVersion {
            tenant_id: dev.tenant_id,
            device_id: dev.id,
            account: &r.account,
            epoch: &r.epoch,
            vault_kid: &key.kid,
            sealed: &sealed,
            reason: r.reason.as_str(),
            boot_id: r.boot_id.as_deref(),
            key_id: key_id.as_deref(),
        },
    )
    .await?;
    let (days, keep_min) = match st.vault_retention {
        Some(r) => r,
        None => {
            let v = st.settings.get(&st.pool, dev.tenant_id).await?;
            (
                v.int("vault.retention_days") as i32,
                v.int("vault.keep_min"),
            )
        }
    };
    let pruned = db::prune(&mut tx, dev.tenant_id, dev.id, &r.account, days, keep_min).await?;
    if !pruned.is_empty() {
        audit::append(
            &mut tx,
            dev.tenant_id,
            "system:vault-retention",
            "credential.pruned",
            &format!("device:{}", dev.id),
            json!({"account": r.account, "counters": pruned, "retention_days": days, "keep_min": keep_min}),
        )
        .await?;
    }
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "credential.escrow",
        &format!("device:{}", dev.id),
        json!({"account": r.account, "counter": counter, "reason": r.reason.as_str(),
               "previous_counter": r.previous_counter, "vault_kid": key.kid, "key_id": key_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(EscrowResponse { counter }))
}

pub async fn applied(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(r): Json<AppliedRequest>,
) -> ApiResult<Json<Value>> {
    check_account(&r.account)?;
    check_len("detail", r.detail.as_deref(), 2000)?;
    let key_id = key_id(&r.account, r.key_id.as_deref())?;
    let mut tx = st.pool.begin().await?;
    db::lock_account(&mut tx, dev.tenant_id, dev.id, &r.account).await?;
    let found = if r.ok {
        db::mark_applied(&mut tx, dev.tenant_id, dev.id, &r.account, r.counter).await?
    } else {
        db::mark_failed(
            &mut tx,
            dev.tenant_id,
            dev.id,
            &r.account,
            r.counter,
            r.detail.as_deref(),
        )
        .await?
    };
    if !found {
        return Err(ApiError::NotFound);
    }
    if let Some(k) = key_id.as_deref().filter(|_| r.ok) {
        db::set_key_id(&mut tx, dev.tenant_id, dev.id, &r.account, r.counter, k).await?;
    }
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        if r.ok {
            "credential.rotated"
        } else {
            "credential.rotation_failed"
        },
        &format!("device:{}", dev.id),
        json!({"account": r.account, "counter": r.counter, "detail": r.detail, "key_id": key_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

pub async fn status(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(r): Json<StatusRequest>,
) -> ApiResult<Json<StatusResponse>> {
    if r.accounts.len() > MAX_ACCOUNTS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_ACCOUNTS} accounts"
        )));
    }
    let now = Utc::now();
    let mut out = StatusResponse::default();
    for a in &r.accounts {
        check_account(&a.account)?;
        if let Some(e) = &a.epoch {
            check_epoch(e)?;
        }
        check_len("boot_id", a.boot_id.as_deref(), 100)?;
        check_label(a.label.as_deref())?;
        let mut tx = st.pool.begin().await?;
        let mut acc = db::lock_account(&mut tx, dev.tenant_id, dev.id, &a.account).await?;
        if let Some(l) = a
            .label
            .as_deref()
            .filter(|_| vault::is_recovery_key_account(&a.account))
        {
            db::set_label(&mut tx, dev.tenant_id, dev.id, &a.account, l).await?;
        }
        let versions = db::versions(&mut tx, dev.tenant_id, dev.id, &a.account).await?;
        let mut rollback_counter = None;
        let (state, mut reason) = match a.counter {
            None if versions.is_empty() => ("never", Some(RotateReason::Initial)),
            None => ("unknown", Some(RotateReason::UnknownToVault)),
            Some(c) => match versions.iter().find(|v| v.counter == c) {
                Some(v) if Some(&v.epoch) == a.epoch.as_ref() && v.status != "failed" => {
                    if v.status != "applied" {
                        // The device holds it, so it was set (the `applied` call was lost).
                        db::mark_applied(&mut tx, dev.tenant_id, dev.id, &a.account, c).await?;
                        acc.current_counter = acc.current_counter.max(Some(c));
                    }
                    if acc.current_counter.is_some_and(|cur| c < cur) {
                        rollback_counter = Some(c);
                        ("rollback", Some(RotateReason::Rollback))
                    } else {
                        ("ok", None)
                    }
                }
                // A version the vault never stored, or one whose epoch doesn't match.
                _ => ("unknown", Some(RotateReason::UnknownToVault)),
            },
        };
        let checked_out = acc.checked_out_by.is_some();
        let due = acc.rotate_after.is_some_and(|t| t <= now);
        if state == "ok" {
            if checked_out && due {
                reason = Some(RotateReason::CheckoutEnded);
            } else if acc.rotate_requested_at.is_some() {
                // An explicit request wins, even during a checkout.
                reason = Some(RotateReason::Requested);
            } else if due {
                reason = Some(RotateReason::Viewed);
            } else if a.pending_counter.is_some() {
                reason = Some(RotateReason::Interrupted);
            }
        }
        if state != acc.state && matches!(state, "rollback" | "unknown") {
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                if state == "rollback" {
                    "credential.rollback_detected"
                } else {
                    "credential.unknown_to_vault"
                },
                &format!("device:{}", dev.id),
                json!({"account": a.account, "reported_counter": a.counter,
                       "current_counter": acc.current_counter, "boot_id": a.boot_id}),
            )
            .await?;
        }
        db::record_report(
            &mut tx,
            dev.tenant_id,
            dev.id,
            &a.account,
            a.counter,
            a.epoch.as_deref(),
            a.grace_hours.unwrap_or(8).min(720) as i32,
            state,
            rollback_counter,
        )
        .await?;
        tx.commit().await?;
        out.accounts.push(AccountInstruction {
            account: a.account.clone(),
            rotate: reason.is_some(),
            reason,
            hold_until: acc.checked_out_until.filter(|t| *t > now),
        });
    }
    Ok(Json(out))
}
