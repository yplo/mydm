// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Policies, immutable signed versions, group assignments and group
//! manifests (PLAN.md, "Policy model"; docs/contracts/v1.md §5).

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Policy {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub latest_version: Option<i64>,
    /// Kept by the Settings page for this device group (read-only on the Policies page).
    pub managed_group_id: Option<Uuid>,
    /// Set on a platform's built-in default policy (`default_policies`): editable, not deletable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_platform: Option<String>,
    /// MyDM's roots policy (`root_policies`): kept by the server on every group, read-only.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub root_policy: bool,
    /// Put on every device group by an admin (`all_groups.rs`): ordinary otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub all_groups: bool,
    /// Set when the policy was deleted (archived); its versions stay readable.
    pub deleted_at: Option<DateTime<Utc>>,
    /// The unpublished draft, when there is one: `updated_by`, `updated_at`, `base_version`
    /// (docs/design/policy-drafts-and-install-plans.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft: Option<sqlx::types::Json<Value>>,
}

const POLICY_COLS: &str = "p.id, p.name, p.description, p.created_by, p.created_at, p.deleted_at,
    (SELECT MAX(version) FROM policy_versions v WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.id) AS latest_version,
    (SELECT m.device_group_id FROM settings_managed_policies m WHERE m.tenant_id = p.tenant_id AND m.policy_id = p.id) AS managed_group_id,
    (SELECT dp.platform FROM default_policies dp WHERE dp.tenant_id = p.tenant_id AND dp.policy_id = p.id) AS default_platform,
    EXISTS (SELECT 1 FROM root_policies rp WHERE rp.tenant_id = p.tenant_id AND rp.policy_id = p.id) AS root_policy,
    EXISTS (SELECT 1 FROM policy_all_groups ag WHERE ag.tenant_id = p.tenant_id AND ag.policy_id = p.id) AS all_groups,
    (SELECT jsonb_build_object('updated_by', d.updated_by, 'updated_at', d.updated_at, 'base_version', d.base_version)
       FROM policy_drafts d WHERE d.tenant_id = p.tenant_id AND d.policy_id = p.id) AS draft";

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    description: Option<&str>,
    actor: &str,
) -> sqlx::Result<Policy> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO policies (id, tenant_id, name, description, created_by) VALUES ($1, $2, $3, $4, $5)")
        .bind(id)
        .bind(tenant_id)
        .bind(name)
        .bind(description)
        .bind(actor)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "SELECT {POLICY_COLS} FROM policies p WHERE p.id = $1"
    ))
    .bind(id)
    .fetch_one(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Policy>> {
    sqlx::query_as(&format!(
        "SELECT {POLICY_COLS} FROM policies p WHERE p.tenant_id = $1 AND p.deleted_at IS NULL ORDER BY p.name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Policy>> {
    sqlx::query_as(&format!(
        "SELECT {POLICY_COLS} FROM policies p WHERE p.tenant_id = $1 AND p.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(ex)
    .await
}

/// Lock the policy row and return the next version number.
pub async fn next_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<i64>> {
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM policies WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE")
            .bind(tenant_id)
            .bind(policy_id)
            .fetch_optional(&mut *conn)
            .await?;
    if exists.is_none() {
        return Ok(None);
    }
    let v: i64 = sqlx::query_scalar(
        "SELECT GREATEST(COALESCE(MAX(v.version), 0) + 1, COALESCE((
                SELECT to_char(s.done_at AT TIME ZONE 'UTC', 'YYMMDDHH24MI')::bigint
                  FROM setup_steps s JOIN policies p ON p.tenant_id = s.tenant_id
                 WHERE s.tenant_id = $1 AND s.step = $3 AND p.id = $2 AND p.created_at < s.done_at), 0))
           FROM policy_versions v WHERE v.tenant_id = $1 AND v.policy_id = $2",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(crate::restored::RESTORED)
    .fetch_one(conn)
    .await?;
    Ok(Some(v))
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PolicyVersionRow {
    pub policy_id: Uuid,
    pub version: i64,
    pub payload_sha256: String,
    pub envelope: Value,
    pub kid: String,
    pub published_by: String,
    pub published_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
    payload_sha256: &str,
    envelope: &Value,
    kid: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO policy_versions (tenant_id, policy_id, version, payload_sha256, envelope, kid, published_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .bind(payload_sha256)
    .bind(envelope)
    .bind(kid)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    // Compliance by framework: which controls the version's compliance profiles serve.
    crate::compliance_refs::index_version(conn, tenant_id, policy_id, version, envelope).await
}

pub async fn versions(
    pool: &PgPool,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Vec<PolicyVersionRow>> {
    sqlx::query_as(
        "SELECT policy_id, version, payload_sha256, envelope, kid, published_by, published_at
           FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2 ORDER BY version DESC",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_all(pool)
    .await
}

pub async fn version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
) -> sqlx::Result<Option<PolicyVersionRow>> {
    sqlx::query_as(
        "SELECT policy_id, version, payload_sha256, envelope, kid, published_by, published_at
           FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .fetch_optional(conn)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Assignment {
    pub policy_id: Uuid,
    pub version: i64,
    pub priority: i32,
    pub payload_sha256: String,
}

/// Holds the group's row until the transaction ends. Take it before reading a group's assignments
/// to change them, so two writers can't each start from the old list and the later one drop
/// what the earlier one assigned (`replace_assignments` takes it too).
pub async fn lock_group(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("SELECT id FROM device_groups WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant_id)
        .bind(group_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Replace a group's assignments and return the next manifest revision.
/// Locks the group so concurrent edits serialise. The revision follows the clock (seconds since
/// 1970), like the signed group list's counter: agents never go back to a lower one, and a server
/// restored from a backup would otherwise count on below what they hold (`crate::restored`).
pub async fn replace_assignments(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    items: &[(Uuid, i64, i32)],
) -> sqlx::Result<i64> {
    lock_group(&mut *conn, tenant_id, group_id).await?;
    sqlx::query("DELETE FROM group_policy_assignments WHERE tenant_id = $1 AND group_id = $2")
        .bind(tenant_id)
        .bind(group_id)
        .execute(&mut *conn)
        .await?;
    for (policy_id, version, priority) in items {
        sqlx::query(
            "INSERT INTO group_policy_assignments (tenant_id, group_id, policy_id, version, priority) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant_id)
        .bind(group_id)
        .bind(policy_id)
        .bind(version)
        .bind(priority)
        .execute(&mut *conn)
        .await?;
    }
    let rev: i64 = sqlx::query_scalar(
        "SELECT GREATEST(COALESCE(MAX(revision), 0) + 1, floor(extract(epoch FROM clock_timestamp()))::bigint)
           FROM group_manifests WHERE tenant_id = $1 AND group_id = $2",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_one(conn)
    .await?;
    Ok(rev)
}

/// The groups that have this version of a policy assigned.
pub async fn groups_on_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT DISTINCT group_id FROM group_policy_assignments
          WHERE tenant_id = $1 AND policy_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .fetch_all(conn)
    .await
}

pub async fn assignments(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Vec<Assignment>> {
    sqlx::query_as(
        "SELECT a.policy_id, a.version, a.priority, v.payload_sha256
           FROM group_policy_assignments a
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 AND a.group_id = $2
          ORDER BY a.priority DESC, a.policy_id",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(conn)
    .await
}

pub async fn insert_group_manifest(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    revision: i64,
    envelope: &Value,
    kid: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO group_manifests (tenant_id, group_id, revision, envelope, kid, created_by) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(revision)
    .bind(envelope)
    .bind(kid)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, FromRow)]
pub struct GroupManifestRow {
    pub group_id: Uuid,
    pub revision: i64,
    pub envelope: Value,
}

/// Latest manifest of a group.
pub async fn latest_group_manifest(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Option<GroupManifestRow>> {
    sqlx::query_as(
        "SELECT group_id, revision, envelope FROM group_manifests
          WHERE tenant_id = $1 AND group_id = $2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_optional(ex)
    .await
}

/// The groups that have a policy, in any version: id, name and the version.
pub async fn groups_with(
    pool: &PgPool,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, String, i64)>> {
    sqlx::query_as(
        "SELECT g.id, g.name, a.version FROM group_policy_assignments a
           JOIN device_groups g ON g.tenant_id = a.tenant_id AND g.id = a.group_id
          WHERE a.tenant_id = $1 AND a.policy_id = $2 AND g.deleted_at IS NULL
          ORDER BY g.name",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_all(pool)
    .await
}

/// Envelopes of every policy version a group's current assignments reference.
pub async fn assigned_envelopes(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Vec<Value>> {
    sqlx::query_scalar(
        "SELECT v.envelope FROM group_policy_assignments a
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 AND a.group_id = $2 ORDER BY a.policy_id",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// Rename a policy or change its description (versions are untouched).
pub async fn update_info(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: Option<&str>,
    description: Option<&str>,
) -> sqlx::Result<u64> {
    Ok(sqlx::query("UPDATE policies SET name = COALESCE($3, name), description = COALESCE($4, description) WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL")
        .bind(tenant_id)
        .bind(id)
        .bind(name)
        .bind(description)
        .execute(conn)
        .await?
        .rows_affected())
}

/// Whether a policy exists and isn't deleted (archived).
pub async fn is_live(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM policies WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(conn)
    .await
}

/// What deleting a policy did.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Archived {
    pub name: String,
    pub versions_kept: i64,
}

/// Why a policy can't be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveRefused {
    NotFound,
    /// Assigned to these device groups (names).
    Assigned(Vec<String>),
}

/// Delete (archive) a policy (TODO "Test runs clean up after themselves"): refused while any
/// device group has it assigned. Managed policies (Settings, Drivers) are refused by the caller.
/// Renames it so the name can be used again and hides it from `list`; `next_version`,
/// `update_info` and `is_live` treat it as gone. Signed versions and history stay.
pub async fn archive(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<Result<Archived, ArchiveRefused>> {
    let name: Option<String> = sqlx::query_scalar(
        "SELECT name FROM policies WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(name) = name else {
        return Ok(Err(ArchiveRefused::NotFound));
    };
    let groups: Vec<String> = sqlx::query_scalar(
        "SELECT g.name FROM group_policy_assignments a
           JOIN device_groups g ON g.tenant_id = a.tenant_id AND g.id = a.group_id
          WHERE a.tenant_id = $1 AND a.policy_id = $2 AND g.deleted_at IS NULL
          ORDER BY g.name",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    if !groups.is_empty() {
        return Ok(Err(ArchiveRefused::Assigned(groups)));
    }
    let versions_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    // An archived policy can't be published, so its draft goes with it.
    delete_draft(&mut *conn, tenant_id, id).await?;
    sqlx::query(
        "UPDATE policies SET deleted_at = now(), deleted_by = $3,
                name = left(name, 150) || ' (deleted ' || to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') || ' ' || left(id::text, 8) || ')'
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(Ok(Archived {
        name,
        versions_kept,
    }))
}

/// A policy's unpublished draft (docs/design/policy-drafts-and-install-plans.md, "A. Policy
/// drafts"): never signed, never sent to a device.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Draft {
    pub policy_id: Uuid,
    /// The body of a publish (`{"settings": [...]}`).
    pub body: sqlx::types::Json<Value>,
    pub base_version: Option<i64>,
    pub etag: String,
    pub created_by: String,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

const DRAFT_COLS: &str = "policy_id, body, base_version, etag, created_by, updated_by, updated_at";

pub async fn draft(pool: &PgPool, tenant_id: Uuid, policy_id: Uuid) -> sqlx::Result<Option<Draft>> {
    sqlx::query_as(&format!(
        "SELECT {DRAFT_COLS} FROM policy_drafts WHERE tenant_id = $1 AND policy_id = $2"
    ))
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_optional(pool)
    .await
}

/// The draft, locked for the caller's transaction (publish).
pub async fn draft_for_update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<Draft>> {
    sqlx::query_as(&format!(
        "SELECT {DRAFT_COLS} FROM policy_drafts WHERE tenant_id = $1 AND policy_id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_optional(conn)
    .await
}

/// Why a draft was not saved.
#[derive(Debug, PartialEq, Eq)]
pub enum DraftRefused {
    /// `If-Match` named another version of the draft (someone saved in between); carries the
    /// current ETag, or none when the draft is gone.
    Changed(Option<String>),
}

/// Save (create or replace) the draft. `if_match`: the ETag the editor started from, `*` for
/// "any existing draft"; `None` overwrites. Returns the saved draft with a new ETag, and whether
/// it was created.
#[allow(clippy::too_many_arguments)]
pub async fn save_draft(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    body: &Value,
    base_version: Option<i64>,
    if_match: Option<&str>,
    etag: &str,
    actor: &str,
) -> sqlx::Result<Result<(Draft, bool), DraftRefused>> {
    let current: Option<String> = sqlx::query_scalar(
        "SELECT etag FROM policy_drafts WHERE tenant_id = $1 AND policy_id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(want) = if_match {
        let ok = match &current {
            Some(c) => want == "*" || want == c,
            None => false,
        };
        if !ok {
            return Ok(Err(DraftRefused::Changed(current)));
        }
    }
    let created = current.is_none();
    let d: Draft = sqlx::query_as(&format!(
        "INSERT INTO policy_drafts (tenant_id, policy_id, body, base_version, etag, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $6)
         ON CONFLICT (tenant_id, policy_id) DO UPDATE
            SET body = EXCLUDED.body, base_version = EXCLUDED.base_version, etag = EXCLUDED.etag,
                updated_by = EXCLUDED.updated_by, updated_at = now()
         RETURNING {DRAFT_COLS}"
    ))
    .bind(tenant_id)
    .bind(policy_id)
    .bind(sqlx::types::Json(body))
    .bind(base_version)
    .bind(etag)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Ok((d, created)))
}

/// Put a version MyDM published by itself into the draft: new settings and base version, still the
/// last editor's draft with their ETag.
pub async fn carry_draft(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    body: &Value,
    base_version: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE policy_drafts SET body = $3, base_version = $4
          WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(sqlx::types::Json(body))
    .bind(base_version)
    .execute(conn)
    .await?;
    Ok(())
}

/// The drafts of all policies: policy ID and body.
pub async fn draft_bodies(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<(Uuid, Value)>> {
    sqlx::query_as("SELECT policy_id, body FROM policy_drafts WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}

/// Delete the draft; `false` when there was none.
pub async fn delete_draft(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM policy_drafts WHERE tenant_id = $1 AND policy_id = $2")
            .bind(tenant_id)
            .bind(policy_id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// Whether this save should be audited: not when `actor` already had a save audited within the
/// hour (the editor autosaves). Marks it audited when it should be.
pub async fn draft_needs_audit(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE policy_drafts SET audited_by = $3, audited_at = now()
          WHERE tenant_id = $1 AND policy_id = $2
            AND NOT (audited_by IS NOT DISTINCT FROM $3 AND audited_at > now() - interval '1 hour')",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// The signed envelope of a policy's newest version.
pub async fn latest_envelope(
    pool: &PgPool,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<serde_json::Value>> {
    sqlx::query_scalar(
        "SELECT envelope FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2
          ORDER BY version DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_optional(pool)
    .await
}

/// The newest published version of every policy that isn't deleted: id, name, version and its
/// signed envelope (which apps a policy uses, for the app catalog).
pub async fn latest_envelopes(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, String, i64, serde_json::Value)>> {
    sqlx::query_as(
        "SELECT DISTINCT ON (p.id) p.id, p.name, v.version, v.envelope
           FROM policies p JOIN policy_versions v ON v.tenant_id = p.tenant_id AND v.policy_id = p.id
          WHERE p.tenant_id = $1 AND p.deleted_at IS NULL
          ORDER BY p.id, v.version DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}
