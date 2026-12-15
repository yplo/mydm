// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a device may download from the content store (`/device/v1/content/{sha256}`): only
//! content that something sent to that device names. The policies of its own group come from
//! `policies` (as the sync serves them); this module has the device's own commands and runs and
//! the current agent packages.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// The signed envelopes of the device's commands that are queued or delivered and not finished
/// (their payloads name the script bodies and packages the device fetches for them).
pub async fn open_command_envelopes(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<Value>> {
    sqlx::query_scalar(
        "SELECT envelope FROM device_commands
          WHERE tenant_id = $1 AND device_id = $2 AND status IN ('queued', 'pending')
            AND expires_at > now()
          ORDER BY issued_at DESC LIMIT 500",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
}

/// Whether the device has a script run with this body that isn't finished (a run waiting for its
/// window keeps its body after the command was answered), or the hash is a current agent package
/// (public anyway at `/mdm/agent/{sha256}`).
pub async fn run_or_agent_blob(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    sha256: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM script_runs
                         WHERE tenant_id = $1 AND device_id = $2 AND sha256 = $3
                           AND state IN ('queued', 'held', 'running'))
             OR EXISTS (SELECT 1 FROM agent_releases
                         WHERE tenant_id = $1 AND sha256 = $3 AND is_current)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(sha256)
    .fetch_one(pool)
    .await
}
