// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Row-level security's tenant (docs/design/multi-tenancy.md, "Row-level security"; owner,
//! 5 Dec 2026). Every table with a `tenant_id` has a forced policy (migration
//! `20261205000900_row_level_security`) that shows and accepts only rows of the tenant named in
//! the connection's `mdm.tenant_id` setting, or every row while that setting is empty.
//!
//! A request's tenant is set once, where the caller is known (`mdm-api` `authenticate`, from the
//! principal; `mdm-device` `device_gate`, from the device's credential), with [`scope`] around
//! the rest of the request. Every connection the pool hands out inside that scope ([`guard`], its
//! `after_connect` and `before_acquire` hooks) carries the tenant and switches to the role `mdm_app`, which has no
//! way past the policy even when the service logs in as a superuser. So a query that forgets its
//! own `tenant_id` filter still can't see or change another tenant's rows. Outside a scope
//! (migrations, background engines, sign-in before the caller is known, tasks spawned off a
//! request) the setting is empty, the login role is used, and queries see every tenant, as
//! before. The query filters stay: this is the second line, not a replacement.
//!
//! Where `mdm_app` doesn't exist or the login can't switch to it (a managed database without role
//! rights), requests keep the login role: the policy still binds a table owner that isn't a
//! superuser, and [`status`] says which applies.

use sqlx::postgres::PgPoolOptions;
use sqlx::PgConnection;
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use uuid::Uuid;

tokio::task_local! {
    static TENANT: Uuid;
}

/// Whether requests switch to `mdm_app`: 0 not checked yet, 1 yes, 2 no.
static ROLE: AtomicU8 = AtomicU8::new(0);

/// Run `f` with `tenant` as the row-level security tenant of every connection it takes.
pub async fn scope<F: Future>(tenant: Uuid, f: F) -> F::Output {
    TENANT.scope(tenant, f).await
}

/// The tenant of the running request, if it is inside a [`scope`].
pub fn current() -> Option<Uuid> {
    TENANT.try_with(|t| *t).ok()
}

/// How requests are held to their tenant, once a connection has been handed out: `Some(true)`
/// the role `mdm_app` (always enforced), `Some(false)` the login role (enforced unless it is a
/// superuser or has BYPASSRLS), `None` not known yet.
pub fn status() -> Option<bool> {
    match ROLE.load(Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// Whether this login can switch to `mdm_app` (checked once per process).
async fn role_available(conn: &mut PgConnection) -> bool {
    match ROLE.load(Ordering::Relaxed) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    let ok = sqlx::query("SET ROLE mdm_app")
        .execute(&mut *conn)
        .await
        .is_ok()
        && sqlx::query("RESET ROLE").execute(&mut *conn).await.is_ok();
    ROLE.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
    ok
}

/// Set (or clear) the tenant and the role on a connection for the current task. Run on every
/// acquire, so a pooled connection never keeps another request's tenant.
pub async fn apply(conn: &mut PgConnection) -> sqlx::Result<()> {
    let tenant = current();
    let role = match tenant {
        Some(_) if role_available(conn).await => "mdm_app",
        _ => "none",
    };
    sqlx::query("SELECT set_config('mdm.tenant_id', $1, false), set_config('role', $2, false)")
        .bind(tenant.map(|t| t.to_string()).unwrap_or_default())
        .bind(role)
        .execute(conn)
        .await?;
    Ok(())
}

/// Set (or clear) only the tenant, for a login that is held to the policy itself.
#[cfg(feature = "test-support")]
pub(crate) async fn apply_tenant(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT set_config('mdm.tenant_id', $1, false), set_config('role', 'none', false)")
        .bind(current().map(|t| t.to_string()).unwrap_or_default())
        .execute(conn)
        .await?;
    Ok(())
}

/// Pool options with the tenant set on every connection handed out ([`apply`]).
///
/// Two hooks, because sqlx runs `before_acquire` only for connections that were waiting in the
/// pool: one opened for this very request passes `after_connect` instead, in the request's task.
pub fn guard(opts: PgPoolOptions) -> PgPoolOptions {
    opts.after_connect(|conn, _meta| Box::pin(apply(conn)))
        .before_acquire(|conn, _meta| {
            Box::pin(async move {
                apply(conn).await?;
                Ok(true)
            })
        })
}
