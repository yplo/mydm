// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The rollout part of `mydmctl apps`: which groups have which version of a tracked app, move
//! them, pause, resume and roll back (docs/WEB-ADMIN.md, "Pause and roll back"), over
//! `/api/v1/app-updates/sources/{id}`.

use super::*;

#[derive(Subcommand)]
pub enum AppRolloutCmd {
    /// The device groups that have a tracked app, with the version each has and gets next.
    RolloutStatus {
        /// Tracked app (source ID, see `apps sources`).
        source: String,
    },
    /// Move device groups to an approved version now, newer or older than the one they have.
    /// Pause the app first when going back, or the automatic rollout moves them up again.
    Rollout {
        /// Tracked app (source ID).
        source: String,
        /// Device group (name or ID; repeat the option).
        #[arg(long = "group", required = true)]
        groups: Vec<String>,
        /// An approved version (default: the one each group gets next).
        #[arg(long)]
        version: Option<String>,
    },
    /// Take an approved version back: every group on it returns to the newest approved version
    /// before it, it is marked rejected, and the app's automatic rollout pauses. Asks for
    /// confirmation unless --yes.
    Rollback {
        /// Tracked app (source ID).
        source: String,
        /// The version to take back.
        version: String,
        #[arg(long)]
        reason: Option<String>,
        /// Don't pause the automatic rollout.
        #[arg(long)]
        no_pause: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Stop approving and rolling out new versions of an app by itself. Groups keep what they
    /// have.
    #[command(visible_alias = "halt")]
    Pause {
        /// Tracked app (source ID).
        source: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Roll out by itself again.
    Resume {
        /// Tracked app (source ID).
        source: String,
    },
}

pub async fn run(ctx: &Ctx, c: &Client, cmd: AppRolloutCmd) -> Result<()> {
    let of = |source: &str, what: &str| format!("app-updates/sources/{}{what}", seg(source));
    match cmd {
        AppRolloutCmd::RolloutStatus { source } => {
            let v = c.get(&of(&source, ""), &[]).await?;
            ctx.out.list(
                &v,
                Some("groups"),
                &[
                    "group_name",
                    "current_version",
                    "target_version",
                    "rollout",
                    "pinned_version",
                    "update_available",
                ],
            );
            if let Some(why) = v["source"]["halted_reason"].as_str() {
                eprintln!("automatic rollout is paused: {why}");
            }
        }
        AppRolloutCmd::Rollout {
            source,
            groups,
            version,
        } => {
            let body = json!({"group_ids": group_ids(c, &groups).await?, "version": version});
            let v = c.post(&of(&source, "/rollout"), &body).await?;
            ctx.out.list(
                &v,
                Some("moved"),
                &["group_id", "version", "policy_id", "policy_version"],
            );
            if v["moved"].as_array().is_some_and(Vec::is_empty) {
                eprintln!("no group moved: they have that version, or no policy with the app");
            }
        }
        AppRolloutCmd::Rollback {
            source,
            version,
            reason,
            no_pause,
            yes,
        } => {
            confirm(
                yes,
                &format!("Roll back {version}: every group on it returns to the version before"),
                "rollback",
            )?;
            let v = c
                .post(
                    &of(&source, &format!("/versions/{}/rollback", seg(&version))),
                    &json!({"reason": reason, "pause": !no_pause}),
                )
                .await?;
            ctx.out.object(&v);
            if v["to"].is_null() {
                eprintln!("no older version is approved: groups on {version} stay on it");
            }
        }
        AppRolloutCmd::Pause { source, reason } => {
            let v = c
                .post(&of(&source, "/pause"), &json!({ "reason": reason }))
                .await?;
            ctx.out.object(&v);
        }
        AppRolloutCmd::Resume { source } => {
            let v = c.post(&of(&source, "/resume"), &json!({})).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}
