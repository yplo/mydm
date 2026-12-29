// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl agent-updates`: which devices get which agent release (docs/UPDATES.md, "Rollout of
//! agent releases"), over `/api/v1/agent-updates`, like the console's Updates page.

use super::*;

#[derive(Subcommand)]
pub enum AgentUpdatesCmd {
    /// Signed agent releases and how far each has rolled out (`-o json` has everything: the
    /// settings, groups, devices per version and packages).
    Status,
    /// How many devices run which agent version.
    Versions,
    /// The rules of device groups: mode, extra wait and pinned version.
    Groups,
    /// Change a group's rule. What you don't name stays as it is.
    #[command(group = clap::ArgGroup::new("change").required(true).multiple(true)
        .args(["mode", "extra_delay_hours", "pin", "no_pin"]))]
    SetGroup {
        /// Device group (name or ID).
        group: String,
        /// `default` follows the server's setting.
        #[arg(long, value_parser = ["default", "automatic", "manual", "paused"])]
        mode: Option<String>,
        /// Wait this much longer than the server's setting (0 to 2160).
        #[arg(long)]
        extra_delay_hours: Option<u32>,
        /// Never offer the group's devices a version above this one.
        #[arg(long, value_name = "VERSION")]
        pin: Option<String>,
        /// Take the pin away.
        #[arg(long, conflicts_with = "pin")]
        no_pin: bool,
    },
    /// Send a release to devices or groups at once, whatever the rollout says (not to paused
    /// groups).
    #[command(group = clap::ArgGroup::new("to").required(true).multiple(true)
        .args(["devices", "groups"]))]
    UpdateNow {
        version: String,
        /// Device ID (repeat the option).
        #[arg(long = "device")]
        devices: Vec<String>,
        /// Device group (name or ID; repeat the option).
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    /// Stop offering a release to devices. Those that have it keep it.
    #[command(group = clap::ArgGroup::new("which").required(true).args(["version", "all"]))]
    Halt {
        version: Option<String>,
        /// Every release that isn't halted or expired: no device gets an agent update any more.
        /// Asks for confirmation unless --yes.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Offer a halted release again.
    Resume { version: String },
    /// Let a release go on that waits for Promote after its trial.
    Promote { version: String },
    /// Offer a release to every device now, skipping the trial, A/B test and stages. Paused and
    /// manual groups and pins stay. Asks for confirmation unless --yes.
    RolloutNow {
        version: String,
        #[arg(long)]
        yes: bool,
    },
}

/// The whole rule to send (the API replaces it): the group's rule now with what was asked for.
fn rule_body(
    now: Option<&Value>,
    mode: Option<&str>,
    extra_delay_hours: Option<u32>,
    pin: Option<&str>,
    no_pin: bool,
) -> Value {
    let kept = |k: &str| now.map(|r| r[k].clone()).unwrap_or(Value::Null);
    json!({
        "mode": match mode {
            Some("default") => Value::Null,
            Some(m) => json!(m),
            None => kept("mode"),
        },
        "extra_delay_hours": match extra_delay_hours {
            Some(h) => json!(h),
            None => json!(kept("extra_delay_hours").as_i64().unwrap_or(0)),
        },
        "pin_version": match pin {
            Some(p) => json!(p),
            None if no_pin => Value::Null,
            None => kept("pin_version"),
        },
    })
}

async fn set_halt(c: &Client, version: &str, what: &str) -> Result<()> {
    c.post(
        &format!("agent-updates/releases/{}/{what}", seg(version)),
        &json!({}),
    )
    .await?;
    Ok(())
}

pub async fn run(ctx: &Ctx, cmd: AgentUpdatesCmd) -> Result<()> {
    let c = ctx.client()?;
    match cmd {
        AgentUpdatesCmd::Status => {
            let v = c.get("agent-updates", &[]).await?;
            ctx.out.list(
                &v,
                Some("releases"),
                &[
                    "version",
                    "rollout.phase",
                    "rollout.percent",
                    "halted_at",
                    "created_at",
                    "expires_at",
                ],
            );
            if ctx.out.format != Format::Json {
                let s = &v["settings"];
                eprintln!(
                    "mode {}, first devices after {} h, spread over {} days",
                    s["mode"].as_str().unwrap_or("?"),
                    s["delay_hours"],
                    s["spread_days"]
                );
            }
        }
        AgentUpdatesCmd::Versions => {
            let v = c.get("agent-updates", &[]).await?;
            ctx.out.list(
                &v["versions"],
                None,
                &["platform", "agent_version", "devices"],
            );
        }
        AgentUpdatesCmd::Groups => {
            let mut v = c.get("agent-updates", &[]).await?["groups"].take();
            let groups = c.get("device-groups", &[]).await?;
            let named = output::rows(&groups, None).cloned().unwrap_or_default();
            for r in v.as_array_mut().into_iter().flatten() {
                let name = named.iter().find(|g| g["id"] == r["device_group_id"]);
                r["group_name"] = name.map(|g| g["name"].clone()).unwrap_or(Value::Null);
            }
            ctx.out.list(
                &v,
                None,
                &[
                    "device_group_id",
                    "group_name",
                    "mode",
                    "extra_delay_hours",
                    "pin_version",
                ],
            );
        }
        AgentUpdatesCmd::SetGroup {
            group,
            mode,
            extra_delay_hours,
            pin,
            no_pin,
        } => {
            let id = group_id(&c, &group).await?;
            let v = c.get("agent-updates", &[]).await?;
            let now = v["groups"].as_array().and_then(|l| {
                l.iter().find(|r| {
                    r["device_group_id"]
                        .as_str()
                        .is_some_and(|g| g.eq_ignore_ascii_case(&id))
                })
            });
            let body = rule_body(
                now,
                mode.as_deref(),
                extra_delay_hours,
                pin.as_deref(),
                no_pin,
            );
            let path = format!("agent-updates/groups/{}", seg(&id));
            c.call(Method::PUT, &path, &[], Some(&body)).await?;
            ctx.out.object(&body);
        }
        AgentUpdatesCmd::UpdateNow {
            version,
            devices,
            groups,
        } => {
            let body = json!({
                "version": version,
                "device_ids": devices,
                "group_ids": group_ids(&c, &groups).await?,
            });
            ctx.out.object(&c.post("agent-updates/now", &body).await?);
        }
        AgentUpdatesCmd::Halt { version, all, yes } => {
            let versions: Vec<String> = if all {
                confirm(
                    yes,
                    "Halt every agent release: no device gets an agent update until you resume one",
                    "halt",
                )?;
                let v = c.get("agent-updates", &[]).await?;
                let running: Vec<String> = v["releases"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["halted_at"].is_null() && r["expired"] != json!(true))
                    .filter_map(|r| r["version"].as_str().map(str::to_string))
                    .collect();
                running
            } else {
                version.into_iter().collect()
            };
            for v in &versions {
                set_halt(&c, v, "halt").await?;
                eprintln!("{v} halted");
            }
            if versions.is_empty() {
                eprintln!("no release to halt");
            }
        }
        AgentUpdatesCmd::Resume { version } => {
            set_halt(&c, &version, "resume").await?;
            eprintln!("{version} resumed");
        }
        AgentUpdatesCmd::Promote { version } => {
            let path = format!("agent-updates/releases/{}/promote", seg(&version));
            ctx.out.object(&c.post(&path, &json!({})).await?);
        }
        AgentUpdatesCmd::RolloutNow { version, yes } => {
            confirm(
                yes,
                &format!("Offer {version} to every device now, skipping the trial and stages"),
                "rollout",
            )?;
            let path = format!("agent-updates/releases/{}/rollout-now", seg(&version));
            ctx.out.object(&c.post(&path, &json!({})).await?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_rule_keeps_what_is_not_named() {
        let now = json!({"device_group_id": "g", "mode": "manual", "extra_delay_hours": 24,
                         "pin_version": "26.12.1"});
        assert_eq!(
            rule_body(Some(&now), None, None, Some("26.12.2"), false),
            json!({"mode": "manual", "extra_delay_hours": 24, "pin_version": "26.12.2"})
        );
        assert_eq!(
            rule_body(Some(&now), Some("default"), Some(0), None, true),
            json!({"mode": null, "extra_delay_hours": 0, "pin_version": null})
        );
        assert_eq!(
            rule_body(None, Some("paused"), None, None, false),
            json!({"mode": "paused", "extra_delay_hours": 0, "pin_version": null})
        );
    }
}
