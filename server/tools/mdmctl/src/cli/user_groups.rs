// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl user-groups`: groups of device users whose policies follow them to their devices
//! (docs/design/user-groups.md), over `/api/v1/user-groups`.

use super::*;

#[derive(Subcommand)]
pub enum UserGroupsCmd {
    /// Every user group with its people, devices and policies counted.
    List,
    /// One group: who is in it and why, and the devices it reaches.
    Show { group: String },
    Create {
        name: String,
        #[arg(long)]
        description: Option<String>,
    },
    /// Replace the people picked by hand (usernames or IDs; none empties the list). People the
    /// identity provider's groups bring stay.
    Members {
        group: String,
        users: Vec<String>,
        /// Only show which devices would gain or lose the group's policies.
        #[arg(long)]
        dry_run: bool,
    },
    /// Replace the identity provider's groups that fill it (as the provider sends them; Entra ID:
    /// object IDs; none removes them all).
    Map {
        group: String,
        values: Vec<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Groups of the identity provider seen at sign-ins, to map from.
    IdentityGroups,
    /// The daily check of people's groups at Microsoft Entra ID: how the last round went, or with
    /// --now a new one at once.
    DirectoryCheck {
        #[arg(long)]
        now: bool,
    },
    /// The policies attached to a group.
    Policies { group: String },
    /// Replace the attached policies: `POLICY[@VERSION][:PRIORITY]` as in `groups assign`.
    Assign {
        group: String,
        policies: Vec<String>,
    },
    /// Delete a group without policies (its people and their devices stay).
    Delete {
        group: String,
        #[arg(long)]
        yes: bool,
    },
}

async fn id_of(c: &Client, g: &str) -> Result<String> {
    resolve(c, g, "user-groups", "name", "user group").await
}

const POLICY_COLUMNS: &[&str] = &["policy_id", "policy_name", "version", "priority"];

pub async fn run(ctx: &Ctx, cmd: UserGroupsCmd) -> Result<()> {
    let c = ctx.client()?;
    let put = |path: String, body: Value| {
        let c = &c;
        async move { c.call(Method::PUT, &path, &[], Some(&body)).await }
    };
    match cmd {
        UserGroupsCmd::List => {
            let v = c.get("user-groups", &[]).await?;
            ctx.out.list(
                &v,
                None,
                &["id", "name", "member_count", "device_count", "policy_count"],
            );
        }
        UserGroupsCmd::Show { group } => {
            let id = id_of(&c, &group).await?;
            let v = c.get(&format!("user-groups/{}", seg(&id)), &[]).await?;
            ctx.out.object(&v);
        }
        UserGroupsCmd::Create { name, description } => {
            let body = json!({"name": name, "description": description});
            ctx.out.object(&c.post("user-groups", &body).await?);
        }
        UserGroupsCmd::Members {
            group,
            users,
            dry_run,
        } => {
            let id = id_of(&c, &group).await?;
            let mut ids = Vec::new();
            for u in users {
                ids.push(end_user_id(&c, &u).await?);
            }
            let body = json!({"user_ids": ids, "dry_run": dry_run});
            let path = format!("user-groups/{}/members", seg(&id));
            ctx.out.object(&put(path, body).await?);
        }
        UserGroupsCmd::Map {
            group,
            values,
            dry_run,
        } => {
            let id = id_of(&c, &group).await?;
            let body = json!({"values": values, "dry_run": dry_run});
            let path = format!("user-groups/{}/mappings", seg(&id));
            ctx.out.object(&put(path, body).await?);
        }
        UserGroupsCmd::IdentityGroups => {
            let v = c.get("identity-groups", &[]).await?;
            ctx.out.list(&v, None, &[]);
        }
        UserGroupsCmd::DirectoryCheck { now } => {
            let v = if now {
                c.post("directory-groups/check", &json!({})).await?
            } else {
                c.get("directory-groups/check", &[]).await?
            };
            ctx.out.object(&v);
        }
        UserGroupsCmd::Policies { group } => {
            let id = id_of(&c, &group).await?;
            let path = format!("user-groups/{}/policies", seg(&id));
            let v = c.get(&path, &[]).await?;
            ctx.out.list(&v, Some("assignments"), POLICY_COLUMNS);
        }
        UserGroupsCmd::Assign { group, policies } => {
            let id = id_of(&c, &group).await?;
            let mut list = Vec::new();
            for spec in policies {
                list.push(assignment(&c, &spec).await?);
            }
            let path = format!("user-groups/{}/policies", seg(&id));
            let v = put(path, json!({"assignments": list})).await?;
            ctx.out.list(&v, Some("assignments"), POLICY_COLUMNS);
        }
        UserGroupsCmd::Delete { group, yes } => {
            let id = id_of(&c, &group).await?;
            confirm(yes, &format!("Delete user group {group}"), "delete")?;
            let v = c.delete(&format!("user-groups/{}", seg(&id))).await?;
            ctx.out.object(&v);
        }
    }
    Ok(())
}
