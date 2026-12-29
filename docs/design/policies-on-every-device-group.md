# Policies on every device group

Design of one part of MyDM (found 24 Dec 2026 on the owner's server; built 27 Dec 2026 on `feature/policy-all-groups`, not reviewed by the owner yet). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). Guide: [WEB-ADMIN.md, A policy on every device group](../WEB-ADMIN.md#a-policy-on-every-device-group).

An admin's policy, such as an organization's own root CA, had to be assigned to each new device group by hand. Only the built-in **MyDM roots** and **MyDM connection** were on every group ([design](default-agent-policies.md#mydms-roots-on-every-device)). Now an admin can put any policy of their own on every device group.

<!-- toc:begin -->
**Contents**

- [How it works](#how-it-works)
- [Version, priority and exceptions](#version-priority-and-exceptions)
- [API](#api)
- [Security](#security)
- [Older agents and servers](#older-agents-and-servers)
- [Not covered](#not-covered)
<!-- toc:end -->

## How it works

- **A mark, not a new kind of assignment.** `policy_all_groups` (migration `20270101000100`) holds the policy with its version and priority, `policy_all_groups_exceptions` the groups left out. Each group still holds the policy as an ordinary row of `group_policy_assignments` and in its signed manifest. Sync, install plans, effective policy, downloads and rollouts read those, so none of them changed.
- **One signing path.** `policy::sign_group_assignments`, which signs every device group's manifest, adds the marked policies (`mdm-api/src/all_groups.rs` `with_marked`) before MyDM's own. Whoever signs a group and leaves one out gets it back at the version the group had.
- **New groups** get it when they are created through the API. Groups made by the setup steps or the first-run wizard, or changed by an older server, get it within a minute (`all_groups::sync`, run by `server_trust::spawn`).
- **Devices without a group** get it through the built-in group **Devices without a group**, which exists once MyDM has a root CA. Without that group they get nothing, as before.
- **User groups** never get it, and a marked policy can't be assigned to one: a policy goes to device groups or to user groups, not both.

## Version, priority and exceptions

- **Publishing moves nothing**, as with every assignment. An admin moves every group to a version, also back to an older one, in one transaction; each group gets a new manifest revision, so its history stays complete.
- **Rollouts still move groups one by one** (app updates and the other automatic versions). A version named in the signing call stays; only the priority is the mark's.
- **The version a new group gets** is the one the admin chose while any group is still on it, else the lowest version the groups have (`mdm_db::all_groups`). It is worked out when asked, never stored by a rollout, so a new group doesn't start on a version still being tried out.
- **Priority** is the same in every group, 10 unless set, between MyDM roots (−1000) and MyDM connection (1,000,000). A group's own policies win with a higher one.
- **Exceptions** are for a group that needs something else. A group that becomes one loses the policy; it can then be assigned by hand with its own version and priority, which later changes leave alone. A group that was an exception from the start keeps what it had. Taking the exception away gives the group the same as the others.
- **The group's own page** can't change such a policy: another version or priority answers `409` and names the policy's page. Leaving it out of the list keeps it, so scripts that send a whole list don't break.
- **Ending it** leaves the assignments as ordinary ones, so no device changes, or takes the policy off all groups but the exceptions (`?unassign=true`). A policy can't be deleted while it is on every group.
- **Drafts and stacked policies** work as elsewhere: only published versions are assigned, and a stacked policy can be put on every group.

## API

`GET`, `PUT` and `DELETE /api/v1/policies/{id}/all-groups`; `PUT` takes `version`, `priority` and `exceptions`, all optional. `GET /api/v1/device-groups/{id}/policies` adds `all_groups` when there are such policies, and policies carry `all_groups: true`. `mydmctl policies all-groups`, `all-groups-set` and `all-groups-end`.

## Security

Security path, owner's review needed: one request decides what every device gets.

- Reading needs `policy.view`, changing `group.assign`. Callers limited to some device groups are refused, since the change reaches groups outside their scope.
- MyDM's own policies (Settings, Drivers, roots, connection) are refused.
- Every change is audited as `policy.all_groups` or `policy.all_groups_ended`, besides one `device_group.assign_policies` per group; those of the minute round have the actor `system:all-groups`.
- Nothing changes until an admin uses it. No new key, signature or contract.

## Older agents and servers

Devices see ordinary signed manifests, so agents of any version work. An older server ignores both tables: the assignments stay as ordinary ones and new groups don't get the policy until the server is newer again.

## Not covered

- Every policy on every group, by platform or by name pattern: settings already apply only to their platforms.
- Trying out a version on some groups first is done by making them exceptions.
