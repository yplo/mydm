# User groups: policies that follow a person

**Status:** the owner approved building it on 24 Dec 2026. Steps 1 and 2 are on branch `feature/user-groups`; merged 25 Dec 2026. Step 3, the daily check at the directory, is written on branch `feature/directory-group-check` (27 Dec 2026): not compiled or tested yet, and the owner's security review is open. Security path: who a device belongs to, and which groups the identity provider names, then decide which policies the device gets.

It fills in "Groups to policies" of [OIDC user enrollment and group-based policies](oidc-user-enrollment-and-group-based-policies.md) and the "Later" item of [Device users](device-users.md).

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [What is already there](#what-is-already-there)
- [How it works](#how-it-works)
  - [Data](#data)
  - [Which groups a device is in](#which-groups-a-device-is-in)
  - [Rules for user groups](#rules-for-user-groups)
  - [When something changes](#when-something-changes)
  - [The daily check at the directory](#the-daily-check-at-the-directory)
  - [Who may do it](#who-may-do-it)
- [Console and command line](#console-and-command-line)
- [Rolling back the server](#rolling-back-the-server)
- [As built](#as-built)
- [Not covered](#not-covered)
- [Tests](#tests)
- [Build steps](#build-steps)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## Goal

An admin gives the group "Accounting" its apps, web apps and settings once. Every device whose device user is in Accounting gets them, whatever device group it is in, and loses them when the person leaves Accounting or the device goes to somebody else. The members come from the identity provider's groups, or are picked by hand.

## What is already there

- Every agent merges **several** group manifests by priority (contract §5.3). The server sends one today, for the device's own group.
- The signed group list (`group_membership@1`, contract §7, since 26.12.17) tells a device which groups it is in now, so it drops the policies of a group it left.
- `devices.primary_user_id` names the device user, and `end_users.idp_groups` holds the groups from that person's last sign-in through the sign-in broker.

So **no contract change and no agent change** is needed: a user group's policies travel as one more ordinary group manifest.

## How it works

```mermaid
flowchart LR
  I[Identity provider groups] -->|mapping| U[User group]
  H[Members picked by hand] --> U
  U --> P[Device user]
  P -->|owns| D[Device]
  G[Device group] --> D
  U -->|policies| M[Merge on the device, highest priority wins]
  G -->|policies| M
```

### Data

One migration, only adding:

- `device_groups.kind`: `device` (default) or `user`. A user group is a row there, so manifests, assignments, signing, history and rollback work as they are, and no second set of tables is needed.
- `user_group_members` (`group_id`, `end_user_id`, who added them and when): members picked by hand.
- `identity_group_mappings` (`provider_id`, `claim_value`, `group_id`): which group of the identity provider fills which user group. A group nobody mapped is ignored, so an identity provider can never make a group in MyDM.

Membership is **worked out when it is needed** (picked by hand, or mapped from `idp_groups`) and never stored a second time. Disabled people are in no group.

### Which groups a device is in

`mdm_db::root_policy::policy_group` answers with one group today. A new `policy_groups(device)` answers with the list: the device's own group first, then the user groups of its device user. Everything that asks today moves to it in the same change, or the parts disagree about what a device may have: sync, install plans, `effective.rs`, `content::may_download`, `wsus::device_for_client`, `user_signin::merged_setting` and the agent update rollout. A test compares all of them for one device in three groups.

No user groups for:

- devices without a device user, and kiosks or shared devices, which have none;
- **agents older than 26.12.17**: they don't read the group list, so they would keep a person's policies for ever after the person changed. The console says so on the device's page, and compliance doesn't count it against the device.

### Rules for user groups

- **What they can't carry:** the policies MyDM keeps itself (roots, MyDM connection, group settings, drivers, default agent policies) stay with the device group. So do setting types that are about the machine and not its user: disk encryption, agent protection and settings, update sources, server access, removal requests, kiosk, sign-in, local administrators and device naming (the server names devices by their device group). The schema says so (`x-user-groups: false`), and publishing refuses them with the reason.
- **One version per policy:** a policy is attached to device groups or to user groups, not to both, and in user groups always at one version. The merge would otherwise mix two versions of the same policy. To use one policy in both, stack a second one on it ([Policy stacking](policy-stacking.md)).
- **Priority** decides as always. The console proposes 200 for user groups and 100 for device groups, so the person's setting wins; a hardening policy that must win gets a higher number. The device's **Effective policy** names the group each setting came from.
- **App versions:** the update engine treats a user group as a group of its own, with its own pin and delay. An app named by both a device group and a user group follows the winning setting.

### When something changes

| Change | What happens |
| --- | --- |
| The person signs in again through the broker | `idp_groups` is replaced, the person's devices are nudged |
| Members or a mapping are changed in the console | The devices concerned are nudged |
| The device gets another device user, or none | That device is nudged; the old person's policies go in the same round |
| The person is disabled or deleted | As for no device user |
| A user group is deleted | Refused while policies are attached, like a device group |

Settings that go are undone as for any setting dropped from a policy, and apps are uninstalled only where **Uninstall when this setting is removed** is on. The page that changes members shows before saving how many devices gain and lose policies.

**Leaving a group at the identity provider** is seen at the person's next sign-in, since MyDM learns groups then. For Microsoft Entra ID the [daily check](#the-daily-check-at-the-directory) sees it within a day, once an Owner turns it on. The console shows the age of a person's groups, and the setting `identity.groups_max_age_days` (default 0, never) can make mapped memberships lapse when neither confirmed them. Members picked by hand never lapse.

### The daily check at the directory

`mdm-api/src/directory_groups.rs` (the round, `/api/v1/directory-groups/check`), `mdm_db::directory_check` (lease, who is due, what an answer changes) and the Graph calls in `oidc.rs`, which a sign-in with too many groups uses too. Migration `20270101000200`.

**When it runs.** Off by default: the setting `identity.groups_check_daily` (Owner). It needs an OpenID Connect provider whose people are named by Entra tenant and object ID, one tenant (from the issuer's address or the Graph tenant ID; two that differ are refused), and a client secret or client certificate. It asks only the provider's own Graph address, in the app registration's own name.

**Who is asked about.** Device users with a subject `oid:<tenant>:<object id>` of that tenant who aren't disabled. **Not console accounts:** their role is worked out at each sign-in and their sessions are short. Not people of a SAML provider or named by `sub`, since Graph can't be asked about them.

**One round** (`Round::walk`): people one after the other, at most ten a second. For each, `transitiveMemberOf` with all its pages, and whether the account is enabled.

```mermaid
stateDiagram-v2
  [*] --> Due: next_at reached, or Check now
  Due --> Running: claim() takes the lease
  Running --> Completed: everybody asked
  Running --> Stopped: permission, token, busy, unreachable, off or error
  Running --> Due: server gone, lease ran out
  Stopped --> Running: an hour later, with the people not asked yet
  Completed --> Due: a day after the round started
```

| Answer | What happens |
| --- | --- |
| A complete list | Object IDs in `idp_groups` are replaced. Other values (app roles, groups sent by name) stay: Graph's list says nothing about them. Devices whose user groups with policies differ are told to sync |
| Person not found (`404` with Graph's own code `Request_ResourceNotFound`) | Marked `missing`. At the end of the round their groups are emptied, app roles included |
| Many people not found: nobody at all was found, or more than five and more than a fifth of all would lose groups | Nothing is emptied; the console says so (`many_missing`). More likely the wrong tenant than people leaving |
| Account disabled at the directory | Shown on the person's page. Groups are what the directory says; MyDM doesn't disable anybody |
| `429`, `503`, `504` | Waits as `Retry-After` says (without it 10, then 20 and 40 seconds). After four tries, or when asked to wait over five minutes, the round stops |
| `401` | One new token, then the round stops |
| `403` | The round stops and the console names the permissions to grant. A refusal only of the account question goes on without it |
| Anything else: another error, no list, more pages than are read, a next page at another address | Nothing changes for the person. Five in a row stop the round |

**An error never empties anybody's groups**: only a complete list or Graph's own "not found" changes anything. A sign-in while the round runs is newer and wins.

**Age.** The check doesn't touch `groups_synced_at` (the last sign-in) but sets `groups_checked_at`. `identity.groups_max_age_days` counts the newer of the two for object IDs, and only the sign-in for the other values, which nobody confirmed since.

**Several servers.** The round is held by a lease in the row (`lease`, 15 minutes, renewed as it goes), not by a database lock: a round over thousands of people takes many minutes, and a lock would keep one of the few connections for all of it. A server that stopped in the middle is replaced once the lease ran out, and the round goes on with the people not asked yet.

**Audit.** One entry per round (`identity.groups_check`, by `system:directory`) with the counts, the problem and up to 200 people whose groups changed; a round that keeps stopping for the same reason says so once. **Check now** (`user.manage`, not for admins limited to device groups) is `identity.groups_check_start`.

**Agents** need nothing: they get another signed group list, as when a person signs in.

### Who may do it

- Members and mappings: `user.manage`. Attaching policies: `group.assign`, as for device groups.
- **Changing who owns a device can now change its policies.** Helpdesk may assign devices today, so a Helpdesk account could give a device to a person whose group has laxer rules. Assigning a device to somebody whose user groups carry policies therefore also needs `group.assign`, unless an Owner allows it for Helpdesk with the setting `identity.helpdesk_assigns_group_users` (off by default). The error names the groups.
- Admins limited to some device groups can't edit user groups or their policies, since those reach devices outside their groups.
- Audited: `user_group.create`, `.update`, `.delete`, `.members`, `.mapping`; `device.assign_user` also names the groups gained and lost.

## Console and command line

- **Device users → Groups:** list, members, mappings (with the group values seen at sign-ins to pick from), policies, and the devices reached.
- A policy's **Groups** tab lists device groups and user groups apart. The device's page lists the user groups it gets policies from.
- `mydmctl user-groups` with `list`, `show`, `create`, `members`, `map`, `delete`.
- API: `/api/v1/user-groups`, additive. `/api/v1/device-groups` leaves user groups out, so scripts written for it don't find groups they don't expect.

## Rolling back the server

The previous release ignores `kind` and shows user groups as ordinary device groups without devices. It signs lists with the device's own group only, so devices drop the user groups' policies until the server is updated again. This goes into the upgrade notes.

## As built

Where the code differs from the text above, or fills in what it left open:

- `mdm_db::user_groups::device_groups_sql` is the one query for "which user groups does this device get policies from". `policy_groups` reads it, and so do the queries that go from devices to assignments: compliance by framework, a branch site's content, the App Store's unapproved apps and app inventory for app control.
- `identity_group_mappings` has no `provider_id`: a tenant has one identity provider.
- The rules for user groups are checked where assignments are signed (`mdm_api::user_groups::sign`), so app rollouts and force installs pass them too. Attaching a version to one user group signs the other user groups that hold the policy at that version, in one transaction.
- **App updates:** since a policy has one version in all user groups, automatic rollouts to it follow the rule (pin, delay) of the oldest user group that has it. A policy only one user group has keeps its own rule.
- **Members and mappings of a group that carries policies** need `group.assign` as well, unless the Owner setting allows Helpdesk. Adding a person to such a group hands out its policies just as giving them a device does.
- **Effective policy of a device group** counts a device as in sync when it holds what it should hold itself, its person's user groups included. It lists the different merged policies the devices should hold and the groups each comes from, and a user group's own view does the same for the devices it reaches ([Effective policy](policy-model.md#effective-policy)).
- Certificates for company Wi-Fi are kept while a user group's policy asks for them.
- A person's page doesn't show the age of their groups yet; the user group's page does.

## Not covered

- Settings that differ per person on a shared device. A policy still applies to the whole device.
- Access rules of the mesh network and USB exceptions per user group; both can use the same groups later.
- Groups inside groups.

## Tests

- Database: membership by hand, by mapping, both, a disabled person, two providers with the same group value, another tenant's groups.
- Flow test with a real agent core: a device in one device group and two user groups; priority both ways; the person leaves a group; the device changes hands; an agent of 26.12.16 gets no user group.
- Content: a file named only by a user group's policy can be downloaded by its devices and by no others.
- Daily check (`mdm-device/tests/directory_groups_flow.rs`, a mock directory and Graph): leaving and joining a group, app roles kept, paging, `429`, `403`, `401`, `500`, a foreign `404`, half a list, people gone, a round that goes on, one entry per round, age, permissions, two servers.
- Permissions: Helpdesk assignment refused and allowed; a scoped admin refused.
- Lab: Windows 11 and Ubuntu with Keycloak groups through the sign-in broker, and the API 35 emulator with a person set by hand.

## Build steps

1. `kind`, members by hand, `policy_groups` everywhere, rules at publish, console and command line.
2. Mapping of identity provider groups, age and lapse.
3. A daily check of groups through Microsoft Graph, as its own change: [The daily check at the directory](#the-daily-check-at-the-directory).

## Decisions for the owner

1. **Policies through user groups in this way.** Recommended: yes, since every supported agent can already do it.
2. **Only on agents from 26.12.17.** Recommended: yes; older ones can't let go of a person's policies.
3. **Machine settings stay with device groups.** Recommended: yes, with the list above.
4. **Helpdesk assigning devices to people in groups with policies.** Recommended: refused until an Owner turns it on.
5. **Groups from the identity provider that nobody confirmed for a while.** Recommended: keep them, show their age, and let an admin set a limit.
