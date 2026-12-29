# Policy model

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


A policy is a document with a name, a version number and a list of typed settings. Admins write it through schema-driven forms or as YAML, but it is stored and signed as canonical JSON (RFC 8785), so the signed bytes are the same on every platform. Once published, a version is never changed; edits always create the next version.

- **Settings are typed:** `password`, `screen_lock`, `firewall`, `wifi`, `app`, `os_update`, `registry` (Windows), `sysctl` and `file` (Linux), `restriction` (Android). Each type has a JSON Schema, so the console validates it before saving.
- **Platform filters:** each setting says which OS it applies to, so one policy can cover a mixed group.
- **Assignment:** policies attach to device groups and user groups with a priority. When two policies set the same value, the higher priority wins and the console shows the conflict.
- **Every device group:** an admin can put a policy on every device group, also those made later, with exceptions ([design](policies-on-every-device-group.md)).
- **Signing:** on publish, the server signs each policy version once with the tenant's policy signing key, naming the key version (`kid`); devices merge their groups' signed policies locally and the server verifies the result by hash (see Scalability). Agents refuse anything unsigned or older than what they already hold, which blocks downgrade attacks.
- **Staged rollout:** publish to a pilot ring first, then broad. Rollback means reassigning the previous version, which is just another signed publish.
- **Deleting:** a policy no device group has assigned can be deleted (`DELETE /api/v1/policies/{id}`, 3 Dec 2026). It is archived, not removed: its signed versions stay readable for group manifests, rollouts and history, its name is freed by renaming, and it can't be published, renamed or assigned again. The managed `Settings:` and `Drivers:` policies can't be deleted.
- **Compliance:** agents re-check every setting on a timer, fix drift, and report each setting's state. Reports queue locally when the server is unreachable.
- **Audit:** every publish, assignment and admin action is logged with who, when and a diff.

<!-- toc:begin -->
**Contents**

- [Compare and merge policies](#compare-and-merge-policies)
  - [Stricter wins](#stricter-wins)
- [Effective policy](#effective-policy)
<!-- toc:end -->

## Compare and merge policies

(Owner, 1 Dec 2026; console only, `console/src/policyCompare.tsx`, `policyMerge.ts`.) The console
compares two sources side by side: any policy version or any policy template (`schema/templates`,
including the bundled CIS templates). Settings are matched by `type` and `id` (missing id =
`default`); value, platforms and scope are compared as canonical JSON, so key order never counts.
Each setting is *same*, *different*, *left only* or *right only*. The admin picks left, right or
leave out per setting (presets: union with left or right winning, one side only, common only); a
choice for a side that lacks the setting counts as leave out. The result is published through the
existing endpoints as a new policy (`POST /policies`, then `POST /policies/{id}/versions`) or as the
next version of an existing, non-managed policy, so it is signed, validated against the setting
schemas and audited like any edit. No server or device change: older agents see an ordinary policy
version. Not yet: merging more than two sources at once.

### Stricter wins

(Asked for by the owner, 7 Dec 2026, with the NIST and PCI DSS templates; console only,
`console/src/policyStrict.ts`.) A preset that merges value by value. The device merge is unchanged: it
still goes by priority and never compares strictness.

- **What is stricter is in the setting schemas**, as annotations that don't change validation.
  `x-merge` on a type lists the fields two settings must share to be merged (a service's `name`, a
  group policy's `scope`; an empty list for none); without it a type is only chosen as a whole.
  `x-key` on a list names the fields that tell its entries apart. `x-stricter.order` on a field is
  `higher`, `lower`, `on`, `off`, `union`, `user_rights`, `audit`, `checks`, `ask`, or the values from
  weakest to strictest (several lists where they can't be compared with each other). `weakest` and
  `strictest` name values outside the order, such as 0 for "never".
- **Matching:** same type, scope, platforms and `x-merge` fields, whatever the ID; the result keeps the
  left ID. Settings for different platforms are never merged: both stay, the second with a new ID.
  Compliance profiles always stay side by side.
- **`checks`** (registry, policy values, sysctl): the value that meets every compliance rule of both
  sides wins over one that doesn't; when both meet them, `at_least`, `at_most` and `between` give the
  direction. An exact value that only one side asks for decides nothing.
- **Never guess:** anything else is `ask`, and the person picks. Firewall rules are always `ask`, since
  a rule may open a port.

A new setting type that limits something gets these annotations; a test checks that every order is
known and every listed value exists.

**Export for review:** a policy's or template's settings, a comparison and a merge result export to
CSV (RFC 4180, UTF-8 with BOM, formula-like text prefixed with `'`) or `.xlsx` (written in the
browser by `console/src/sheet.ts`: stored zip, inline strings, frozen and filterable header), one row
per field with the schema's title, platforms and framework references (CIS in its own column);
compliance profile rules one row each.

## Effective policy

(Owner, 5 Dec 2026; `mdm-api` `effective.rs`, console `effectivePolicy.ts`, `effectivePolicyView.tsx`.)
When a group has several policies, admins need to see what the devices end up with and why. The
**Effective policy** tab on a device and on a device group shows the merge result:

```mermaid
flowchart LR
    A[Admin assigns policy versions<br/>with priorities to a group] --> M[Signed group manifest<br/>revision N]
    M --> D[Agent: verify, merge for its platform,<br/>apply, report merged hash and states]
    M --> S[Server: same merge per platform<br/>MergedPolicy::trace]
    S --> W[Kept setting<br/>source policy, version, priority]
    S --> L[Overridden values<br/>source and reason]
    S --> O[Settings for other platforms]
    D -- merged hash and per-setting state --> C{Device view:<br/>hash equal?}
    S -- expected hash --> C
    C -- yes --> IS[In sync]
    C -- no --> NA[Not yet applied]
    C -- no hash --> NR[Not reported]
```

- **Same merge as the agents.** The server reads the group's latest signed manifest and the policy
  versions it names (the stored envelopes), and runs `mdm_core::policy::merge` for one platform, so
  the result and its hash are exactly what an agent of that platform computes. The explanation is
  `MergedPolicy::trace()`: each kept setting with the settings it overrode (best first) and an
  `OverrideReason` (`lower_priority`, `tie_broken_by_policy_id`, `same_policy`; unknown values map
  to `unknown`). `merge` itself is unchanged, so agents and hashes are not affected.
- **Traced to the base policy and version.** Every kept setting carries `source`: policy id and
  name, the assigned version, the priority, the policy's latest version (to flag an assignment
  behind the latest), and whether it is the group's managed Settings policy or a deleted
  (archived) policy. Every overridden value carries the same `source` plus its `reason`. Settings
  left out because they name only other platforms are listed apart (`other_platforms`) with their
  source; each assigned policy gets counts of settings kept, overridden and for other platforms.
- **Group view:** `GET /api/v1/device-groups/{id}/effective-policy?platform=windows|linux|android`
  (`group.view`); without `platform` it uses the platform most of the group's active devices run
  (Windows when it has none) and returns `device_counts` per platform.
- **Device view:** `GET /api/v1/devices/{id}/effective-policy` (`device.view`) merges for the
  device's own platform and group, adds each setting's state from the device's latest report
  (`reported`), and `device.in_sync`: whether the merged hash the device last reported equals the
  expected one. A device that never reported a hash gets `null` ("not reported", never "out of
  sync"; AGENTS.md rule 5).
- **Field history** (owner, 5 Dec 2026): each setting's **History** shows its fields across every
  version of the policy it comes from. `GET /api/v1/policies/{id}/setting-history?type=&id=&scope=`
  (`policy.view`) returns the setting in every version, newest first (`setting: null` where a
  version lacks it); the type matches with or without its major, as in the merge. The console
  (`fieldHistory`, `foldedVersions`, `visibleRows` in `effectivePolicy.ts`) flattens each version
  into fields, marks a field where it differs from the next older version, and opens folded on the
  version in effect and the one before it; unfolding shows all versions, including newer
  unassigned ones. Loaded only when opened. Policy versions and manifests are never pruned (the
  nightly cleanup only deletes content-store files that no live version references), so the
  history is always complete.
- Both respect a token's device-group scope (404 outside it). Read-only and computed per request:
  no table, no migration, no device or contract change.
- The group answer's `devices` says which merged policy the group's devices of that platform hold
  (11 Dec 2026): counts `in_sync`, `not_yet_applied` and `not_reported`, and `held`, one entry per
  reported `merged_policy_sha256` (current ones first, then the most held, no hash last) with
  its count and, with `device.view`, up to 50 devices (id, host name, last report). The server
  knows only the current merge, so an older hash is shown as older, not traced to a version.
- **Devices with user groups** (27 Dec 2026, [User groups](user-groups.md)): each device is
  measured against the merge of every group it gets policies from, its device group and its
  person's user groups. `devices.expected` lists the different merged policies the devices should
  hold (`sha256`, how many hold it, don't yet, or haven't reported) with the sets of groups that
  add up to each (`groups`: `device_group`, `user_groups`, `count`). User groups without policies,
  and people of agents older than 26.12.17, lead to the device group's own.
  - A hash can be right for one device and out of date for another whose person left a user group.
    `held` then has two entries for it, one with `current: true`.
  - `?user_groups=<id>,<id>` on the group view merges those user groups in, so each setting names
    the user group it comes from. Only a set that a device of the group and platform has is
    answered, everything else is a `404`: a caller limited to some device groups can't use it to
    read a user group that reaches none of their devices.
  - `GET /api/v1/user-groups/{id}/effective-policy` has the same `devices` for the devices the user
    group reaches, across device groups. Its `sha256` is that of the group alone, which no device
    with policies of its own should hold; `devices.expected` has theirs.
  - **Cost:** one query for the devices and their groups, one read of each group's manifest and
    policy versions, and one merge per different set of groups that have policies (`Merges` in
    `effective.rs`), however many devices there are. Nothing is stored.