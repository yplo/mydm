# Policy drafts and install plans

Design of the two open parts of the phase 1 policy store item (spec, 6 Dec 2026, **approved by the owner on 6 Dec 2026 with the recommended defaults**; part A built on branch `feature/policy-drafts`). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). It builds on [Policy model](policy-model.md) and step 3 and 4 of [Scalability: device-side decisions](scalability-device-side-decisions-queues-and-server-pools.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [A. Policy drafts](#a-policy-drafts)
  - [Behaviour](#behaviour)
  - [API](#api)
  - [Console and CLI](#console-and-cli)
  - [Failure cases](#failure-cases)
- [B. Install plans and short-lived approvals](#b-install-plans-and-short-lived-approvals)
  - [What it protects against](#what-it-protects-against)
  - [Setting `mdm.install_plan@1`](#setting-mdminstall_plan1)
  - [Device API](#device-api)
  - [Signed answer `plan_approval@1`](#signed-answer-plan_approval1)
  - [What the server checks](#what-the-server-checks)
  - [What the agent does](#what-the-agent-does)
  - [Older agents and older servers](#older-agents-and-older-servers)
  - [Failure cases](#failure-cases-1)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions (approved by the owner on 6 Dec 2026 as recommended, in bold)](#decisions-approved-by-the-owner-on-6-dec-2026-as-recommended-in-bold)
<!-- toc:end -->

## Why

- **Drafts:** today every save in the policy editor publishes a signed version, so a half-finished change reaches devices, and the built-in **Policy author** role (which may edit but not publish) has nothing it can save. A draft is the unpublished next version of one policy.
- **Install plans:** agents already merge their signed policies and report the merged-policy hash, and the Effective policy tab compares it. What is missing is the server's say *just before* a device installs a new package version: a rollout halted, an approval revoked, or a group moved since the device last synced. Today a device that holds an older policy (offline for days) installs what that policy names. The plan check lets the server refuse an install it no longer wants, without signing a policy per device.

## A. Policy drafts

### Behaviour

- One draft per policy at most, shared by everyone who may edit it (the last save wins, with `If-Match` so two editors don't overwrite each other silently). It holds the same body as a publish (`settings`, description, platforms) and the version it was started from (`base_version`).
- Saving a draft validates every setting against its schema and returns the problems, but **saves it anyway**, so work is never lost; publishing refuses a draft with problems.
- A draft never reaches a device, is not signed and is not in any manifest. The Effective policy tab and **Compare** can show the draft against the published version.
- **Publish draft** creates the next signed version exactly like today's publish (same checks, same server-filled fields), then deletes the draft. If another version was published since the draft's `base_version`, publishing answers `409` with both versions so the console opens **Compare** and the author merges; nothing is lost.
- **Versions MyDM makes by itself** (an app approved and added, an update rolled out, a block, a forced version; owner's case, 26 Dec 2026) don't outdate a draft: `policy::sign_policy_version` puts their change into it (`policy_drafts::carry`, a three-way merge per setting and field, audited `policy.draft_carried`) and moves its `base_version`. What the draft took out stays out. When both changed the same field, or both added the same app, the draft stays outdated and the author compares. Versions a person publishes, and drafts of stacked policies, are never merged.
- An app the draft takes out is still in the published version, so `GET /api/v1/apps` marks that policy `removed_in_draft`, and the policy's page keeps listing the app as **Removed when you publish**.

```mermaid
stateDiagram-v2
  state "up to date" as current
  [*] --> current: Save draft, save()
  current --> current: MyDM publishes a version, carry()
  current --> outdated: a person publishes, or the changes conflict
  outdated --> current: saved again on the latest version
  current --> [*]: published or discarded
  outdated --> [*]: discarded
```

- **Discard draft** deletes it. Archiving (deleting) a policy discards its draft.
- Audited: `policy.draft_saved` (once per editor per hour, so autosave doesn't flood the log), `policy.draft_published` (with the new version), `policy.draft_discarded`.
- Permissions: saving and discarding need `policy.edit` (Owner, Admin, Policy author); publishing a draft needs `policy.publish` (Owner, Admin), as publishing does today. Policies are not limited by device-group scopes today, and drafts follow the same rule.

### API

| Method and path | Permission | What it does |
| --- | --- | --- |
| `GET /api/v1/policies/{id}/draft` | `policy.view` | The draft with `base_version`, `updated_by`, `updated_at`, `problems`, `ETag`; `404` when there is none |
| `PUT /api/v1/policies/{id}/draft` | `policy.edit` | Save (`settings` as for `POST …/versions`, optional `base_version`); `If-Match` optional, `412` when stale; `201` for a new draft, `200` otherwise; answers the draft with `problems`, `warnings` and `outdated` |
| `DELETE /api/v1/policies/{id}/draft` | `policy.edit` | Discard |
| `POST /api/v1/policies/{id}/draft/publish` | `policy.publish` | Publish as the next version (body: optional `confirm_warnings`); `409` when `base_version` is not the latest, `400` with the first problem when invalid |

`GET /api/v1/policies` gains an optional `draft` object (`updated_by`, `updated_at`, `base_version`) per policy, so the list shows **Draft** pills. Additive (rule 1); no device API change. One migration: table `policy_drafts` (tenant, policy, body, base version, who, when, etag) with row-level security.

### Console and CLI

- The policy editor gets **Save draft** beside **Publish**; for a Policy author only **Save draft**. It opens the draft when there is one; a banner names the draft's author, age and base version, lists its problems, warns when it is outdated (use **Compare and merge**), and offers **Discard draft**. **Publish** with a draft open saves it and publishes it, closing it. Unsaved edits are autosaved as the draft 30 seconds after the last change. The Policies list shows a **Draft** tag.
- `mydmctl policies draft <policy> [-f settings.json]`, `draft-publish`, `draft-discard`.

### Failure cases

Draft of an archived policy: `404`. Draft larger than 4 MiB: `400`. Draft of a managed policy (`Settings:`, `Drivers:`, `Edges:`): refused, as editing them is. A setting type removed from the server since the draft was saved: listed in `problems`.

## B. Install plans and short-lived approvals

### What it protects against

A device about to install a **new package version** (desktop app, App Store app on request, app upgrade, Windows update, driver, Android app, agent update) asks the server whether that exact item is still wanted for it. The server answers with a signed list. It is not a second policy: it can only **narrow** what the signed policy allows, never add to it, so a stolen command key can at worst hold installs back.

### Setting `mdm.install_plan@1`

```json
{ "mode": "prefer", "approval_hours": 24 }
```

- `mode`: `off` (default, today's behaviour), `prefer` (ask when the server answers; when it can't be reached, go on within the signed policy, as offline-first requires), `require` (never install a new version without an approval; offline devices wait and report the item `pending`).
- `approval_hours` (1 to 168, default 24): how long an approval is good for.
- Removing an installed item, undo, reinstalling a version already installed, and installs a person asked for in the store under `prefer` are never held by the plan.

### Device API

`POST /device/v1/install-plans` (device credential):

```json
{
  "merged_policy_sha256": "…",
  "items": [
    { "kind": "app", "id": "<mdm.app_id or setting id>", "version": "1.2.3", "sha256": "…", "size": 123 },
    { "kind": "os_update", "id": "<update id>", "version": "<revision>", "sha256": null }
  ]
}
```

`kind`: `app`, `store_app`, `os_update`, `driver`, `android_app`, `agent`, `unknown` for any later kind (must-ignore). At most 200 items per plan.

### Signed answer `plan_approval@1`

An `envelope@1` of type `plan_approval`, signed with the **command key** (the key inventory already lists "per-device plan approvals" for it; both algorithms through `Signer::sign`):

```json
{
  "format": "plan_approval@1",
  "tenant_id": "…", "device_id": "…",
  "merged_policy_sha256": "…",
  "issued_at": "…", "expires_at": "…",
  "approved": [ { "kind": "app", "id": "…", "version": "1.2.3", "sha256": "…" } ],
  "held": [ { "kind": "app", "id": "…", "version": "1.3.0", "reason": "rollout_halted" } ]
}
```

`reason`: `stale_policy`, `not_approved`, `approval_revoked`, `rollout_halted`, `not_yet` (a later rollout phase, with `retry_after`), `wrong_architecture`, `quota`, `unknown`. Every item of the plan is in one of the two lists.

### What the server checks

1. **Merged hash:** the device's group manifest merged for its platform (the merge the agents run, `mdm_core::policy::merge`, already used by the Effective policy tab) must give the hash the device sent. The expected hash is cached per (tenant, group, manifest revision, platform), so a fleet in one group costs one merge. A mismatch holds every item as `stale_policy` and the agent syncs first.
2. **Each item:** it must be named by the merged policy with that version and hash, and its approval must still stand: `app_upstream_versions` not retired or withdrawn and the group's rollout phase reached (`deployments.rs`), `update_approvals` not revoked for the group, a driver approval still in force, an agent release still offered to the device (`/device/v1/agent-release` rules). Indexed lookups only; no catalog scan.
3. The answer and the plan's hash are stored as the device's latest plan (one row per device, upsert, for the console), not as history.
4. Rate limit: `install_plans.max_per_device_hour` (default 12). Above it the device gets `429` with `Retry-After` and, under `prefer`, goes ahead within its policy.

### What the agent does

Before installing new versions in a round, the agent collects them, sends one plan, verifies the answer (`TrustStore`, command key, its own device ID, same merged hash, not expired, every item it sent accounted for) and installs only `approved` items. `held` items are reported `pending` with the reason, never `failed` (rule 5). An approval is used for the round it was asked for; the next round asks again once it expires. The Windows/Linux agent and the Android agent both get it; FreeBSD through the shared Rust code.

### Older agents and older servers

- Older agents report the setting `unsupported` (compliant) and install as today.
- A new agent against an older server gets `404` on the endpoint: under `prefer` it goes ahead; under `require` it holds and reports `pending` with "the server does not check install plans", so an admin sees it at once.
- Nothing changes for devices whose policy doesn't carry the setting.

### Failure cases

Server unreachable: as the mode says. Answer signed by a key without the command role, for another device or another hash, or expired: discarded, treated as unreachable. Plan over 200 items: the agent splits it. Clock wrong: expiry is checked against the agent's time (`crate::clock::now`, contract §33).

## Build steps and exit tests

1. Drafts: migration, API, RBAC, console editor and banner, `mydmctl`, guide `docs/WEB-ADMIN.md`; test: a Policy author saves a draft, can't publish it, an Admin publishes it, a stale draft gets `409`, nothing reaches a device before publish.
2. Plans, server: contract section, `mdm_core::install_plan` (wire types, plan hash, approval checks) with test vectors, Java twin, endpoint with the hash cache, signing, rate limit; test with a halted rollout and a revoked update approval.
3. Plans, agents: Windows/Linux (`applications`, `store_app`, `app_upgrade`, `updates`, `driver_updates`, self-update) and Android (`applications`, self-update); e2e: `require` holds an install offline and after a halt, `prefer` installs offline.
4. Console: the device page shows the last plan and held items with reasons; the setting form comes from its schema.
5. Lab: one Linux VM and the emulator, `prefer` and `require`, with a rollout halted mid-way.

Security path (signed payload type, command key, enrollment-independent but install-gating): the owner reviews before merge.

## Decisions (approved by the owner on 6 Dec 2026 as recommended, in bold)

1. Drafts: **one shared draft per policy** / one per author.
2. Saving an invalid draft: **saved with its problems listed** / refused.
3. Install plans default mode: **`off`** / `prefer` for new policies.
4. Which installs ask: **every new package version** (apps, store apps, upgrades, Windows updates, drivers, agent updates) / only apps and Windows updates at first.
5. Signing key for approvals: **the command key** (already covers this in the key inventory) / a new `plan` role.
6. Build order: **drafts first** (no contract change), then install plans after the contract section is approved.
