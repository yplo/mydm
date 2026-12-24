# Policy stacking and exceptions

Spec, 21 Dec 2026, asked for by the owner with the untrusted device template ("Allow stacking of policies, so that exceptions modifies another template, or stack multiple policies into one. Also add unified template combining multiple platforms"). **Approved by the owner on 21 Dec 2026 ("Approve all"), with the recommended defaults; built on branch `feature/untrusted-template`.** It builds on [Policy model](policy-model.md) and [Policy drafts and install plans](policy-drafts-and-install-plans.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [What a stacked policy is](#what-a-stacked-policy-is)
- [Layers](#layers)
- [Exceptions](#exceptions)
- [Resolving a stack](#resolving-a-stack)
- [When a base changes](#when-a-base-changes)
- [Compliance checks of relaxed values](#compliance-checks-of-relaxed-values)
- [Storage, API, console and CLI](#storage-api-console-and-cli)
- [Devices and older agents](#devices-and-older-agents)
- [Failure cases](#failure-cases)
- [The untrusted device template](#the-untrusted-device-template)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions (recommended in bold)](#decisions-recommended-in-bold)
<!-- toc:end -->

## Why

Devices merge the policies of their group by priority, and the winner keeps **the whole setting** of its type, id and scope (`mdm_core::policy::merge`, contract §5.3). So loosening one value of a hardened template means copying the whole setting it lives in (about 210 group policy values in one CIS setting) into a policy of higher priority, and keeping that copy up to date by hand whenever the template changes. Admins also want one policy built from several (a template, a company baseline and their own additions), not five policies with priorities they have to keep in order.

## What a stacked policy is

A policy is either **plain** (a list of settings, as today) or **stacked**: its source is an ordered list of layers, bottom to top. When the policy is published, the server **resolves** the layers into one list of settings and publishes that as an ordinary signed version. Everything downstream (signing, manifests, the device merge, the Effective policy tab, compliance) sees a normal policy version. Stacking happens on the server, before signing, so agents and the frozen wire contract don't change.

```mermaid
flowchart LR
    T[Template<br/>untrusted-device] --> R
    P[Policy<br/>Company baseline v7] --> R
    O[Own settings] --> R
    E[Exceptions<br/>camera on, Remote Desktop for IT] --> R
    R[Server resolves the stack<br/>mdm_core::policy_stack::resolve] --> V[Signed policy version<br/>ordinary policy@1]
    V --> G[Group manifest] --> D[Agents: unchanged]
```

## Layers

| Layer | What it brings | Version |
| --- | --- | --- |
| `template` | The settings of a template in `schema/templates` | The template as this server ships it, recorded by its SHA-256 |
| `policy` | The settings of another policy's published version | Pinned to a version, or following the latest (see "When a base changes") |
| `settings` | The stacked policy's own settings | Part of the policy |
| `exceptions` | Changes to what the layers below set | Part of the policy |

- A higher layer's setting with the same type, id and scope **replaces** a lower one whole, the same rule as the device merge. Settings with different identities add up. Exceptions change instead of replacing.
- Layers may be for different platforms. A setting keeps its `platforms`, and the policy's platforms are the union, so one stacked policy can carry Windows, Linux, FreeBSD and Android settings (the **unified template** asked for). Each device's merge already drops other platforms' settings.
- A stack can include stacked policies. They count with their resolved settings, cycles are refused, and a stack can be at most 8 layers deep.
- The group's managed policies (`Settings: <group>`, `Drivers: <group>`, MyDM roots) can't be layers: they are kept by the server for one group.

## Exceptions

An exception names one setting of the layers below (type, id, scope) and says what changes. Every exception carries a **reason**, which goes into the audit log and is shown in the console.

| Operation | Meaning | Example |
| --- | --- | --- |
| `remove` | Leave the whole setting out. The agent puts back what it changed | Spooler service unmanaged again |
| `fields` | A JSON merge patch (RFC 7396) on the value: a field set to `null` is left out, other values replace | `{"usbFileTransferDisabled": null}` |
| `remove_entries` | Leave out list entries, named by the list's `x-key` fields | A group policy value by `key` and `name`, a user right by `right` |
| `add_entries` | Add or replace list entries (same keys) | Let the IT group sign in through Remote Desktop |

- The list keys come from the setting schemas' `x-key` annotations, which "Stricter wins" already uses. A list without `x-key` can only be replaced whole with `fields`. The build adds `x-key` where the hardening templates need it (group policy values, user rights, audit subcategories, sysctl values, security options).
- After the exceptions are applied, every setting must still validate against its schema. A setting whose required list is left empty (a group policy setting with no value left) is dropped, as `remove` would.
- An exception names its target by identity, not by position, so it keeps working when the template gains or loses other values.

## Resolving a stack

`mdm_core::policy_stack::resolve(layers) -> Resolved` is pure and deterministic (no database, no clock). It returns the settings, and for each setting a **trace**: the layer it came from, the layers it replaced, and the exceptions that changed it. It lives in `mdm-core` so `mdm-api`, `mydmctl` and tests share it. The console asks the server for previews and never resolves on its own.

Publishing a stacked policy:

1. `mdm-api` loads each layer (template file, the policy version), resolves the stack and validates the result like any publish (`check_settings`, the publish-time stamps such as app details and image references).
2. It writes the version through the one publish path (`publish_in`), with the stack and the exact versions and hashes it was resolved from.
3. The audit entry lists the layers and every exception with its reason.

## When a base changes

- **Pinned** (default): a `policy` layer names a version. A new version of the base changes nothing until someone moves the pin.
- **Latest:** when the base publishes a new version, or a server upgrade ships a changed template, the server resolves the stack again and saves the result as the stacked policy's **draft** (never published by itself). The console marks the policy "base changed", shows **Compare** between the published version and the draft, and an admin publishes it. Exceptions whose target is gone are listed as **stale**.
- **Refresh dependent policies** (owner, 21 Dec 2026): on a policy or template that others build on, one action brings every stacked policy built on it up to date. It also runs from the publish dialog of the base, which offers "Also refresh the N policies built on this one". The admin picks which dependents to include (all are ticked), whether pinned ones move their pin to the new version (default: only those following latest), and whether to publish them or leave them as drafts (default: drafts). It works through the dependents in order, a stack before the stacks built on it, so a change goes all the way up in one step. It shows a preview first: per policy, the settings that change, exceptions that went stale and the groups that will receive it. It runs as a job (`POST /api/v1/policies/{id}/refresh-dependents` → `202` with the job; needs `policy.edit`, and `policy.publish` to publish). Each dependent is published through the normal publish path and audited as its own version with "refreshed from <base> v<n>". A dependent with a stale exception or a problem is skipped and listed, and the others go on. A dependent whose draft someone else is editing is skipped, so nothing is overwritten. `mydmctl policies refresh-dependents <id> [--publish] [--move-pins]`.
- A plain policy or template that other stacks use shows **Used by** with their names. Archiving it warns, and the stacks keep their pinned version, since published versions are never deleted.

## Compliance checks of relaxed values

A hardening template's compliance profile still tests the values an exception relaxes, so the device would show as failing for a choice the admin made. When resolving, the server turns off by tailoring every rule of a compliance profile in the stack whose `remediation` sets a field or entry that an exception removed or changed, with the reason "Relaxed by exception: <reason>". The Compliance page shows these rules as tailored and names the exception, so a relaxed device is compliant with the stack it has.

## Storage, API, console and CLI

- **Migration** (additive): `policies.stack jsonb null` (the source of a stacked policy and its draft), `policy_versions.stack jsonb null` with the resolved-from record, and `policy_stack_bases (policy_version_id, kind, base_policy_id, base_version, template_id, template_sha256)` for "Used by" and the base-change check. Row-level security as every tenant table.
- **API** (existing permissions): `POST /api/v1/policies` and `POST /api/v1/policies/{id}/versions` and drafts accept `stack` instead of `settings` (rule 1: a new optional field); `POST /api/v1/policy-stacks/resolve` previews a stack with its trace and problems (`policy.view`); `GET /api/v1/policies/{id}/used-by` (`policy.view`). Exceptions with no reason are refused.
- **Console:** the policy editor gets a **Layers** section (add a template or policy, order, pin or follow latest) and an **Exceptions** list. The resolved settings show where each value comes from. Every setting has **Relax…**: tick the fields or entries to leave out, give a reason, and it adds an exception. On the Effective policy tab, **Relax…** on a setting adds the exception to the stacked policy it came from, or offers to make a stacked copy of a plain policy or template. **Start from a template** can start a stacked policy, which keeps following the template, instead of a copy.
- **Seeing stacks and their dependencies in the console** (owner, 21 Dec 2026): the Policies list marks stacked policies with a **Stacked** badge and the number of layers and exceptions, and policies or templates that others build on with **Used by N**; filters **Stacked**, **Used by others** and **Base changed**. A policy's page has a **Dependencies** tab: what it is built from (each layer with its version, pinned or latest, and whether a newer one exists) and what is built from it (every stacked policy that uses it, with the version it uses and the groups those policies are assigned to), shown as a tree as deep as the stack goes. The resolved settings show, per setting, its layer and the exceptions that changed it, each with its reason. A template's page shows the stacked policies that follow it. The Effective policy tab names the layer and exception behind each value, not only the stacked policy. Archiving or changing a policy others use shows that list first. `GET /api/v1/policies/{id}/dependencies` (`policy.view`) answers both directions for the console and `mydmctl policies deps`.
- **CLI:** `mydmctl policies stack show|resolve|set`, `mydmctl policies deps`, `mydmctl policies exceptions add|remove|list`.

## Devices and older agents

None. A published stacked policy is an ordinary `policy@1` version, signed by the policy key, and its settings are plain settings. No device API, contract or agent change. An agent of any release applies it as it applies any policy (rule 5).

## Failure cases

- A layer that can't be loaded (template no longer shipped, policy deleted before its first version): publish refuses and names the layer. A pinned version still loads, since versions are never deleted.
- Cycle or more than 8 levels: refused.
- An exception whose target isn't in the layers below: a stale warning in the preview. Publishing refuses it until it is removed, so no exception silently does nothing.
- A result that fails schema validation: refused with the setting, the layer and the exception that caused it.
- Two admins editing one stack: the same `If-Match` rule as drafts.

## The untrusted device template

`schema/templates/untrusted-device.json` (built by `schema/templates/untrusted/build.mjs`) is the first user: one template for Windows, Linux, FreeBSD and Android with CIS Level 2 and the DISA STIG combined, the STIG's value winning where a control is in both. FreeBSD is the FreeBSD templates stacked bottom to top (`freebsd-hardening`, `freebsd-firewall`, `freebsd-automatic-updates`, the checks of `freebsd-compliance-baseline`) with `cis-freebsd14-l2` on top, whose values win where both set one. Its settings come in named areas (`untrusted-remote-desktop`, `untrusted-camera`…, and services by their own name, such as `spooler`), so exceptions are easy to read. The intended use: **Start from a template** makes a stacked policy that follows it, and the admin relaxes it step by step with exceptions as the device earns trust.

A template for several platforms (a unified template) lists them all in `platforms`; each of its settings reaches some of them and no other, and together they cover every one (`mdm-api` `every_template_validates`). A single-platform template keeps the older rule: every setting reaches exactly its platform.

## Build steps and exit tests

1. `mdm_core::policy_stack`: layers, exceptions, `resolve` with trace, tailoring of relaxed rules. Tests for every operation, replacement order, stale targets, cycles and a property test that resolving a stack with no exceptions equals the plain merge of its layers.
2. `x-key` on the hardening types' lists, with the "Stricter wins" checks.
3. Migration, `mdm-api` publish path, preview, used-by, base-change drafts, Refresh dependent policies (job, order, skips), audit. Test in `mdm-device/tests/policy_stack_flow.rs`: an agent syncs a stacked policy and applies it as a plain one; a base change makes a draft and no new version.
4. Console (Layers, Exceptions, Relax…, badges and filters on the Policies list, the Dependencies tab, base changed), its strings in every language, `narrow-check`. `mydmctl` commands and tests.
5. Lab: the untrusted device template on the Windows 11 and an Ubuntu VM and the emulator, then relax camera, Remote Desktop and a service, and check that the agent puts back each value and that the Compliance page stays green.
6. Guide (`docs/WEB-ADMIN.md` "Stacked policies and exceptions"), `docs/CIS-HARDENING.md`, `FEATURES.md`, `docs/os-support.json` if needed, `docs/UPGRADING.md` (migration only; nothing to do by hand).

## Decisions (recommended in bold)

1. Base changes on "latest": **the server makes a draft, and an admin publishes it or uses Refresh dependent policies, which can publish them all at once** / the server publishes by itself.
2. **Every exception needs a reason** / reason optional.
3. **Relaxed values tailor their compliance rules automatically** / the admin tailors by hand.
4. Exceptions that end by themselves (an end date): **later**, since that means the server publishing by itself / now.
5. Security path: the server resolves what the policy key signs. It is the same publish path, started by an admin, and it **needs the owner's review before merging**.
