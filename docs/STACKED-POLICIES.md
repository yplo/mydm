# Stacked policies and the untrusted device template

How to build a policy on a template or on other policies, relax what they set with exceptions, keep
the policies built on a base up to date, and harden a device you don't trust yet with the untrusted
device template. The design is [Policy stacking and exceptions](design/policy-stacking.md).

> **Built on 21 Dec 2026** (branch `feature/untrusted-template`, waiting for the owner's review).
> Not built yet: the **Stacked** and **Used by** badges and filters on the Policies list, **Relax…**
> on the Effective policy tab, and **Start from a template** making a stacked policy (until then:
> make an empty policy and add the template as a layer). Screenshots to take after the lab runs.

<!-- toc:begin -->
**Contents**

- [What a stacked policy is](#what-a-stacked-policy-is)
- [Building one](#building-one)
  - [Layers](#layers)
  - [Exceptions](#exceptions)
  - [Preview and publish](#preview-and-publish)
- [Compliance checks of what you relax](#compliance-checks-of-what-you-relax)
- [When a base changes](#when-a-base-changes)
- [Dependencies](#dependencies)
- [The untrusted device template](#the-untrusted-device-template)
  - [Relaxing it step by step](#relaxing-it-step-by-step)
- [From the command line](#from-the-command-line)
- [Devices and older agents](#devices-and-older-agents)
<!-- toc:end -->

## What a stacked policy is

A policy is either **plain**, a list of settings, or **stacked**: it is built from layers (templates
and other policies), its own settings, and exceptions that change what the layers set. When you
publish it, the server works out the result and signs it as one ordinary policy version, so devices
and their agents need nothing new.

```mermaid
flowchart LR
    T[Template] --> R
    P[Other policy] --> R
    O[Own settings] --> R
    E[Exceptions with reasons] --> R
    R[Server resolves the stack] --> V[One signed policy version]
    V --> D[Devices, unchanged]
```

## Building one

Open a policy and, under **Stacked policy**, choose **Build on a template or policy**. **Stop
stacking** turns it back into a plain policy that keeps only its own settings.

### Layers

**Layers, top wins**: a setting of a higher layer with the same type, id and scope replaces the one
below it whole, as the device merge does; settings with different ids add up. The policy's own
settings are the top layer. Add a layer with **Add layer** and choose its **Kind of layer**:

| Kind | What it brings | Version |
| --- | --- | --- |
| **Template** | A template that ships with MyDM | The template as this server ships it |
| **Policy** | Another policy's published settings | Pinned to a version, or **Follow its latest version** |

Layers may be for different platforms: one stacked policy can carry Windows, Linux and Android
settings, and each device keeps only its own. A stacked policy can be a layer of another, up to 8
levels deep; a loop is refused. The server's own policies (MyDM roots, MyDM connection, a group's
Settings and Drivers policies) can't be layers.

### Exceptions

**Relax a setting** adds an exception to a setting of the layers below. Preview the stack first, so
the setting list is filled in. Every exception needs a reason ("the warehouse needs to print"),
which is kept with the policy, shown to whoever reads it, and written to the audit log.

| Change | What it does |
| --- | --- |
| **Leave the whole setting out** | The setting is dropped; the agent puts back what it had changed |
| **Change fields** | A JSON object whose fields replace the setting's, `null` leaves a field out, such as `{"usbFileTransferDisabled": null}` |
| **Take entries out of a list** | Entries of a list, named by the list's key fields, such as a group policy value by key and name |
| **Add entries to a list** | Entries added to a list, or replacing those with the same keys |

An exception names its setting by type and id, not by position, so it keeps working when the
template gains or loses other values. If its setting is no longer there, the preview lists it as a
problem and publishing is refused until you remove it, so no exception silently does nothing.

### Preview and publish

**Preview the result** shows how many settings devices get, which are left out, which compliance
checks are turned off, every setting with the layer it came from and the exceptions that changed it,
and anything a publish would refuse. Publishing (or **Save as draft**) works as for any policy.

## Compliance checks of what you relax

A hardening template's compliance profile still tests the values an exception relaxes. So that a
device isn't shown as failing for a choice you made, the server turns those checks off in the
result: every rule whose fix sets something an exception left out or changed, with the reason
"Relaxed by exception: …". The preview lists them, and the Compliance page shows them as tailored.

## When a base changes

- A **pinned** policy layer changes nothing when its policy publishes a new version, until you move
  the pin.
- A layer that **follows the latest** version: when its policy publishes, or a server upgrade ships a
  changed template, the server resolves the stack again and saves it as a **draft** of the stacked
  policy, never published by itself. The policy shows **base changed**.

## Dependencies

A policy's **Dependencies** section shows what it is **Built from** (each layer, pinned or following,
and whether a newer version exists) and what is built from it (**Used by**: every stacked policy
using it, the version it uses and the groups it is assigned to), as a tree as deep as the stacks go.

**Refresh dependent policies** brings everything built on this policy up to date in one go, a stack
before the stacks built on it. **Preview refresh** first shows what would change in each. Choose
whether to **Move pinned policies to the latest version too** (by default only those following the
latest move) and whether to **Publish them (otherwise leave drafts)**. A policy with a problem, or
whose draft someone else is editing, is skipped and listed; the others go on. Each refreshed policy
is audited as its own version.

## The untrusted device template

**Untrusted device (full hardening)** is one template for Windows, Linux, FreeBSD and Android that
sets everything the CIS Level 2 benchmarks and the DISA STIGs ask for, the STIG's value winning where
both name a control, with compliance profiles that check them. FreeBSD gets the FreeBSD templates
stacked bottom to top (basic hardening, the pf firewall with inbound SSH only, automatic updates,
the compliance baseline's checks) with CIS FreeBSD 14 Level 2 on top, whose values win where both
set one. MyDM's own connection stays open through pf, because its rules come first in MyDM's anchor. It is meant for a device you don't
trust yet, such as a contractor's laptop or a phone from an unknown source, to be relaxed as the
device earns trust.

Its settings come in named areas, so exceptions read well: `untrusted-remote-desktop`,
`untrusted-camera`, `untrusted-restrictions` (Android), `untrusted-user-rights`, `untrusted-audit` and so on, and each
service under its own name (`spooler`, `winrm`, `cups.service`). It also keeps the network
troubleshooter on, so a device that hardening cuts off from MyDM finds its way back
([Network troubleshooter](NETWORK-TROUBLESHOOTER.md)), and the built-in MyDM connection keeps
MyDM reachable whatever its firewall settings say.

### Relaxing it step by step

1. Make a policy, add the template as its only layer, and assign the policy to the devices' group.
2. When a device needs something the template forbids, add an exception with the reason: take the
   camera value out of `untrusted-camera`, leave out `spooler` for an office that prints, add the IT
   group to the Remote Desktop user right in `untrusted-user-rights`.
3. Preview, check which compliance checks turn off, and publish.
4. When MyDM ships a newer template, the policy gets a draft with it; compare and publish it.

To give several groups the same relaxations, make one stacked policy with the shared exceptions and
build each group's policy on it.

## From the command line

```sh
mydmctl policies resolve -f stack.json --policy <id>  # preview: settings, origins, relaxed checks, problems
mydmctl policies publish <id> -f stack.json         # publish a stacked policy from the same file
mydmctl policies deps <id>                          # what it is built from and what is built on it
mydmctl policies refresh-dependents <id> --publish  # bring the policies built on it up to date
```

The file holds `{"stack": {"layers": [...], "exceptions": [...]}, "settings": [...]}`; `--template`
makes `deps` and `refresh-dependents` take a template id. More in the [admin CLI guide](ADMIN-CLI.md).

## Devices and older agents

None needed: a published stacked policy is an ordinary signed policy, and every agent applies it as
it applies any other. What upgrading the server changes is in [Upgrading](UPGRADING.md).
