# Automatic agent releases

Design of one part of MyDM. The admin's guide is
[UPDATES.md](../UPDATES.md#release-new-versions-automatically); the wire format is in
[contract §14.1](../contracts/v1.md).

<!-- toc:begin -->
**Contents**

- [What was asked](#what-was-asked)
- [Before this](#before-this)
- [The options](#the-options)
- [How it works](#how-it-works)
- [Built-in publisher key](#built-in-publisher-key)
- [What it doesn't protect against](#what-it-doesnt-protect-against)
- [GitHub's build attestations](#githubs-build-attestations)
- [Tests](#tests)
<!-- toc:end -->

## What was asked

The owner, 27 Dec 2026: "Can the updated agents be signed automatically?", as an "option in global
config", and "Use github signing? Since agent is build on github anyway". Decided the same day:
devices check the signature GitHub's release run already makes. Off by default, a 24-hour wait, and
a security review by the owner before it is merged.

## Before this

1. GitHub's release run signs the list of agent packages (`agent-index.json`) with the publisher's
   index key, a GitHub Actions secret. The list told a server what exists; devices ignored it.
2. The admin signs each version with their own release key, kept off the server. Devices install
   only what that key signed.

So neither a broken-into MyDM server nor a stolen GitHub account was enough to run code on devices.
Agents run as SYSTEM or root, so this matters.

## The options

| | A. Devices accept the publisher's signature | B. A separate signing machine | C. Release key on the server |
| --- | --- | --- | --- |
| Unattended private key added | None | A release key on that machine | A release key on the server |
| Broken-into server alone can push code | No | No | **Yes** |
| Stolen GitHub account and index key can push code | **Yes** | **Yes** | **Yes** |
| Works with agents before this | No | Yes | Yes |
| Turning it off for good | A manifest without the publisher's key | Remove the key and the job | Revoke the key |

A was chosen. C gives up the rule that a broken-into server can't install software through the
agent update path. B guards against the same things as A with one more machine, whose key could sign
anything and not only published versions.

## How it works

```mermaid
sequenceDiagram
    participant G as GitHub release run
    participant O as Offline trust root
    participant S as MyDM server
    participant D as Device
    O->>S: key manifest that lists the publisher's key (once)
    S->>D: key manifest
    G->>S: agent-index.json and its signature
    S->>S: queue the newest version, wait, trial, stages
    D->>S: which release is offered to me?
    S->>D: the index as published, its signature, the versions for this device
    D->>D: check the signature with the key from the manifest, then version, expiry, OS and hash
```

- **Delegation.** The key role `publisher` in the key manifest covers no envelope type, only the
  index. The server registers the pinned key (`agent_source.keys`) for the next draft; it takes
  effect when the offline trust root signed that draft.
- **The person names the key.** The draft comes from the server, so a server someone took over could
  list their own key. `keytool manifest-sign` refuses a draft with a publisher key unless
  `--allow-publisher` names the same key, and the browser's first setup never signs one.
- **The server checks as devices do.** It opens the held index with the published manifest, not with
  the pinned keys, so the setting can't look on while devices would refuse everything.
- **The second signature of the index.** With an ML-DSA key pinned (`agent_source.pq_keys`, or the
  image's), every use of a stored index checks its `.pq.sig` again with the keys pinned at that
  moment: turning the setting on, queueing, moving a rollout on, **Update now** and what a device is
  offered. So a key pinned later also stops versions queued before it; they go on once the held
  index lists the same packages with both signatures. Only the server checks this: the manifest
  delegates an Ed25519 key, and devices don't know the server's settings.
- **Two admins.** With `keys.two_admin` on, registering the publisher's key is a key operation like
  any other: the request holds the keys themselves, not what the setting says at the approval.
- **One release table.** A queued version is a row of `signed_agent_releases` with
  `source = 'publisher'`, so rollout phases, halts, pins, retention and install plans work as for a
  signed release. Its `envelope` carries the payload without a signature and is never served;
  devices get the row's copy of the index. Signing the version by hand turns the row into an
  ordinary release, which older agents take too.
- **The wait** counts from when the server queued the version. A date in the index would let whoever
  signs it skip the wait. Packages replaced during the wait start it again; a version taken off
  the list during the wait is halted. A version at or below one the server has is never queued.
- **Old agents.** They read the role as `unknown`, which covers nothing, and are never offered these
  versions; the console counts them. An agent that took the manifest before its own update kept
  the role as `unknown`, so the first round of a new agent version fetches that manifest again.

## Built-in publisher key

The owner, 31 Dec 2026: "make new agent releases able to load without manual operations - just an
approval to release new versions automatically is sufficient", "sign it at the github release
level, then automatically approve signed github releases" and "only require signing key for root
ca changes". So the step with the offline trust root (signing the publisher's key into the
manifest) is gone for agents of 26.12.31 (the same-day replacement) and later:

- **Every agent carries MyDM's publisher keys** (`mdm_core::updates::BUILTIN_PUBLISHER_KEYS`,
  current and next): the public halves of the key GitHub's release run signs `agent-index.json`
  with. They come with the agent package, which the tenant signed or installed, never from the
  server.
- **The Owner's switch is the approval.** The server offers versions from the index only while
  `agent_updates.auto_release` is on, and it can be turned on as soon as the held index verifies
  with the manifest's key or a built-in one (`trusted_index`). The wait, trial group, stages and
  **Halt** work as before.
- **The device checks** (`update::verified`): the manifest's publisher key first, else a built-in
  key (`open_index_builtin`), with the same expiry and ML-DSA-65 refusal, then version, OS and hash.
- **The trust root still rules.** A key manifest that revokes the built-in key, by kid or as a
  `publisher` key with the same public key that is revoked or retired, turns it off on every
  device that holds it. Root CA and key manifest changes still need the offline trust root.
- **What a broken-into server can do:** switch the option on. It still can't install anything MyDM's
  GitHub release didn't sign, so the rule of the table above holds. What it gives up is the same as
  option A: whoever controls MyDM's GitHub release and its index key.
- **A new MyDM index key** goes into `BUILTIN_PUBLISHER_KEYS` one release before GitHub signs with
  it, so agents carry it before they need it.
- **Older agents** don't know the built-in key: they report no `publisher_releases_builtin`, are
  counted as needing a signed release, and **Update now** skips them. One release signed by hand
  brings them to a version that has it.

## What it doesn't protect against

- **Whoever controls MyDM's GitHub releases and the index key** can install software on every device
  with full rights. The key is a secret of that repository, so one taken-over account may be enough
  for both. The wait, the trial group and **Halt** limit the damage; the automatic halt sees agents
  that fail, not a harmful one that works.
- **The server enforces the wait.** Someone who holds the server and the index key can skip it.
- **A broken-into server skips the ML-DSA check**, since only the server makes it. Devices still
  need the publisher's Ed25519 signature.
- **Dual signing.** With an active ML-DSA-65 release key a release needs both signatures of the
  tenant, and a device can't check the index's. The option stays unavailable there.

## GitHub's build attestations

Checked on 27 Dec 2026, as an addition to the index key. An attestation ties a file to the
repository, workflow and commit that built it
([GitHub](https://docs.github.com/en/actions/concepts/security/artifact-attestations)), signed with a
short-lived certificate instead of a stored key.

- **It helps when only the index key leaks:** a forged index would name packages without an
  attestation from the release workflow.
- **It doesn't help when the repository or account is taken over:** the attacker runs the workflow
  and gets valid attestations. That is the main risk above.
- **Not on devices.** Checking offline needs GitHub's trusted roots, which change a few times a year
  ([GitHub](https://docs.github.com/en/enterprise-cloud@latest/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)).
  They would have to come through the MyDM server, so they would add nothing against a broken-into
  one, and every agent build, Windows 7 included, would carry the checking code.
- **Best place, if wanted later:** the staging service, when it reads the index over the internet.
  It would refuse a version whose packages have no attestation from `yplo/mydm`'s release workflow.
  The release run makes no attestations for agent packages yet.

It isn't part of this change.

## Tests

`agent/mdm-agent/tests/auto_release.rs` runs the real server and agent code: turning on refused
without the key and before the manifest, the wait, replaced packages, halt during the wait, the
manifest learned by an older agent, an agent that doesn't ask, a manifest without the key, switching
off, signing by hand, a revoked key, an ML-DSA key pinned before and after a version was queued.
`mdm-device/tests/key_approval_flow.rs` covers the second Owner. `mdm_core::updates` covers wrong, revoked and expired keys,
expired and changed indexes and dual signing; `mdm-keytool` the refusal of an unnamed key.
