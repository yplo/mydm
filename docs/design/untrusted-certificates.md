# Untrusted certificates: Windows refuses what a revoked CA signed

Design of one part of MyDM, approved by the owner on 29 Dec 2026, the other online CAs included. How
to use it: [WEB-ADMIN.md, Blocking a revoked CA](../WEB-ADMIN.md#blocking-a-revoked-ca). The order in which
work is done is in [`PLAN.md`](../../PLAN.md); the open work items are in [`TODO.md`](../../TODO.md).
It continues [Code signing](code-signing.md), "Security notes", and shares the list of files to sign again with
[RSA code signing](rsa-code-signing.md).

<!-- toc:begin -->
**Contents**

- [What was asked](#what-was-asked)
- [What Windows does today, and the two ways compared](#what-windows-does-today-and-the-two-ways-compared)
- [Three limits](#three-limits)
- [Setting type](#setting-type)
- [What the agent does](#what-the-agent-does)
- [What the server does](#what-the-server-does)
- [Undoing it](#undoing-it)
- [Which CAs](#which-cas)
- [Windows 7, 8 and 8.1](#windows-7-8-and-81)
- [Data, permissions and API](#data-permissions-and-api)
- [Upgrading and rolling back](#upgrading-and-rolling-back)
- [Tests before it counts as done](#tests-before-it-counts-as-done)
- [Not included](#not-included)
<!-- toc:end -->

## What was asked

The owner, 29 Dec 2026: "Can a crl be generated and imported?", asked about the limit that Windows
keeps accepting a file signed by a code-signing CA after that CA was revoked as compromised. After
the comparison below the owner said yes to writing this design, for approval before anything is built.

## What Windows does today, and the two ways compared

Tried on the Windows 11 lab VM on 29 Dec 2026 with throwaway keys. "Old file" is a program signed
and time-stamped by the CA that is then revoked; "new file" is one signed by the CA that replaced it.
The new file kept its valid signature and its publisher name in every column (the App Control rule
tried names only the old CA, so it never allowed the new file).

| What looks at the old file | Nothing done | List signed by the root, revocation dated after the signature | The same, dated before it | CA in Untrusted Certificates |
| --- | --- | --- | --- | --- |
| `Get-AuthenticodeSignature` | valid | valid | refused | refused |
| A program that checks the signature without asking for revocation | accepted | accepted | accepted | refused |
| Administrator prompt | "Verified publisher" | not tried | blocked, no **Yes** button | blocked, no **Yes** button |
| SmartScreen, file from the internet | names the publisher (seen with the new file) | not tried | "Unknown publisher", **Run anyway** stays | "Unknown publisher", **Run anyway** stays |
| AppLocker publisher rule | matches | matches | no longer matches | no longer matches |
| App Control rule that allows the old CA as signer | allows | not tried | still allows | still allows |
| Started normally, or by the agent as SYSTEM | starts | starts | starts | starts |

An expired list still worked. The list MyDM publishes today (`/pki/crl/<ca id>`) changed nothing: it
is signed by the CA itself and can't name it.

**Chosen: Untrusted Certificates.** It needs no root key, no date and no renewal, works offline, and
also stops programs that don't ask for revocation. A root-signed list needs the offline root key for
each revocation, and one wrong date makes it useless.

**A rewritten copy doesn't get around it.** Anyone can turn an ECDSA certificate into an equally
valid copy with another hash, without the issuer's key (see AGENTS.md, "Root CA rotation"). Tried
with such a copy of the CA inside the signed file: Windows accepts it as long as nothing is blocked,
and refuses it as soon as the original is in Untrusted Certificates. One entry is enough.

## Three limits

1. **It doesn't stop a program from starting.** Windows starts a program with a refused signature
   like an unsigned one, unless an app control list asks for a signature. Only an allow or block list
   stops it. AppLocker also remembers a file it checked before: such a file stayed allowed.
2. **It refuses good files too.** Everything that CA signed is refused, the organization's own
   programs included, until they are signed again. MyDM can still install them (the agent runs
   installers as SYSTEM), but a person can't start one as administrator.
3. **App Control ignores it.** A rule that names the CA as an allowed signer goes on allowing its
   files. So the agent stops making such rules, see "What the agent does".

## Setting type

`windows.untrusted_certificates@1`, for Windows only, about the machine and not its user
(`x-user-groups: false`):

```json
{"certificates": [{"name": "MyDM Code Signing CA (blocked 2026-12-29)", "x509": "<base64 DER>"}]}
```

- One to 20 certificates; `name` as in `windows.code_signing_trust@1`.
- **Kept by the server**, like the trust setting: the managed policy `Settings: <group>` carries it.
  An admin's own policy can't hold it in this step, because a second copy would replace the
  server's; publishing one is refused with that reason.
- A new type, not a new store in `windows.code_signing_trust@1`: an agent that doesn't know a store
  reports the whole setting `failed`, and would then also miss a new trusted publisher. An agent that
  doesn't know a type reports it `unsupported`, which counts as compliant.

**Older agents** therefore change nothing and stay compliant. The page of the CA says how many
devices have the block, how many haven't reported yet, and how many run an agent too old for it.

## What the agent does

The certificate plugin (`plugins/ca_certificates.rs`) gets a third setting type. It adds each
certificate to the machine's Untrusted Certificates with `certutil -addstore Disallowed`, checks in
every round that it is there, adds it again when it's gone, and records which ones it added.

**App Control:** the agent makes its rules from the signer of each allowed file. For a file signed by
a blocked CA it uses the file's hash instead, so the exact file stays allowed and nothing else that
key signs. When the block arrives or goes, it builds the App Control policy again. AppLocker needs
no change: its publisher rules stop matching by themselves, and files the list allows by hash go on.

It refuses, with a reason, a certificate that isn't a CA and one that signed itself: a root there
would make Windows refuse everything of the organization. MyDM's own connection uses the agent's
pinned roots, not Windows' stores, so a mistake here can't cut a device off from the server.

## What the server does

```mermaid
stateDiagram-v2
    [*] --> Trusted: CA in use
    Trusted --> Replaced: new CA signed by the root
    Replaced --> Revoked: revoked as compromised
    Revoked --> Blocked: block on devices
    Blocked --> Revoked: allow again
```

1. **Replace** the CA (exists). New uploads are signed by the new one.
2. **Sign again** (new): the code-signing page lists the files the old CA signed that something still
   uses, each with its app and the policies that name it. MyDM keeps the upload as it came, so
   **Sign again** needs no new upload. The signed copy has another SHA-256, so the policies need a new
   version, which the button makes. A policy with a draft, or an older version still in use, stays on
   the list to be changed by hand. Files of a *revoked* CA can be signed again by its ID; for a whole
   kind of signature see [RSA code signing](rsa-code-signing.md).
3. **Revoke as compromised** (exists, with its two-admin check). The question now also shows how many
   files on that list aren't signed again, and offers **Block on devices** in the same step:
   - ticked when the list is empty;
   - when files are left, the admin has to choose, with the warning that people can't start those as
     administrator until they are signed again. When the key is known to be in other hands, blocking
     at once is right, and the text says so.
4. **Block on devices** can be done later too, on the CA's page. The server then puts the CA into
   every group's Settings policy in one signed version, whether or not `codesign.trust_on_devices` is
   on, since Windows may trust the root through the MyDM roots policy.

The block stays after the CA's own end date: a time-stamped signature outlives the certificate.

**CAs revoked before the upgrade** are included, but not silently: files they signed may be in use.
One with no such files is blocked by itself. For any other, the console shows a notice with the list
and the button.

## Undoing it

- **Allow again** on the CA's page takes it out of the Settings policies; the agent then removes the
  certificate, but only one it added itself. The CA stays revoked and signs nothing. This loosens a
  protection, so it needs the same two admins as the revocation, and it is audited.
- A device that leaves its group or MyDM: the setting ends, and the agent removes what it added.
- A certificate somebody else had put there stays.

## Which CAs

Every intermediate revoked as compromised can be blocked, with the same button (owner, 29 Dec 2026).
MyDM's other online CAs (device identity, server TLS, network, edge,
staging) have the same gap: the root puts no limit on what they may issue, so Windows would also
accept a program signed with one of their leaked keys, or a web address certified by it. (Read from
the code, not tried.) The setting type fits them as well.

What such a CA issued is revoked at that moment anyway. The list of files to sign again concerns
code-signing CAs only.

**A CA in use can't be blocked**, so a block never takes away the last kind of signature devices
trust (the owner's rule for [RSA code signing](rsa-code-signing.md)). When no code-signing CA is left
whose signatures devices trust, the page says so.

## Windows 7, 8 and 8.1

The store and `certutil` exist there, and the agent already uses both for the other stores. How these
versions treat MyDM's ECDSA signatures is untested (code-signing.md, "Not yet"), so the block isn't
promised for them until the lab run has shown it. If a version differs, the guide says how.

## Data, permissions and API

- `cert_authorities` gets `blocked_at`, `blocked_by` and `block_decided_at` (nullable; the previous
  release ignores them). `block_decided_at` stays empty on a CA an older release revoked: nobody has
  chosen yet.
- `signed_content` keeps only the newest signed copy of an upload. A new table keeps the earlier
  ones, or a policy that still names an old copy would be missing from the list after signing again.
- `POST /api/v1/pki/intermediates/{id}/block` and `/unblock` with `key.manage`, both through the
  existing two-admin gate. As with the revocation, one admin can block at once in an emergency
  (`without_second_admin` in the audit log); allowing again always takes two. `/withdraw` takes
  `block` and `confirm_files`. `GET /api/v1/code-signing/files?ca_id=` with `key.view` and
  `POST /api/v1/code-signing/sign-again` with `ca_id` belong to RSA code signing.
- Audited: `pki.ca.block` and `pki.ca.unblock`.

## Upgrading and rolling back

- Runs by itself: the migration, and the block for revoked CAs whose files nothing uses.
- By hand: the notice for revoked CAs with files in use (also a check of the upgrade wizard).
- Rolling the server back: the older server publishes the Settings policy without the setting, and
  the agents take the certificates out again. Rolling an agent back leaves the certificate in the
  store, since the older agent doesn't know it; the newer agent finds it again.

## Tests before it counts as done

- Agent: adds, repairs and removes only its own; refuses a root and a signing certificate; App
  Control rules by hash for files of a blocked CA.
- Server: block, undo, two admins, a revocation before the upgrade, a file signed again, an agent
  that reports `unsupported`.
- Windows 11: the comparison above, delivered by MyDM; a file signed by the organization's **own**
  certificate but time-stamped at MyDM's `/pki/tsa`, whose stamp comes from the blocked CA; a
  policy's app whose installer was signed again isn't installed a second time.
- Windows 10, 7 and 8.1: the signature check and the administrator prompt.

## Not included

- A list signed by the root. It could be added for programs that aren't on Windows.
- Linux, FreeBSD and Android: MyDM signs no programs for them.
