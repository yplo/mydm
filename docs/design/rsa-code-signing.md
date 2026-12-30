# RSA 4096 code signing beside ECDSA

Design of one part of MyDM, approved for building by the owner on 29 Dec 2026 ("also allow stop
trusting rsa signatures"); merging needs the owner's review. The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items are in [`TODO.md`](../../TODO.md).
It extends [Code signing](code-signing.md). Security path: certificates and a second trust chain.

<!-- toc:begin -->
**Contents**

- [What was asked](#what-was-asked)
- [What exists already](#what-exists-already)
- [Which files get which signature](#which-files-get-which-signature)
- [The certificates](#the-certificates)
- [How devices trust it](#how-devices-trust-it)
- [If one side is broken](#if-one-side-is-broken)
- [What this doesn't protect](#what-this-doesnt-protect)
- [Existing installations](#existing-installations)
- [Tests before it counts as done](#tests-before-it-counts-as-done)
- [Decisions of the owner](#decisions-of-the-owner)
- [Sources](#sources)
<!-- toc:end -->

## What was asked

The owner, 29 Dec 2026: "why is there no rsa 4096 signing certificates?", then "keep both signing ca
roots. this is in case of vulnerable ecdsa security."

So: the ECDSA code-signing CA stays, and an RSA 4096 one is added under the RSA root. If ECDSA turns
out to be weak, files signed with RSA stay trusted and Windows PCs stop trusting the ECDSA side.

And the same day, on this design: "also allow stop trusting rsa signatures". So either side can be
given up, whichever turns out weak.

## What exists already

- **An RSA 4096 root.** Key setup makes one on every new server since 26.12.17 and keeps its key in the
  recovery kit. Today it only signs a second server TLS CA. The built-in **MyDM roots** policy already
  puts it into the devices' trust stores.
- **RSA signatures.** `mdm-codesign` can sign programs, installers and time stamps with an RSA key.
- **What stops it:** the server refuses an RSA intermediate for any role but `server_tls`, always makes
  P-256 keys for signing certificates, and sends only ECDSA roots with the code-signing trust.
- **Time stamps rest on ECDSA too:** the time-stamping certificate comes from the same ECDSA CA.

An RSA CA under the ECDSA root would not help: whoever can forge ECDSA signatures can forge any CA
below that root.

## Which files get which signature

**One signature per file: RSA as soon as the RSA code-signing CA is in use, ECDSA until then.** The
setting `codesign.key_family` (Owner) has `auto` (this rule, the default) and `ecdsa`, for going back
without giving up the RSA side. A side that was given up is never signed with, whatever the setting says.

Why not both signatures on one file:

- Windows Installer files (MSI) can't hold a second one; only programs (EXE, DLL) can.
- Windows 7 only sees the first signature. What newer versions do when the first one is no longer
  trusted isn't documented clearly, so it couldn't be relied on without a test of each version.
- It isn't needed. A file with an RSA signature doesn't depend on ECDSA, and MyDM keeps the upload as it
  came, so it can be signed again with the other key.

RSA is also what Microsoft documents for App Control's signer rules, and the safer choice for older
Windows versions.

**Time stamps** made by MyDM always come from the same side as the signature, each with a certificate of
its own. Otherwise an RSA signature would fall with its ECDSA time stamp. `/pki/tsa` follows the setting
too. A stamp from an outside server (`codesign.timestamp` = `url`) depends on that server's certificates.

## The certificates

```mermaid
flowchart TD
    E[ECDSA root, offline] --> EC[Code Signing CA]
    R[RSA 4096 root, offline] --> RC[Code Signing CA RSA]
    EC --> ES[Publisher and time stamping, P-256]
    RC --> RS[Publisher and time stamping, RSA 4096]
```

- The RSA side reuses the server's RSA root. A third root would add a key to keep safe and protect
  against nothing more. Its key stays offline as today: in the recovery kit, or in the file that
  `mydmctl keytool ca-root-new --key-type rsa-4096` writes.
- The new CA is made like the others: the server makes the key and wraps it under the KEK, and the
  offline root signs the request, in the browser with the recovery kit or with `ca-sign-intermediate`.
- Both publisher certificates carry the same name, so people see no difference.
- RSA signatures are made with `ring`, not the `rsa` crate the code uses now: that crate has an open
  advisory about leaking keys through timing (RUSTSEC-2023-0071), and `/pki/tsa` answers strangers.

## How devices trust it

`windows.code_signing_trust@1` carries both sides: both roots, both CAs, both publishers. The setting
type stays the same, so **older agents take it without an update**.

## If one side is broken

The same two steps work for either side. Say ECDSA is the broken one:

1. **Sign again.** The code-signing page lists files with a signature of that side that policies still
   use, and signs them again with the other one. The new copy has another SHA-256, so the policies that
   name the file get a new version, and their groups move to it. A policy somebody has an unpublished
   draft of is left alone and named: publish or discard the draft, then sign again. Apps that are
   installed already are not installed again.
2. **Stop trusting ECDSA signatures** (Owner, audited, behind the second Owner where
   `keys.two_admin` is on, can be undone). The page says how many files are left from step 1. Then:
   - The ECDSA root, CA and publisher leave the code-signing trust, and the ECDSA root leaves the MyDM
     roots policy on Windows. Agents take out what they had added. A copy somebody else installed stays.
   - MyDM no longer signs or time-stamps with ECDSA, whatever the setting says.
   - In an app control list, an entry for a publisher no longer covers files with that signature. Files
     approved by their hash, or because MyDM installed them, stay allowed, but by their hash only: the
     agent makes no signer rule from a signature Windows refuses, and builds its App Control or AppLocker
     rules again when the trusted roots change. This is the one part that needs a new agent.

```mermaid
stateDiagram-v2
    [*] --> Both
    Both --> RsaOnly: stop trusting ECDSA
    Both --> EcdsaOnly: stop trusting RSA
    RsaOnly --> Both: trust ECDSA again
    EcdsaOnly --> Both: trust RSA again
```

**Never both.** The button is off while the other side has no code-signing CA, and while the other side is
given up itself. The database holds one row per tenant (`codesign_stopped`), so two admins at once can't
do it either.

**The price** differs:

- **Without ECDSA**, browsers on those PCs no longer trust a console whose certificate comes from MyDM's
  own ECDSA CA. The button says so. A console behind a public certificate isn't affected, and MyDM's
  agents aren't either, since they carry their own pinned root.
- **Without RSA**, programs on those PCs that take only RSA certificates no longer trust MyDM's own server
  certificate. Browsers use the ECDSA one, so people notice nothing.

Leaving the root trusted "for websites only" would avoid this, but a broken root would then still vouch
for forged websites.

As with every refused signature, Windows still starts such a program unless an app control list stops it.

## What this doesn't protect

- **Quantum computers break RSA as well as ECDSA.** This guards against a flaw in ECDSA itself, its
  curves or its code. Against quantum computers only new algorithms such as ML-DSA help, and Windows'
  support for them in program signatures has to be looked at separately.
- **The rest of MyDM still uses ECDSA** for device, server and network certificates. If ECDSA breaks, an
  attacker could pose as the server or as a device. Policies and commands are signed with Ed25519, a
  different scheme on a different curve, and optionally ML-DSA, so a forged policy is still refused, and
  step 2 reaches the devices. Not part of this work.

## Existing installations

- **Nothing changes by itself** on upgrade: no new CA, no new signatures, no policy change.
- **To turn it on:** make the RSA root if the server has none (the certificate page shows this), create the
  Code signing intermediate with key RSA 4096 and sign it. From then on new uploads get RSA signatures.
  Files signed before keep their ECDSA signature and stay trusted.
- **New servers:** the code-signing CA stays optional. Where it is offered, both are offered.
- **Database:** `signing_certs` gets `key_family` (default `ecdsa`), and one certificate per purpose *and*
  family may be active. `signed_content` needs no change; `replaced_signed_copies` remembers copies that
  were signed again, so policies that still name one are found.
- **Rolling back:** the older release ignores the RSA CA and signs with ECDSA again. After step 2 it would
  also send the ECDSA root to devices again; the upgrade notes say so.

## Tests before it counts as done

- Server: RSA CA and certificates; the choice of side; the time stamp from the same side; upgrade with
  only ECDSA; step 2 for either side and its undo; going back to the older release; renewal and revocation per side.
- osslsigncode checks chain and time stamp of RSA-signed EXE and MSI files.
- Windows 11 lab, throwaway keys, for either side (here ECDSA): both sides trusted; after step 2 the RSA file still shows its publisher
  and installs, the ECDSA file and a file under a **new CA forged below the ECDSA root** are refused, and an
  App Control list keeps the RSA file and takes the known ECDSA file by hash only.
- An agent of the previous release takes the new trust and stays compliant.
- Windows 10, 7 and 8.1: an RSA-signed file shows its publisher.

## Decisions of the owner

Approved 29 Dec 2026:

1. RSA becomes the signature for new uploads once its CA is set up; ECDSA stays ready.
2. One signature per file, not two.
3. "Stop trusting" takes the root of that side out of Windows completely, with the effects described
   above, and works for ECDSA and for RSA.

## Sources

- [App Control rule types](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create) (Microsoft): signer rules and RSA.
- [Protecting anti-malware services](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-) (Microsoft): Windows 7 sees only the first signature.
- [Code signing with SHA-256](https://community.flexera.com/t5/InstallShield-Forum/Codesigning-using-SHA-2-SHA256/m-p/60371) (Revenera forum, not official): MSI files take one signature.
- [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071): timing leak in the `rsa` crate.
