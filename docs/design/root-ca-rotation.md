# Root CA rotation

Build spec for replacing the root CA without losing a device (phase 1 "Built-in PKI"). It fills in the one line the [key inventory](key-inventory-and-rotation.md) has for it: "new root cross-signed by the old; pin set (current + next) pushed before use". Security path: certificates and pinning. Wire format: [contract §50](../contracts/v1.md). Design approved by the owner, 15 Dec 2026.

<!-- toc:begin -->
**Contents**

- [What is wrong today](#what-is-wrong-today)
- [How it works](#how-it-works)
  - [Steps for the admin](#steps-for-the-admin)
  - [Why the same name](#why-the-same-name)
  - [The chain the server sends](#the-chain-the-server-sends)
  - [Dropping a root can't lock a device out](#dropping-a-root-cant-lock-a-device-out)
  - [Without the old root's key](#without-the-old-roots-key)
  - [Two admins](#two-admins)
- [Pieces](#pieces)
- [Older agents and existing installs](#older-agents-and-existing-installs)
- [Not in this change](#not-in-this-change)
- [Certificate health](#certificate-health)
- [Tests](#tests)
- [Build spec: the next root in the browser](#build-spec-the-next-root-in-the-browser)
- [Build spec: CA files as PEM, DER and PKCS#12](#build-spec-ca-files-as-pem-der-and-pkcs12)
<!-- toc:end -->

## What is wrong today

- `POST /api/v1/pki/roots` takes a second root, but nothing cross-signs it and enrolled devices never hear of it. Once a server TLS intermediate signed by the new root is active, every enrolled device refuses the server and is lost until it is enrolled again.
- The server sends every root in its TLS chain, oldest first. The Android agent checks that each certificate is signed by the next one, so two unrelated roots in a row break the chain even for a phone that knows the new root.
- `mdm-device` and `mdm-broker` take their certificate once, at start. A new server TLS intermediate does nothing before a restart, and a server that runs longer than 90 days without one serves an expired certificate.

## How it works

Two independent ways keep a device connected:

1. **Cross-signing.** The old root's key signs a certificate for the new root's key. A device that only knows the old root still gets a valid chain, however long it was away and however old its agent is, until the old root itself ends.
2. **A signed list of roots** (`server_trust@1`, signed with the policy key). Agents that know it take the new root before it is used and drop the old one when the rotation ends. This is the only way to drop a root, so it is what protects the fleet after a root key leaked. Since 16 Dec 2026 it also names revoked CA certificates (`revoked`, contract §50.6), with their keys' hashes since 17 Dec 2026: agents refuse a server chain that presents one or any certificate with a revoked key, so a leaked intermediate is handled without a new root.

```mermaid
stateDiagram-v2
    [*] --> active : first root registered
    [*] --> next : later root registered
    next --> active : switch
    active --> retiring : another root switched to
    retiring --> retired : retire
    retiring --> revoked : retire as compromised
    next --> retired : given up
```

| Status | Devices trust it | In the server's chain | Signs new intermediates |
| --- | --- | --- | --- |
| `next` | yes | no | no |
| `active` | yes | yes | yes |
| `retiring` | yes | yes | no |
| `retired` | dropped | yes, until it ends, so a device that was away through the whole rotation still gets in and then takes the new list | no |
| `revoked` | dropped | no: devices that hold nothing else must be enrolled again | no |

### Steps for the admin

1. **Make the next root** offline: `mydmctl keytool ca-root-next --key OLD-ROOT.json --out NEW-ROOT.json`. It makes a root with the **same subject name** and prints the new certificate and the cross-signed one, both public.
2. **Register it** (Settings, Certificate authorities, or `mydmctl pki add-root`). The server signs a new list; devices take it at their next sync. The page counts devices that have it, that have not synced yet, and whose agent is too old to say.
3. **Switch** when enough devices have it. The old root turns `retiring`. The server refuses while any reporting device still lacks the list, unless the admin confirms the number shown.
4. **Make new intermediates** (server TLS first) and sign them with the new root, as today. The running services pick up the new certificate within a minute. New enrollments pin the new root from this moment.
5. **Retire** the old root once no active intermediate is signed by it.

### Why the same name

RFC 5280 doesn't count a certificate whose subject and issuer are the same name (a key rollover certificate) against a CA's path length. MyDM's roots allow one level below them, so a cross-signed certificate with another name would be refused by browsers and OpenSSL, though not by our own agents. The server refuses a next root with a different subject. The cross-signed certificate itself carries no path length: rustls (our agents) counts key rollover certificates after all, and with a length of 1 a device that missed two rotations could not build the chain. Its holder is the holder of the next root's key, so this gives nobody more power, and intermediates keep length 0.

### The chain the server sends

Server certificate, intermediate, the root that signed it, and for every older root still in the chain: the cross-signed certificate, then that older root. Each certificate is signed by the next one's key, so today's Android agent accepts it with either pin, and path builders (rustls, browsers) find the short way by themselves.

### Dropping a root can't lock a device out

An agent adds new roots from a valid list at once. It drops a root only after a connection to the server has succeeded with the remaining ones alone; otherwise it keeps the old root and tries again at the next sync. So a mistake on the server (a certificate from files that no listed root signed, for example) costs nothing.

### Without the old root's key

A root can be registered without a cross-signed certificate when the old key is lost. Devices with a new enough agent still follow through the signed list. The page says how many would be cut off, and the switch needs the confirmation. The cross-signed certificate can be added later by registering the same root again.

### Two admins

With `settings.two_admin` on, the admin who registers a root can't be the one who switches to it, and the emergency account can do neither as the second person. With `keys.two_admin` on, every step waits for a different Owner instead, except retiring a leaked root ([two admins for key operations](key-inventory-and-rotation.md#build-spec-two-admins-for-key-operations)). All steps need `key.manage` (Owner) and are audited: `pki.root.register`, `pki.root.activate`, `pki.root.retire`, `pki.server_trust.publish`.

## Pieces

- `mdm-pki`: next root with the old one's subject, cross-signing, `chain_to_roots` (order and cycle-free).
- `mdm-keytool`: `ca-root-next`.
- `mdm-core` `server_trust` and Java `core/ServerTrust`: the payload and the rules for taking it, with shared test vectors.
- Migration: statuses `next`, `retiring`, `revoked`; `cert_authorities.cross_cert_pem`; `server_trust_versions` (insert-only, row-level security); `devices.server_trust_version` (null: not reported).
- `mdm-api`: registering, switching, retiring, the count of devices; publishes a list whenever the roots or the policy key changed.
- `mdm-device`: `st` in the sync query, `server_trust` in the answer; services renew their own certificate.
- Agents: Windows, Linux, FreeBSD and Android. Edges and remote staging machines learn new roots from their own answers and take one only when its cross-signed certificate is signed by a root they hold.
- Console: Certificate authorities page with the rotation's state; `mydmctl pki`.

## Older agents and existing installs

- No list is published until a second root is registered, so nothing changes for an installation that never rotates.
- An agent without the feature ignores the list and reaches the server through the cross-signed certificate until the old root ends (15 years from its making). It is counted as "not reported", never as missing the new root.
- Roots registered twice under an older release are both `active`; switching to one turns the others `retiring`.
- A server whose device address uses certificate files (`MDM_TLS_CERT`) builds its own chain; the admin adds the cross-signed certificate to the file.
- An edge or staging certificate issued by an intermediate of a retired root stays accepted: it is checked by its exact hash in `issued_certs`. A BYOD phone's personal side keeps its old pin and relies on the cross-signed certificate.
- `MDM_CA_SHA256` fixes the pin for new enrollments. It keeps working through the cross-signed chain, and should be removed or changed before the old root is retired; Key setup says so.

## Not in this change

- Making the next root in the browser: see "Build spec: the next root in the browser" below.
- Rotation of the corporate-root option. (Reminders before a root ends came later: "Certificate health" below.)
- A two-admin request queue: built later as `keys.two_admin` ("Two admins" above).

## Certificate health

Built 16 Dec 2026 (branch `feature/cert-health`), read-only: nothing here makes, rotates or trusts a
certificate. `GET /api/v1/pki/health` (`mdm-api/src/pki.rs` `health`, permission `key.view`) gives
each CA that isn't retired with its end date, the whole days left and a state (`ok`, `ending_soon`
within the setting `pki.ca_warn_days`, default 180, `ended`, `no_certificate` for an intermediate
waiting for its signature), and `warn` for an active or next CA that ends soon or has ended (a
retiring one is already being replaced). `issued` counts, per kind of holder (`device`, `edge`,
`staging`), each holder's newest certificate that isn't revoked, of holders still in use, as valid,
ending within `pki.cert_warn_days` (default 30) or ended (`mdm_db::pki::issued_health`). The
services' own certificates are in `server_certs` (below). The console shows it on
**Settings → Signing keys and certificates → Certificate authorities** and puts a banner on every page for callers with `key.view`
while a CA warns (`console/src/certAuthorities.tsx` `CertHealth`, `CertHealthBanner`; the banner asks once and then at most hourly, since the answer counts every issued certificate; the kept answer belongs to the session that asked, so signing in as someone else in the same tab, or acting as another account, asks again); `mydmctl pki
health` prints it. Test: `mdm-device/tests/pki_health_flow.rs`.

**The server's own certificates** (branch `feature/server-cert-health`, 27 Dec 2026; security path:
certificates, needs the owner's review). Services go on issuing and renewing their certificate in
memory (`mdm_http::tls::keep_issued`); no key leaves the process or is stored. Each only reports
public facts about the certificate it shows (`mdm_http::served::Reporter`, table `served_certs`,
migration `20270101000300`): names, issuer, key family, SHA-256, start and end, the next renewal,
and, while getting or replacing it fails, the reason and since when.

- **Who reports:** `device_api` (`mdm-device`'s TLS listener), `mqtt` (`mdm-broker`), `device_sso`
  (the certificate address of silent sign-in, `mdm-api`) and `reverse_proxy` (the files
  `mdm-device` writes to `MDM_DEVICE_PROXY_CERT_DIR`, a row per name). `source` is `ca` or `file`
  (`MDM_TLS_CERT`, `MDM_SSO_DEVICE_CERT`). `mdm-device` reads its files once, so the row shows the
  certificate in use until a restart, not a newer file on the disk; `mdm-api` reads its files again
  every minute. A service still waiting for the server TLS CA reports that it has none, and why.
- **When:** at the start, on every change, and every five minutes. A row not reported for 15 minutes
  belongs to a service that is gone: it is no longer shown, and the next report of any service
  deletes it. After a container is made again under another name, its old row shows until then.
- **Several instances:** a row's key is service, host name, listen address and chain (`main`, `rsa`),
  so each instance has rows of its own. Two containers given the same host name and the same address
  would share them and show the one that reported last.
- **Never in the way:** a report runs in the background loop, gives up after 10 seconds, and its
  failure is only logged (once).
- **States** (`mdm-api/src/pki.rs` `served_state`): `ok`; `failing` (warns once it has lasted an
  hour, since services try every minute); `ended` (warns); `ending_soon` (warns) only for one from
  files, within `pki.cert_warn_days` but not before the last quarter of its lifetime, so that a
  short-lived certificate somebody renews on time never warns; `no_certificate` (warns after an hour,
  and only when there is an active server TLS CA or the certificate should come from files, so a new
  server before its key setup is no fault).
- **Rights:** `mdm-device` and `mdm-broker` may write the whole table (`mdm_db::roles`). It is for
  showing only: nothing trusts, serves or renews a certificate because of a row there.

## Tests

- Chain: rustls with the old root only, the new only, both; the Android check (Java test with the same vectors); OpenSSL path length; two rotations in a row.
- `server_trust`: wrong role, tenant, version, conflict, unknown status, a certificate that doesn't match its hash.
- End to end against the real server: a device enrolled before the rotation goes through every step; one that was away through all of it comes back; an older agent (no `st`) stays connected; retiring is refused too early; a broken list never drops the working root.
- The keys are only ever made in the test; no root key reaches the server.

## Build spec: the next root in the browser

Approved by the owner on 20 Dec 2026, the new kit keeping the old root's key; built the same day on
`feature/next-root-browser` (`console/src/nextRoot.tsx`, `nextRootSteps.ts`,
`mdm_ceremony::ca::next_root_ca`, `kit::Kit::with_next_root`); security path (certificates, a private
root key open in a browser tab), the code needs the owner's review. It replaces nothing: `mydmctl keytool ca-root-next` and
`ca-sign-intermediate` stay for admins who keep the root off any connected computer.

**Why.** [Key setup](key-setup-and-upgrade-wizards.md) lets an Owner make the first root CA in the
browser and keeps its key only in the recovery kit. Rotating that root still needs a command line,
`kit-open` (which writes the old key to disk unencrypted) and files copied by hand. The owner of such
an installation should be able to do the whole rotation where they did the setup.

**What the admin does** (Settings, Certificate authorities, Owner only)

1. **Make the next root.** Pick the recovery kit and type its passphrase. The page opens the kit in the
   tab, finds the key of the **active** root by its SHA-256 and stops with a plain message when the kit
   doesn't hold it.
2. The browser makes the next root with the same subject and key family, and the old key signs the
   cross-signed certificate.
3. **Save the new kit.** It holds everything the old kit held plus the next root. The admin sets a
   passphrase (the old one is allowed), downloads it and opens the downloaded file again, as in Key setup.
   Nothing is sent before that check passes.
4. The page registers the new certificate and the cross-signed one through `POST /api/v1/pki/roots`.
   Switching and retiring stay as they are, with the count of devices that have the new root.
5. **Sign new intermediates.** After the switch the same page signs the waiting requests with the new
   root, from the new kit. The same step serves an intermediate made on its own later.

```mermaid
sequenceDiagram
  participant A as Owner
  participant B as Browser tab
  participant S as mdm-api
  A->>B: recovery kit and passphrase
  B->>B: open kit, find the active root's key
  B->>B: make next root, cross-sign with the old key
  B->>A: new kit to download
  A->>B: the downloaded kit again
  B->>B: compare keys
  B->>S: next root and cross-signed certificate, public parts only
  Note over A,S: devices take the new list, then Switch as today
  A->>B: new kit, after the switch
  B->>S: signed intermediates
```

**The kit.** One additive field in `recovery_kit@1`: `next_root_cas`, a list of root CA files in the order
they were made (`root_ca` and `root_ca_rsa` stay the first ones). Each carries its cross-signed
certificate (`cross_certificate_pem`, public), so a registration that was interrupted needs only the kit.
Fields a version doesn't know are kept when it adds a root and saves the kit again. An older `keytool kit-open` ignores the
field and gives back only the first roots, so the page and the guide say which version of `mydmctl` is
needed. `kit-open` writes the added ones as `root-ca-2.json` and so on.

**Keeping the keys safe**

- Private keys never leave the tab: the requests carry certificates only. A test records every request of
  the flow and fails when one contains a private key or the passphrase.
- The code is the module Key setup uses (`mdm-ceremony`, loaded from the server itself with its integrity
  hash and that page's security policy). Two functions are added: `next_root_ca` and `kit_with_root`.
- The tab drops the keys when the step ends or fails, after 10 minutes without a click, and by reloading.
- The server checks what it is sent as today (`mdm_pki::check_next_root`), so a faulty browser can't
  register a root with another subject or a wrong cross-signature.
- With `settings.two_admin` on, the admin who registers can't be the one who switches, as today; with `keys.two_admin` on, both wait for a second Owner.

**No agent, device API or database change.** Older agents and existing installations are not affected.

**Failure cases**

- Wrong passphrase, damaged file, or a kit of another server: a message, nothing sent.
- The tab closes after the new kit was saved but before registering: the page offers **Register the next
  root from a kit**, which skips to step 4.
- A next root is registered already: the page shows it and offers the switch instead of making another.
- The old root has ended: no cross-signature is possible, and the page points to "Without the old root's key".

**Tests:** `mdm-ceremony`'s output checked with `mdm-pki` (`check_next_root`, `chain_to_roots`) for P-256,
P-384 and RSA roots; a kit of today opened, extended, sealed and opened again with nothing lost; a kit of
the new form opened by `kit-open`; the console's steps, also after an interruption; the whole flow against
a lab server with a Linux agent that follows the rotation.

**Decided by the owner (20 Dec 2026):** the new kit keeps the old root's private key. It is needed to sign
for a device or a certificate that only knows the old root, until the old root is retired. Leaving it out
would mean keeping both kit files.

## Build spec: CA files as PEM, DER and PKCS#12

Asked for by the owner on 20 Dec 2026: show CAs as PEM certificates and private keys where possible, and
download or import them as P12, PEM and CER/DER; PEM is the only format shown as text to copy. Built the
same day on `feature/next-root-browser` (`mdm_ceremony::formats`, `console/src/caFiles.ts`,
`caFormats.tsx`); security path, the code needs the owner's review.

| What | Shown | Saved as | Imported from |
| --- | --- | --- | --- |
| Certificate of a root or intermediate | PEM | PEM, CER, DER | PEM, CER, DER, P12 (a chain is fine: the right certificate is picked) |
| Private key of a root | PEM, only from an opened recovery kit | PEM or P12, with the certificate | P12 or PEM, only in Key setup, into the kit |
| Private key of an intermediate | never | never | never |

**Why intermediate keys stay on the server.** They are made there, sealed under the KEK, and no route
returns them. A route that did would let anyone with an Owner's session copy a key that issues device and
server certificates, without a trace on any device. A root's key is different: the admin holds it already,
in the kit.

**Where files are read.** In the browser, by the module of Key setup, never on the server. `certificates()`
has no way to return a key (its result holds certificates only), so a P12 or PEM file with a key can be
picked anywhere without the key being sent. `root_ca()` returns a key and is used by Key setup alone.
The server's routes are unchanged: they take one PEM certificate and check it as before.

**What is checked on an imported root:** certificate and key belong together, it is self-signed, a CA that
may sign CAs below it (path length, key usage), has not ended, has a key identifier, is ECDSA P-256 or P-384
or RSA of at least 4096 bits, and its name comes out of a trial signature byte for byte (else no chain
would build).

**Formats.** P12 files are written with PBES2 (PBKDF2-HMAC-SHA-256, 200,000 rounds, AES-256-CBC) and an
HMAC-SHA-256 check, and need a password of at least 16 characters; older P12 files (3DES, RC2) are read but
never written. Keys in PEM may be PKCS#8, SEC 1 or PKCS#1. Encrypted PEM keys are refused with a hint to use
P12. Files over 1 MB are refused.

**Tests:** P-256, P-384 and RSA 4096 roots through P12 and PEM and back, then signing; files made by OpenSSL,
also with the old algorithms; our P12 opened by OpenSSL; no key in what `certificates()` returns; wrong
passwords, cut-off files, a key of another root, an intermediate in place of a root.
