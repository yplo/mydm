# Code signing of uploaded Windows programs and installers

Design of one part of MyDM. The order in which work is done is in [`PLAN.md`](../../PLAN.md); the
open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). The admin's guide is
[WEB-ADMIN.md, Code signing](../WEB-ADMIN.md#code-signing).

<!-- toc:begin -->
**Contents**

- [What was asked](#what-was-asked)
- [How it works](#how-it-works)
- [Authenticode in Rust (`mdm-codesign`)](#authenticode-in-rust-mdm-codesign)
- [Security notes](#security-notes)
- [Not yet](#not-yet)
<!-- toc:end -->

## What was asked

The owner, 16 Dec 2026: "Also allow signing of windows exe and msi using the ca root. Setup code
signing certificates for such executables that are not signed and sign it", and "Also allow local
timestamping". Built on branch `feature/codesign` (on top of `feature/ca-cert-extensions`).

## How it works

Since 29 Dec 2026 everything below exists once per key family: ECDSA, and RSA 4096 when an RSA
code-signing CA is in use ([RSA code signing](rsa-code-signing.md)).

1. **The code-signing CA** is a new intermediate role, `code_signing` ("MyDM Code Signing CA"),
   made like the others: the server makes its key (wrapped under the KEK), the offline root signs
   its request (`mydmctl keytool ca-sign-intermediate`), the signed certificate is uploaded
   (Settings, Certificate authorities). Path length 0: it issues end certificates only.
2. **Two certificates** come from it, issued by the server itself on first use
   (`mdm_http::codesign::in_use`), each with its own P-256 key made on the server and kept wrapped
   under the KEK (`signing_cert:<tenant>:<id>`):
   - **code signing**: key usage digitalSignature, EKU codeSigning; subject CN is the publisher
     name (setting `codesign.publisher`, else Branding's Organization, else "MyDM") with the CA's O
     and C. Windows shows the CN as the verified publisher. Two years, capped at the CA's end.
   - **time stamping**: EKU timeStamping only, **critical** (RFC 3161 §2.3; OpenSSL and Windows
     refuse a time-stamp signer without it); CN "<publisher> Time Stamping". Five years, capped.
   Both carry the CA's caIssuers and CRL addresses (`IssuerLinks`). A new one is issued 30 days
   before the end, when the CA was replaced, or when the publisher name changed; the old one is
   `retired` (what it signed stays valid). Table `signing_certs` (migration
   `20261216000600_code_signing`); one active per purpose.
3. **Signing an upload** (`POST /api/v1/apps/desktop`, `mdm-api/src/codesign.rs`): after the
   package is read, an EXE or MSI without an Authenticode signature is signed when
   `codesign.sign_unsigned` is on (default). The signed copy is a new blob in the content store,
   and the suggested `desktop.applications@1` value points at it; the upload as it came stays,
   linked in `signed_content` (so the same upload again gives the same signed copy). The answer's
   `signature` says `signed`, `already_signed`, `not_signed` (with the reason: no CA yet, no KEK,
   a damaged file) or `not_applicable`. Signing never fails an upload. A file that is already
   signed, by anyone, is never changed. `POST /api/v1/content/{sha256}/sign` signs a file uploaded
   before; the policies that use the old SHA-256 are not changed.
4. **Time stamps** (`codesign.timestamp`): `local` (default) asks MyDM's own time-stamping
   authority in-process, so signing works offline; `url` asks the RFC 3161 server in
   `codesign.timestamp_url` (through `network.proxy_url`) and falls back to MyDM's own when it
   can't be reached; `off` signs without one (the signature then ends with the certificate). The
   token is checked (digest, nonce, signature) before it goes into the file.
5. **The public time-stamping address** `POST /pki/tsa` on the device API answers
   `application/timestamp-query` with `application/timestamp-reply` when `codesign.tsa_public` is
   on (default off), so build tools can time-stamp with MyDM (`signtool sign /tr
   <device address>/pki/tsa /td sha256`, `osslsigncode -ts`). Public like the CRL, rate-limited as
   a public route; it only says a digest existed at a time.
6. **Trust on Windows devices** (`codesign.trust_on_devices`, default on): each device group's
   Settings policy (the managed policy `Settings: <group>`, priority 0) carries the new setting
   type `windows.code_signing_trust@1` with the roots in use (Trusted Root), the code-signing CAs
   (Intermediate) and the code-signing certificates not ended or revoked (Trusted Publishers).
   The agent adds them with `certutil -addstore` and removes only what it added. A setting type of
   its own, so an admin's `desktop.ca_certificates@1` never replaces it. It is published when the
   first code-signing certificate is issued, on renewal, when the two settings change, and by the
   Windows Update round every few minutes when a group is behind (a root was switched to).
7. **Renewal and revocation**: `POST /api/v1/code-signing/renew` (`key.manage`) issues a new
   certificate for a purpose now; with `revoke` the old one is `revoked` and goes on the
   code-signing CA's CRL (`/pki/crl/<ca id>`), and devices stop getting it as a trusted publisher.
   `GET /api/v1/code-signing` (`key.view`) lists the CA and the certificates.
8. **A code-signing CA revoked as compromised** (`POST /api/v1/pki/intermediates/{id}/withdraw`)
   takes every certificate it issued with it, also earlier ones: they go on its CRL, the groups'
   Settings policies stop carrying the CA and its publishers, and a file it signed is signed again
   when it is uploaded again. Migration `20270103000100` does the same for CAs revoked earlier.

## Authenticode in Rust (`mdm-codesign`)

Pure Rust, on the Linux server (no Windows tool, AGENTS.md), checked byte for byte against
osslsigncode:

- **PE** (`pe.rs`): the Authenticode digest covers the file except the header checksum, the
  certificate-table directory entry and the table; an unsigned file is padded to 8 bytes first.
  The signature is appended as a `WIN_CERTIFICATE` (revision 2.0, PKCS_SIGNED_DATA), the directory
  entry set and the checksum recomputed. Payloads after the sections (NSIS, Inno Setup, WiX Burn,
  7-Zip's installer) stay where they are.
- **MSI** (`msi.rs`): the digest is over every stream's content, storage by storage, names
  compared as raw UTF-16LE bytes with their terminator (a longer name first when one is a prefix),
  each storage's CLSID after its children; the signature is the root's `\x05DigitalSignature`
  stream (written with the `cfb` crate). `MsiDigitalSignatureEx` isn't written.
- **PKCS#7** (`cms.rs`): `SignedData` v1 with `SpcIndirectDataContent` (`SpcPeImageData` or the
  MSI `SpcSipInfo`), SHA-256, signed attributes contentType, messageDigest (over the content's
  value octets, as Authenticode wants), SpcSpOpusInfo (program name: the product name) and
  SpcStatementType (individual), the signer and its CA in the certificates. The time stamp is the
  unsigned attribute `1.3.6.1.4.1.311.3.3.1` (an RFC 3161 token over the signature value).
- **RFC 3161** (`tsa.rs`): requests (SHA-256 imprint, nonce, certReq), reading answers, and the
  authority: `TSTInfo` v1 with the policy `2.25.145317416829113637812092779339596187457` (a UUID
  arc, no registered number needed), a random serial, one-second accuracy and the nonce, signed
  as CMS v3 with signingCertificateV2. Requests with SHA-1, SHA-256, SHA-384 or SHA-512 imprints
  are taken; other algorithms, other policies and extensions are refused with an RFC 3161 failure.
- Keys: ECDSA P-256 (what the CA issues today) and RSA (PKCS#1 v1.5), so certificates with RSA
  keys from the coming key-type choice work unchanged.

Checked: unit tests sign generated EXEs and MSIs with ECDSA and RSA keys and read them back;
`cargo test -p mdm-codesign -- --ignored` has osslsigncode verify the chain, the purposes and the
time stamp of every file, including real unsigned installers given in
`MDM_CODESIGN_TEST_FILES` (7-Zip 25.01's EXE and MSI pass); Windows' `Get-AuthenticodeSignature`
reads the signer and the time-stamp signer of those files ("not trusted" only because the test root
wasn't installed). `mdm-device/tests/codesign_flow.rs` runs the server flow end to end.

## Security notes

- The code-signing and time-stamping keys are online (wrapped under the KEK on the server), like
  the other intermediates' keys. Anyone who controls the server can sign programs that Windows
  devices trust as from the organization: the same trust as the policy keys, which can already
  install any program. Two-admin approval isn't required for a signature (the upload itself
  needs `app.upload`); every signature is audited (`content.sign`) and every new certificate
  (`pki.signing_cert.issue`, `.retire`, `.revoke`).
- Putting the MyDM root in Windows' Trusted Root means Windows trusts whatever that root issues,
  also for TLS. The root is offline and signs only intermediates; still, turn
  `codesign.trust_on_devices` off where that is not wanted (signed files then show an unknown
  publisher, and allow lists that require signed software don't take them).
- Whoever holds a leaked code-signing CA key can still make a signature that chains to the MyDM
  root: a signed file brings its own intermediate, and the offline root publishes no list that
  names a revoked intermediate. Windows then no longer sees a *trusted publisher*, but does see a
  valid signature. Only a new root ends that (`docs/design/root-ca-rotation.md`), or putting the
  CA in Windows' Untrusted Certificates, which MyDM does with **Block on Windows devices**
  ([Untrusted certificates](untrusted-certificates.md)).
- Only unsigned files are signed: a vendor's signature is never replaced, so MyDM can't be made
  to claim another publisher's software.
- SmartScreen still warns about a signed file that came from the internet ("Windows protected your
  PC", unrecognised app): the signature gives it a publisher's name there, not a reputation. Seen on
  the Windows 11 lab VM on 29 Dec 2026 with a file marked as downloaded. Files the agent installs
  carry no such mark.

## Not yet

- ECDSA signatures are checked on Windows 10 and 11; Windows 7, 8 and 8.1 are untested with
  them. RSA certificates from the coming key-type choice are the safe option for such fleets.
- Signing what staging downloads from feeds (Chocolatey, winget) when it is unsigned, and app
  control rules by publisher (the MyDM certificate) are follow-ups.
- `MsiDigitalSignatureEx` (metadata) signatures and page hashes aren't written; Windows doesn't
  need them.
