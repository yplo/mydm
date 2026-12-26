# Built-in certificate authority

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


On first setup the MDM generates its own root CA and intermediate CAs, and every device receives the root during enrollment. No external PKI is needed, although the MDM can chain to one if you have it.

**Hierarchy (created by the setup wizard):**

| CA | Signs | Lifetime | Key kept |
| --- | --- | --- | --- |
| Root CA | The intermediate CAs only | 15 years | Offline: exported to encrypted removable media or a hardware token after setup, and removed from the server |
| Device identity CA | Device client certificates for mTLS (API, MQTT, sync) | 5 years | On the server, encrypted |
| Server TLS CA | Certificates for the console, API, MQTT, edge caches, Headscale, DERP relays, RADIUS | 5 years | On the server, encrypted |
| Network CA | Wi-Fi and wired 802.1X client certificates for devices and users | 5 years | On the server, encrypted |
| Staging CA (`staging`) | Client certificates of paired remote staging machines (mTLS to `/staging/v1`; owner's decision 5 Dec 2026) | 5 years | On the server, encrypted |
| Edge CA (`edge`) | Client certificates of branch-site edges (mTLS to `/edge/v1`; owner's decision 5 Dec 2026, so edges and devices never share an issuer) | 5 years | On the server, encrypted |
| Code-signing CA (`code_signing`, optional) | The code-signing certificate that signs uploaded EXEs and MSIs that came unsigned, and the local RFC 3161 time-stamping certificate ([Code signing](code-signing.md), built 16 Dec 2026); later also the WSUS publishing certificate | 5 years | On the server, encrypted |

The Ed25519 keys that sign policies, commands and releases stay separate from this hierarchy, so a leaked TLS key still can't forge a policy (see Key inventory and rotation).

**Engine:** the `mdm-pki` service, built on the rcgen crate and the only process that can read the CA keys. It issues and renews device, server and network certificates and publishes CRLs. It also runs an ACME server for all platforms (see ACME for all platforms below), and a SCEP endpoint only if an outside system requires it.

**Distribution at enrollment:**

1. **First contact is pinned, never trust-on-first-use:** Android gets the root's hash in the QR code; Windows and Linux installers built by the MDM embed it; OIDC enrollment links include it.
2. The enrollment response includes the root and intermediate certificates. The agent checks them against the pinned hash before using them.
3. The agent installs the root into the device's trust store, so browsers and other apps also trust the MDM's internal services (console, app store, mirrors):
   - Windows: local machine Trusted Root store (plus Trusted Publishers for the code-signing CA, if enabled)
   - Linux: system trust store via `update-ca-certificates` or `update-ca-trust`
   - Android fully managed: system-wide through the device-owner API; work profile: inside the work profile only
4. The device then gets its own identity certificate from the Device identity CA, with its key created on the device (TPM or Android Keystore where available).

**Android caveat:** apps built for Android 7 and later ignore CAs added by an admin unless they opt in. The MDM agent pins the root itself, and Chrome accepts admin-installed CAs, but other third-party apps that must reach internal services may need a network security config that trusts them.

**Running it:**

- **Server certificates** renew automatically through ACME, every 90 days.
- **Device certificates** last 1 year and renew automatically at 70% of their lifetime over mTLS; retired devices are revoked at once.
- **Revocation:** CRLs are published at a URL on the MDM and checked by the API, the MQTT broker and RADIUS. OCSP is optional.
- **Rotation** (as built: [Root CA rotation](root-ca-rotation.md)): a new intermediate or root is pushed to devices in a signed policy before it is used (the pin set in Certificate pinning holds old and new). A root change needs the offline root key and two admins.
- **Corporate PKI option:** instead of a self-made root, the MDM's intermediates can be signed by your corporate root, so existing devices already trust them.
- **Console:** a PKI page shows the hierarchy, expiry dates, issued and revoked certificates, and lets admins download the root for devices the MDM doesn't manage.
- **Database:** `cert_authorities` (role, certificate, encrypted key reference, not\_after, parent) alongside `issued_certs`.

**Certificate names** (owner, 24 Dec 2026: "read the certificate name from the common name field and do not show the name field"; `mdm_pki::cert_name`, `mdm-api/src/cert_names.rs`): nobody types a name for a CA certificate in a policy. The editor shows the name it reads through `POST /api/v1/certificates/inspect` (`policy.view`), and publishing fills it in.

- **Name:** the common name; without one the first subject alternative name, then the organization, then `Certificate` and the start of the SHA-256.
- **In `desktop.ca_certificates@1`** `name` always follows the certificate, also over a name a caller sent. Every agent refuses characters outside `A-Z a-z 0-9 . _ ( ) -` and space, so others are left out, and a common name with none of these gives way to the next choice. Certificates in one setting that share a name each get the start of their SHA-256: `Corp Root (3fa9c1d2)`.
- **In `android.ca_certificate@1`** the hidden field is `GUID`, what phones know the certificate by. It is filled in when empty, always with the SHA-256 part. An id in use stays: an agent given a new id for the same certificate would remove the certificate until its next round. Only an id made this way for another certificate is renewed.
- **A certificate that can't be read** is refused at publish when it has no name; with one it is left as it was.

**Import from file** (owner, 24 Dec 2026: "add button to import from file der cer pem", "And p12 chain"; console `certificateImport.tsx`, `certificateFile.ts` `foundIn`): the CA certificate settings take PEM, CRT, CER, DER, P12 and PFX files.

- **Read in the browser** by the ceremony module (`mdm_ceremony::formats::certificates`), which leaves private keys out. Neither the file, a P12 file's password nor its key is sent; the server only gets the CA certificates, first through `POST /api/v1/certificates/inspect`, then in the policy. RC2 and 3DES P12 files are read too.
- **Shown before it is added:** each certificate with its name, expiry date and fingerprint. A certificate whose issuer is itself is added as root, every other CA certificate (also a cross-signed one) as intermediate. A certificate that isn't a CA's, such as the server's own in a P12 file, is left out and marked so, like one the list has already.
- **A setting with one certificate** (`android.ca_certificate@1`, or an entry of the list) asks which one to use when the file holds several. Importing into an entry of the list sets its store too, in place of what was chosen before.

**What may be trusted** (25 Dec 2026, owner approved 26 Dec 2026; `mdm-api/src/cert_trust.rs`): the server checks the certificates of `desktop.ca_certificates@1` and `android.ca_certificate@1` whenever a policy is published, so the console, the API and `mydmctl` meet the same rule.

- **Every certificate must be a CA's** (basic constraints) and readable. Nothing excuses one that isn't.
- **A certificate for the root store must be self-signed:** its issuer is itself and its signature verifies with its own key. Equal names are not enough: a cross-signed certificate can carry them too. A root signed in a way MyDM can't check (such as MD5) counts as not self-signed.
- **"Trust it anyway"** (`trust_anyway` on the certificate, `mdm.trust_anyway` on the Android setting) is for an intermediate or cross-signed certificate that is trusted as a root on purpose. Each publish by an admin that relies on it is audited as `policy.certificate_trusted_anyway`. It belongs to one certificate: the editor clears it when another is put in its place. Agents ignore the field.
- **Certificates the policy already has only warn.** A certificate in the policy's newest version, in the same kind of store, never stops a publish, so existing policies, rollouts and stacks go on. The warning is in the editor, in a draft's `warnings` and in the `warnings` of the publish answer. Moving a certificate to the root store, or adding it to another policy, counts as new.
- **Not checked:** key usage, expiry, weak keys and signatures, and an intermediate whose root is missing.

**One setting for every platform** (owner, 24 Dec 2026; `mdm-api/src/cert_names.rs` `share`, console `settingPlatforms.ts` `editable`): `desktop.ca_certificates@1` can be ticked for Android too (`x-optional-platforms` in its schema: offered, never a default). At publish the server makes one `android.ca_certificate@1` per trusted root, with the id `shared-ca-<setting id>-<start of the SHA-256>`, so phones need no new agent.

- **Intermediates stay off phones:** Android has no store for them, and there each would be trusted by itself.
- **The signed desktop setting doesn't name Android,** since phones would report its type unsupported. The settings made from it are the record of the tick: the editor shows them as the tick, and a version that is read and published again through the API is recognised by them. To stop sharing through the API, leave them out.
- **Android alone** works too: then only the Android settings are signed, and the editor makes the shared setting again from them. Intermediates in it are not kept, since no phone gets them.
- **`android.ca_certificate@1`** is no longer offered under Add a setting (`x-replaced-by` in its schema). Existing ones keep working and can be edited; the API still takes new ones.
- **Merging:** settings with the same id replace each other per type. Where a second policy overrides the desktop setting, phones keep the roots of both. The same goes for a stacked policy whose base is shared with Android.
- **Emulator run:** `android/scripts/ca-certs-emulator-test.py` against `lab.sh up certnames`: ticked, unticked, Android alone, and an existing Android setting replaced.

**ACME for all platforms:**

`mdm-pki` also runs an ACME server (the protocol Let's Encrypt uses, RFC 8555), so any machine on the network can get and renew certificates from the internal CA automatically.

- **Clients:** standard ACME clients work unchanged: win-acme or Posh-ACME on Windows, certbot, acme.sh, Caddy or Traefik on Linux. The MDM agent also has a built-in ACME client on Windows, Linux and Android, driven by an `acme_cert` policy setting.
- **Built-in client use:** the agent requests a certificate for the names in the policy, installs it where the policy says (Windows certificate store and IIS binding, a file path for nginx or Apache on Linux, the KeyChain on Android for apps that need it), renews it at two-thirds of its lifetime, and reports expiry.
- **Who may ask:** ACME accounts must be bound to the MDM with external account binding keys. Enrolled devices get theirs automatically; other servers get one from an admin. Unknown clients are refused.
- **Which names:** each binding has a name policy, for example `*.site-a.corp.lan` for one group, so a device can't request a certificate for another team's server.
- **Challenges:** HTTP-01 and TLS-ALPN-01 work inside the offline network because the CA reaches hosts directly. DNS-01 works with internal DNS servers that accept dynamic updates (RFC 2136). For enrolled devices, the MDM's own device identity can stand in for a challenge, since it already knows which device owns which name.
- **Lifetimes:** 90 days by default, shorter if wanted; revocation through ACME or the console, published in the CRL.
- **Issued from:** the Server TLS CA, so every device that trusts the MDM root trusts these certificates.
- **Security:** ACME is off until an admin enables it, and every issuance is in the audit log.
