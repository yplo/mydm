# Key inventory and rotation

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Every key and secret in the MDM has a version, a planned lifetime and a rotation procedure that doesn't strand devices. Each signature and each encrypted item names the key version that produced it (`kid`), and devices accept old and new key versions side by side during an overlap window, so any key can be rolled routinely or in an emergency.

**Dual signing (owner, 4 Dec 2026; contract §29):** every signing role (trust root, policy, command, release) may hold an ML-DSA-65 key beside its Ed25519 key, one active per algorithm, rotated with the same `next → active → retiring → retired` steps and the same overlap; ML-DSA private keys are 32-byte FIPS 204 seeds kept like Ed25519 seeds (online under the KEK, offline in the keytool's files). The key manifest's `require_algs` turns ML-DSA from optional into required once every agent verifies it.

**Signing keys and the trust root:**

Agents no longer trust single hard-coded signing keys. They trust one **tenant trust root**, and learn every other signing key from a signed **key manifest**. This follows the approach of The Update Framework (TUF): an offline root delegates to online keys by role.

| Key (per tenant, Ed25519) | Signs | Held | Default lifetime |
| --- | --- | --- | --- |
| Trust root | Key manifests only | Offline: hardware token or encrypted removable media; 2-of-N admins to use | 10 years |
| Policy signing key | Policy versions, group manifests, `agent_config`, `server_trust`, mesh ACLs, compliance profiles | `mdm-signer`; hardware token (PKCS#11) recommended, since publishing has an admin present | 2 years |
| Command signing key | Commands, per-device plan approvals, signed timestamps, discovery documents, remote staging work bundles (over `mdm_bundle@1\n` + the manifest, so never valid as an envelope signature; `Signer::sign_bundle`) | `mdm-signer`, always online | 1 year |
| Release signing key | Agent binaries and packages, upgrade bundles, content and update bundles | Offline, in the build pipeline and on staging, never on the server | 3 years |

- **Key manifest:** lists each active key by `kid` with its role, valid-from and valid-until dates, and any revoked `kid`s. It is versioned, signed by the trust root and pinned into every agent at enrollment. Agents refuse a manifest with a lower version than they hold.
- **Role separation:** an agent accepts a signature only from a key whose role covers that payload type. A leaked command key can't publish a policy, and can't sign an agent update.
- **Why commands use their own key:** commands and approvals are signed continuously and need an online key. Policies are signed when an admin publishes, so their key can sit on a hardware token. Splitting them lets the policy key stay on a hardware token, or offline, without blocking wipes, locks and unenrolls.

**Rotating a signing key (routine):**

1. Generate the new key version (on the hardware token where used) and add it to a new key manifest as "next", valid from a future date. The trust root signs the manifest in a two-admin ceremony.
2. The manifest goes to devices in the next sync, on MQTT and HTTPS alike; the console shows how many devices have it.
3. When enough of the fleet has the new manifest (default 95% of active devices, or the overlap window has passed, default 30 days), the signer switches to the new key.
4. The old key stays valid for verification for a second overlap window (default 90 days, and always longer than the command expiry and backoff cap), then is marked retired in the next manifest.
5. Devices that missed everything catch up on reconnect: they get the latest manifest first, which is signed by the trust root they already hold, and then everything signed by the new key verifies.

**Rotating the trust root:** the new root is signed by the old root (a cross-signed manifest), so a device holding only the old root can step forward through each root it missed. Requires the offline old root and two admins. Old roots are kept in the chain for at least the longest time a device may stay offline and still recover (default 3 years).

**Emergency rotation (suspected compromise):** the same steps with no overlap: a manifest revoking the compromised `kid` is signed by the trust root and pushed at once; the server re-signs every live policy version and pending command with the new key; agents reject the revoked `kid` as soon as they hold the manifest. The trust root itself can be revoked only by a pre-generated, offline-stored successor root, created at setup and held separately by a second owner.

**Certificate hierarchy:**

| Key | Rotation | How devices keep working |
| --- | --- | --- |
| Root CA | Every 15 years, or on compromise; new root cross-signed by the old | Signed list `server_trust@1` (current + next) in the sync answer before use ([as built](root-ca-rotation.md)) |
| Intermediates (device identity, server TLS, network, code-signing) | Every 5 years, started 1 year before expiry | New intermediate cross-signed; old one stays known for recovery and CRLs until its last certificate expires |
| Server TLS certificates (gateway, broker, edge, Headscale, DERP, RADIUS) | ACME, every 90 days | Chain to the pinned root; nothing to push |
| Cluster node certificates | Yearly, automatic | Issued by the server TLS CA; nodes accept old and new during roll |
| Device identity keys and certificates | Certificate renews at 70% of its life; the key pair is replaced at every second renewal (or on demand) with a new CSR through `POST /device/v1/credential/rotate` | Renewal over mTLS; the old credential keeps working until the new one is first used, or for 7 days; recovery path if expired |
| Network (802.1X) client certificates | At 70% of their life; new key each time | RADIUS trusts the network CA, not the certificate |
| ACME account binding keys | Yearly, or when a device or server leaves | Enrolled devices get the new key in a policy |

**Other keys and secrets:**

| Item | Rotation | Notes |
| --- | --- | --- |
| Key-encryption key for secrets at rest (escrowed keys, offline secrets, Wi-Fi passwords, IdP and webhook secrets) | Yearly; envelope encryption with versioned data keys, re-wrapped in the background | Unlocked at start-up by TPM-sealed key or operator passphrase; old versions kept until every item is re-wrapped |
| Code-signing certificate for uploads (P-256, `signing_certs` purpose `code_signing`; [Code signing](code-signing.md)) | Every 2 years, by the server itself 30 days before the end, when the code-signing CA is replaced or the publisher name changes; on demand with `POST /api/v1/code-signing/renew` | Time-stamped signatures stay valid after it ends, so nothing is signed again. Devices get the new certificate in Trusted Publishers in the Settings policy; the old one stays there until it ends. A leaked key: renew with `revoke`, it goes on the CA's CRL, and the files it signed must be signed again |
| Local time-stamping certificate (P-256, purpose `timestamping`, critical EKU timeStamping) | Every 5 years, by the server itself as above | Time stamps made with the old one stay valid; Windows checks them against the root |
| WSUS publishing certificate | Every 2 years, from the code-signing CA | New certificate pushed to Trusted Publishers on every device first; then WSUS switches and published items are re-signed; old one removed after the overlap |
| Mirror repo key (apt/dnf) | Every 2 years | New key published in a signed policy and installed on devices before the mirror switches; both keys trusted during overlap |
| Per-device offline secret | Every 12 months and after every use of an offline code, sent over mTLS | Device keeps the previous secret for 7 days in case the console used it |
| Android reset token | When the passcode changes and after every use | Re-armed by the agent |
| Device seal key (X25519, `kid` `dev-<hash>`, opens temporary passwords of remote resets) | By the device itself after every use and every 90 days | Made and kept on the device; the public half is in its `local_accounts` inventory. A replaced key stays 8 days, longer than a reset waits; an unknown `kid` means the admin resets again |
| Rotating local admin passwords, BitLocker and LUKS recovery keys | After each view, and on a schedule (default 30 days for admin passwords) | Already in Remote unlock and password reset; versioned history and rollback handling in Credential vault |
| Remote staging bundle key (Ed25519, per staging machine; signs its results bundles; docs/design/network-edge-and-staging-sites.md) | Made on the staging machine, private half never leaves it; rotate yearly or on demand: announce the next (`POST /staging/v1/keys`), switch (`…/keys/{kid}/activate`); the previous key stays accepted while `retiring` for 7 days, then `retired`; an admin revokes a `kid` at once (`DELETE /api/v1/staging-machines/{id}/keys/{kid}`) | The server accepts results signed by any `next`, `active` or `retiring` key of that machine (`staging_keys`); test `mdm-device/tests/staging_pairing_flow.rs` rotates while bundles keep verifying |
| Credential vault key (X25519, seals escrowed passwords) | Yearly, or at once if exposed | New key announced in the key manifest; old one kept to open older versions while every stored version is re-sealed in the background |
| Backup encryption key (age) | Every 3 years | New public key for new backups; old private keys kept offline as long as the backups they open |
| Webhook secrets | On demand, or yearly | Two secrets valid at once during rotation; requests carry both signatures |
| Reverse proxy key (`MDM_DEVICE_PROXY_KEYS`, lets a proxy pass on device certificates) | Yearly, or at once if exposed | Several valid at once: add the new one, change the proxy, remove the old one |
| Emergency account password (`admin_users.break_glass`) | Until used; reminder after `auth.break_glass_max_age_days` (default 365) | **Replace password** in the console: a new printed sheet, the old password and its sessions end at once (no overlap, one account). Only the Argon2id hash is stored |
| API tokens | Expiry required (default 1 year) | Rotate by issuing a new token with an overlap, then revoking the old one |
| Console session signing key | Monthly, automatic | Two keys valid during overlap |
| Google service account key (AMAPI mode) | Yearly, or on demand: create a new key, switch `mdm-amapi` to it, then delete the old one in Google Cloud | Held encrypted by `mdm-amapi` only |
| SAML service provider key (RSA-2048, `kid` `saml-sp-N`, signs MyDM's AuthnRequests; table `secret_keys`, purpose `saml_sp`) | Every 2 years (its self-signed certificate lasts 730 days; the console warns 30 days before): **Prepare next key** publishes the next certificate in MyDM's SAML metadata, the identity provider imports it (or reads the metadata again), **Activate** switches signing to it, **Retire** drops the old one | Private half sealed under the KEK and re-wrapped with it; identity providers that check request signatures trust both certificates while the metadata lists both. Two admin certificates of the identity provider are accepted at once in the other direction (metadata or pasted) |
| OIDC client secrets, LDAP bind passwords | On demand; console warns before expiry | Two values tried during the change |
| SSO token signing keys (ES256 and RS256, `kid` `sso-es256-N` / `sso-rs256-N`, sealed under the KEK) | By hand, yearly: prepare the next key, use it after 7 days, retire the old one after a day; replace at once after a leak | Both keys are in the published JWKS during the change, so apps verify either; an emergency replacement ends every session |
| SSO client secrets | On demand, per app | Two valid at once; stored as hashes, shown once |
| App feed credentials (private Chocolatey/NuGet API keys, winget REST keys, GitHub token for `winget_github`) | On demand, or when the feed owner expires them; set the new value as current, the old one stays as previous until the feed accepts the new one, then staging forgets it (audited `app_feed.previous_credential_retired`) | Sealed to the feed-credential key (below); staging tries current, then previous, on a 401 or 403; dropped when the feed's address moves to another host |
| Feed-credential key (X25519, `kid`) | Yearly, or at once if staging is exposed: `mdm-staging --new-feed-key <kid>` makes a pair; put the private half in front of `MDM_FEED_KEYS` on staging and the public half in `MDM_FEED_SEAL_KEY` on `mdm-api`. Staging re-seals credentials still under the older key on its next poll (audited `app_feed.credential_resealed`); then drop the old key | Private half only on staging, never in the database or on the server; the server holds the public half |
| VirusTotal API key (malware scan, `scan.virustotal_api_key`) | On demand, or when VirusTotal or the owner expires it: enter the new key as **Next VirusTotal API key**, check scans still answer, move it to the main key and clear the next one | Two values tried during the change (a refused key falls back to the next one once); sealed under the KEK and copied sealed to the feed-credential key for staging; devices never see it |
| PostgreSQL role passwords between services | On every upgrade, set by the supervisor | Services never see a password the admin chose |
| Headscale pre-auth keys and node keys | Pre-auth keys are single-use; node key expiry set by policy | Handled by Headscale and the Tailscale client |
| Break-glass owner password | After every use, and yearly | Sign-in alerts all owners |

**Running it:**

- **Key inventory page** in the console: every key and secret, its `kid`, age, next rotation date, holder and how many devices still depend on the previous version.
- **Schedules:** routine rotations are planned by `mdm-worker` and appear as tasks; online keys rotate on their own, offline ones remind owners ahead of time.
- **Audit:** every generation, activation, retirement and revocation goes to the audit log; rotation of signing keys and roots needs two admins.
- **Drills:** rotation of every key class, including an emergency signing-key revocation and a root rotation, is tested in phase 9 and after every major release.
- **Stored hashes and chains are versioned too:** stored secret hashes carry a scheme prefix (for example `s1$…`), and audit rows a `hash_version`, so hashing schemes can be upgraded without breaking verification of older rows.
- **Database:** `signing_keys` (tenant, role, kid, public key, key reference, status: next, active, retiring, retired or revoked, valid\_from, valid\_until, revoked\_at), `key_manifests` (tenant, version, body, signature) and `secret_keys` (kid, purpose, wrapped key, created, retired).

**Release signing (owner, 5 Dec 2026; built on `feature/release-signing`):** besides the tenant's own offline `release` key (which signs `agent_release@1` and is what devices trust), the published packages carry the signatures their platforms check. CI makes them only on release tags and only when the owner has added the secrets to the GitHub repository (Settings, Secrets and variables, Actions); without them the release is built unsigned, as before. Agents never type these secrets; the owner adds them, and their offline copies live in the main checkout's `.lab/release/` (never committed).

| Key (`kid` = its name and number, e.g. `codesign-1`) | Signs | GitHub secrets | Made with | Lifetime and rotation |
| --- | --- | --- | --- | --- |
| Authenticode code-signing certificate | The MSI and every program in it (`mydm-agent.exe`, `mydm-tray.exe`, `mydm-credprov.dll`, the App Store), SHA-256 with an RFC 3161 timestamp (`build-msi.sh`, `SIGN_TIMESTAMP_URL`; variable `MDM_CODESIGN_TIMESTAMP_URL`, default DigiCert's) | `MDM_CODESIGN_P12` (the .p12, base64), `MDM_CODESIGN_PASSWORD` | A certificate from a public code-signing CA (`install.ps1` requires a valid Authenticode signature); for a lab, `agent/packaging/lab-codesign.sh` | The CA's term (at most 3 years for a public certificate). Timestamped signatures stay valid after it expires, so nothing is re-signed: put the new .p12 in the secret before the old one expires; the next release uses it |
| Android release key (`android-1`) | The release APK, APK Signature Scheme v2 and v3 (`android/scripts/sign-apk.sh`; minSdk 26 needs no v1) | `MDM_ANDROID_KEYSTORE` (PKCS#12, base64), `MDM_ANDROID_KEYSTORE_PASSWORD`; variable `MDM_ANDROID_KEY_ALIAS` (default `mydm`) | `keytool -genkeypair -keystore android-1.p12 -storetype PKCS12 -alias mydm -keyalg EC -groupname secp256r1 -validity 10950` | 30 years. Android accepts an update only from the same signer or a signer its v3 lineage names: to roll, `apksigner rotate --out lineage --old-signer --ks android-1.p12 --new-signer --ks android-2.p12`, keep the lineage file beside the key (`ANDROID_LINEAGE`), and sign with the new key from then on. Device-owner devices also pin the provisioning checksum: QR codes made after the switch name the new certificate |
| rpm signing key (`rpm-1`, OpenPGP) | Every `.rpm` (`agent/packaging/sign-rpm.sh`, `rpmsign --addsign`, checked with `rpm -K` against the public half before the job succeeds) | `MDM_RPM_GPG_KEY` (armored private key), `MDM_RPM_GPG_PASSWORD` | `gpg --quick-gen-key "MyDM release (rpm-1)" ed25519 sign 3y`, or RSA 4096 for RHEL 8 and older rpm | 3 years. Publish the new public key in the release notes and a signed policy (`desktop.ca_certificates` does not cover OpenPGP; admins import it with `rpm --import`) one release before switching; packages signed by the old key stay valid while it is imported |
| Release checksums key (`release-1`, OpenPGP) | `SHA256SUMS` of the GitHub release as `SHA256SUMS.asc` (`.deb` packages and static binaries have no signature of their own), its public half published beside it as `RELEASE-KEY.asc` | `MDM_RELEASE_GPG_KEY`, `MDM_RELEASE_GPG_PASSWORD` | as for rpm, `"MyDM release (release-1)"` | 3 years; may be the same key as rpm. Announce the new fingerprint in the README and the release notes of the release before the switch |

Each of these keys is a release-pipeline key, so it is never on the server and never in the key manifest; devices never depend on it alone (they check the SHA-256 the signed install script or `agent_release@1` names). A compromised one is replaced at once by changing the secret and, for Authenticode, revoking the certificate at its CA.
