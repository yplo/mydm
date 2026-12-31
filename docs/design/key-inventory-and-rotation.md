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
| Publisher key (optional, off by default) | MyDM's agent index, so that devices take new agent versions without the tenant's release key ([automatic agent releases](automatic-agent-releases.md)). Only its public half is here | GitHub's release run (`MDM_INDEX_KEY`), not the tenant | 3 years in the manifest |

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

**Emergency rotation (suspected compromise):** the same steps with no overlap: a manifest revoking the compromised `kid` is signed by the trust root and pushed at once; the server signs every live policy version, group manifest and open command again with the new key ([Signing stored envelopes again](#signing-stored-envelopes-again)); agents reject the revoked `kid` as soon as they hold the manifest. The trust root itself can be revoked only by a pre-generated, offline-stored successor root, created at setup and held separately by a second owner.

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
| Key-encryption key for secrets at rest (escrowed keys, offline secrets, Wi-Fi passwords, IdP and webhook secrets) | Yearly; envelope encryption with versioned data keys, re-wrapped in the background (built without the data keys: [A new KEK](#a-new-kek)) | Unlocked at start-up by TPM-sealed key or operator passphrase; old versions kept until every item is re-wrapped |
| Code-signing certificates for uploads (P-256, and RSA 4096 under an RSA code-signing CA ([RSA code signing](rsa-code-signing.md)), `signing_certs` purpose `code_signing`; [Code signing](code-signing.md)) | Every 2 years, by the server itself 30 days before the end, when the code-signing CA is replaced or the publisher name changes; on demand with `POST /api/v1/code-signing/renew` | Time-stamped signatures stay valid after it ends, so nothing is signed again. Devices get the new certificate in Trusted Publishers in the Settings policy; the old one stays there until it ends. A leaked key: renew with `revoke`, it goes on the CA's CRL, and the files it signed must be signed again |
| Local time-stamping certificates (one per code-signing CA: P-256 and RSA 4096, purpose `timestamping`, critical EKU timeStamping) | Every 5 years, by the server itself as above | Time stamps made with the old one stay valid; Windows checks them against the root |
| WSUS publishing certificate | Every 2 years, from the code-signing CA | New certificate pushed to Trusted Publishers on every device first; then WSUS switches and published items are re-signed; old one removed after the overlap |
| Mirror repo key (apt/dnf) | Every 2 years | New key published in a signed policy and installed on devices before the mirror switches; both keys trusted during overlap |
| Per-device offline secret | Every 12 months and after every use of an offline code, sent over mTLS | Device keeps the previous secret for 7 days in case the console used it |
| Android reset token | When the passcode changes and after every use | Re-armed by the agent |
| Device seal key (X25519, `kid` `dev-<hash>`, opens temporary passwords of remote resets) | By the device itself after every use and every 90 days | Made and kept on the device; the public half is in its `local_accounts` inventory. A replaced key stays 8 days, longer than a reset waits; an unknown `kid` means the admin resets again |
| Rotating local admin passwords, BitLocker and LUKS recovery keys | After each view, and on a schedule (default 30 days for admin passwords) | Already in Remote unlock and password reset; versioned history and rollback handling in Credential vault |
| Remote staging bundle key (Ed25519, per staging machine; signs its results bundles; docs/design/network-edge-and-staging-sites.md) | Made on the staging machine, private half never leaves it; rotate yearly or on demand: announce the next (`POST /staging/v1/keys`), switch (`…/keys/{kid}/activate`); the previous key stays accepted while `retiring` for 7 days, then `retired`; an admin revokes a `kid` at once (`DELETE /api/v1/staging-machines/{id}/keys/{kid}`) | The server accepts results signed by any `next`, `active` or `retiring` key of that machine (`staging_keys`); test `mdm-device/tests/staging_pairing_flow.rs` rotates while bundles keep verifying |
| Credential vault key (X25519, seals escrowed passwords) | Yearly, or at once if exposed | New key announced in the key manifest; old one kept to open older versions while every stored version is re-sealed in the background. Made with **New vault key** in the console or `mydmctl keys create vault` |
| Backup encryption key (age) | Every 3 years | New public key for new backups; old private keys kept offline as long as the backups they open |
| Webhook secrets | On demand, or yearly | Two secrets valid at once during rotation; requests carry both signatures |
| Reverse proxy key (`MDM_DEVICE_PROXY_KEYS`, lets a proxy pass on device certificates) | Yearly, or at once if exposed | Several valid at once: add the new one, change the proxy, remove the old one |
| Diagnostics keys (`MDM_DIAGNOSTIC_KEYS`) | Yearly, or at once if exposed | Several valid at once. They grant no access, only the normal answers instead of the quiet ones |
| Bootstrap admin tokens (`MDM_ADMIN_TOKENS`) | Yearly; better taken out once there is an Owner or emergency account | Several valid at once |
| Emergency account password (`admin_users.break_glass`) | Until used; reminder after `auth.break_glass_max_age_days` (default 365) | **Replace password** in the console: a new printed sheet, the old password and its sessions end at once (no overlap, one account). Only the Argon2id hash is stored |
| API tokens | Expiry required (default 1 year) | Rotate by issuing a new token with an overlap, then revoking the old one |
| Console session signing key | Monthly, automatic | Two keys valid during overlap |
| Google service account key (AMAPI mode) | Yearly, or on demand: create a new key, switch `mdm-amapi` to it, then delete the old one in Google Cloud | Held encrypted by `mdm-amapi` only |
| SAML service provider key (RSA-2048, `kid` `saml-sp-N`, signs MyDM's AuthnRequests and opens assertions encrypted to it; table `secret_keys`, purpose `saml_sp`) | Every 2 years (its self-signed certificate lasts 730 days; the console warns 30 days before): **Prepare next key** publishes the next certificate in MyDM's SAML metadata, the identity provider imports it (or reads the metadata again), **Activate** switches signing to it, **Retire** drops the old one (where assertions are encrypted, only once the identity provider encrypts to the new certificate) | Private half sealed under the KEK and re-wrapped with it; identity providers that check request signatures trust both certificates while the metadata lists both; assertions encrypted to the active, next or retiring key open. Two admin certificates of the identity provider are accepted at once in the other direction (metadata or pasted) |
| Client key at the OpenID Connect provider (RSA-2048, `kid` `oidc-client-N`, signs client assertions instead of a client secret; table `secret_keys`, purpose `oidc_client`) | Every 2 years (its self-signed certificate lasts 730 days; the console warns 30 days before): **Prepare next key**, upload its certificate at the provider, **Activate** (tested first), **Retire** the old one and remove its certificate at the provider. After a leak: the same, at once, removing the old certificate at the provider first | Private half sealed under the KEK and re-wrapped with it; the provider holds both certificates during the change, and the old key can be made active again until it is retired |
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
- **Audit:** every generation, activation, retirement and revocation goes to the audit log; rotation of signing keys and roots needs two admins where `keys.two_admin` is on ([below](#build-spec-two-admins-for-key-operations)).
- **Drills:** rotation of every key class, including an emergency signing-key revocation and a root rotation, is tested in phase 9 and after every major release ([The rotation drill](#the-rotation-drill)).
- **Stored hashes and chains are versioned too:** stored secret hashes carry a scheme prefix (for example `s1$…`), and audit rows a `hash_version`, so hashing schemes can be upgraded without breaking verification of older rows.
- **Database:** `signing_keys` (tenant, role, kid, public key, key reference, status: next, active, retiring, retired or revoked, valid\_from, valid\_until, revoked\_at), `key_manifests` (tenant, version, body, signature) and `secret_keys` (kid, purpose, wrapped key, created, retired).

### Keys from the server's environment

Built 25 Dec 2026 (branch `feature/key-reminders`); security path: it handles the keys of the environment, so the owner reviews the code.
Signing keys and certificates carry an end date. Keys in the environment don't, so nobody was told when one was due.

- **What:** `MDM_KEK`, `MDM_BACKUP_RECIPIENTS`, `MDM_DEVICE_PROXY_KEYS`, `MDM_DIAGNOSTIC_KEYS`, `MDM_FEED_SEAL_KEY` and `MDM_ADMIN_TOKENS`. `mdm-api` sees all of them in the one container. Left out: secrets made at each start (`MDM_INTERNAL_KEY`, the demo token), one-time ones (join token, setup code) and those without an overlap (database and proxy passwords).
- **When:** once at each start of `mdm-api` (`mdm-api/src/environment_keys.rs` `record`), since the environment changes only with a restart. Table `environment_keys` (`mdm_db::environment_keys`, migration `20261230000400`, row-level security, no right for `mdm-device`). A key taken out keeps its row, so one that comes back keeps its age.
- **Recognising a key without storing it:** a key with a `kid` is known by it, and only by it. For the others the row holds the SHA-256 of the secret, sealed under the KEK. A plain or salted hash would let anyone with a copy of the database or a backup test guesses against it, which matters for a token somebody typed instead of generating. The KEK is never in the database, so the sealed value says nothing. It is sealed again when the KEK rolls. Without a KEK nothing is recorded.
- **Unknown age:** keys found at the first start that watches an existing installation (setup step `environment_keys`), and keys whose mark no longer opens because the KEK was replaced without an overlap, have `age_known = false`. The console says "may be older" and "at least".
- **Reminder:** due once the time since the first sight reaches the lifetime, a setting `pki.*_max_age_days` (0 = off). `replace`, or `remove` when a newer key of the same kind is there. For the KEK only the first counts: older ones must stay, because signing keys, CA keys and offline secrets are not sealed again by themselves.
- **Shown:** `environment_keys` in `GET /api/v1/pki/health` (permission `key.view`), and so on the home page, on Settings → Signing keys (`console/src/environmentKeys.tsx`) and in `mydmctl pki health`. No answer, log or audit entry carries a key, its hash or the mark; the audit entries `environment_key.added` and `environment_key.removed` name the kind and the `kid`.
- **Tests:** `mdm-device/tests/environment_keys_flow.rs`, unit tests in the module, `console/src/environmentKeys.test.ts`.

### Release signing

**Release signing (owner, 5 Dec 2026; built on `feature/release-signing`):** besides the tenant's own offline `release` key (which signs `agent_release@1` and is what devices trust), the published packages carry the signatures their platforms check. CI makes them only on release tags and only when the owner has added the secrets to the GitHub repository (Settings, Secrets and variables, Actions); without them the release is built unsigned, as before (the Android app then goes out as `mydm-agent-<version>-android-unsigned.apk`, for sites that sign it with a key of their own). Agents never type these secrets; the owner adds them, and their offline copies live in the main checkout's `.lab/release/` (never committed).

| Key (`kid` = its name and number, e.g. `codesign-1`) | Signs | GitHub secrets | Made with | Lifetime and rotation |
| --- | --- | --- | --- | --- |
| Authenticode code-signing certificate | The MSI and every program in it (`mydm-agent.exe`, `mydm-tray.exe`, `mydm-sync.exe`, `mydm-credprov.dll`, the App Store), SHA-256 with an RFC 3161 timestamp | One provider, picked by the variable `MDM_CODESIGN_PROVIDER` (see [Signing the Windows agent](#signing-the-windows-agent)): `p12` (`MDM_CODESIGN_P12`, `MDM_CODESIGN_PASSWORD`), `azure` (Azure Artifact Signing) or `signpath` (SignPath) | A certificate the provider holds, or a `.p12` from a CA; for a lab, `agent/packaging/lab-codesign.sh` | The provider's or CA's term. Timestamped signatures stay valid after it expires, so nothing is re-signed |
| Android release key (`android-1`) | The release APK, APK Signature Scheme v2 and v3 (`android/scripts/sign-apk.sh`; minSdk 26 needs no v1) | `MDM_ANDROID_KEYSTORE` (PKCS#12, base64), `MDM_ANDROID_KEYSTORE_PASSWORD`; variable `MDM_ANDROID_KEY_ALIAS` (default `mydm`) | `keytool -genkeypair -keystore android-1.p12 -storetype PKCS12 -alias mydm -keyalg EC -groupname secp256r1 -validity 10950` | 30 years. Android accepts an update only from the same signer or a signer its v3 lineage names: to roll, `apksigner rotate --out lineage --old-signer --ks android-1.p12 --new-signer --ks android-2.p12`, keep the lineage file beside the key (`ANDROID_LINEAGE`), and sign with the new key from then on. Device-owner devices also pin the provisioning checksum: QR codes made after the switch name the new certificate |
| rpm signing key (`rpm-1`, OpenPGP) | Every `.rpm` (`agent/packaging/sign-rpm.sh`, `rpmsign --addsign`, checked with `rpm -K` against the public half before the job succeeds) | `MDM_RPM_GPG_KEY` (armored private key), `MDM_RPM_GPG_PASSWORD` | `gpg --quick-gen-key "MyDM release (rpm-1)" ed25519 sign 3y`, or RSA 4096 for RHEL 8 and older rpm | 3 years. Publish the new public key in the release notes and a signed policy (`desktop.ca_certificates` does not cover OpenPGP; admins import it with `rpm --import`) one release before switching; packages signed by the old key stay valid while it is imported |
| Release checksums key (`release-1`, OpenPGP) | `SHA256SUMS` of the GitHub release as `SHA256SUMS.asc` (`.deb` packages and static binaries have no signature of their own), its public half published beside it as `RELEASE-KEY.asc` | `MDM_RELEASE_GPG_KEY`, `MDM_RELEASE_GPG_PASSWORD` | as for rpm, `"MyDM release (release-1)"` | 3 years; may be the same key as rpm. Announce the new fingerprint in the README and the release notes of the release before the switch |

**The agent index's second signature** (25 Dec 2026; security path). The publisher's index of agent packages (`agent_index@1`, [design](agent-and-server-updates-from-the-console.md)) can carry an ML-DSA-65 signature beside its Ed25519 one. Its key belongs to the publisher, not to a tenant, so it is in no key manifest: servers pin it.

| Key | Signs | GitHub secret | Pinned by servers | Made with |
| --- | --- | --- | --- | --- |
| Index key (`index-1`, Ed25519) | `agent-index.json.sig` over the exact bytes of `agent-index.json` | `MDM_INDEX_KEY` | Setting `agent_source.keys`, else the image's `MDM_AGENT_INDEX_KEYS` | `mydmctl keytool index-key-new --kid index-1 --out index-1.json` |
| ML-DSA index key (`index-pq-1`, 32-byte FIPS 204 seed) | `agent-index.json.pq.sig` (`{alg, kid, sig}`) over the same bytes | `MDM_INDEX_PQ_KEY` (optional) | Setting `agent_source.pq_keys`, else the image's `MDM_AGENT_INDEX_PQ_KEYS` | `mydmctl keytool index-key-new --alg ml-dsa-65 --kid index-pq-1 --out index-pq-1.json` |

- **A file and a list apart from the Ed25519 ones**, so servers already released notice nothing. They read at most 4096 bytes of `.sig`, and the ML-DSA signature alone is 4412 characters; and they refuse every index when one entry of `agent_source.keys` isn't an Ed25519 key. They never ask for `.pq.sig` and don't know the new setting.
- **Pinned means required.** With an ML-DSA key pinned, a server checks both signatures and refuses an index whose second one is missing, wrong or from a key that isn't pinned. That holds wherever the index comes from: staging's download, the `-agents` image, an uploaded offline bundle, a mirror. Someone who can forge Ed25519 gains nothing by leaving the file out. Without a pinned key the file isn't fetched or looked at.
- **A mirror, or an offline bundle of an older release, without the file** is refused with a message naming `agent-index.json.pq.sig`; the index and the packages the server already holds stay in use. Copy the file along. To accept such a source anyway, start the container with an empty `MDM_AGENT_INDEX_PQ_KEYS`, which gives up the protection.
- **An own publisher.** The image's ML-DSA key doesn't apply where `agent_source.keys` pins only keys that aren't the image's: an organization that signs its own index pins its own ML-DSA key or none. One key in common is enough for it to apply (`mdm_core::updates::effective_pq_keys`).
- **Remote staging:** the setting travels with the other server settings in the work bundle. Results bundles carry no index and no agent packages.
- **Turning it on (by hand, the owner):** make the key with the command above, keep the file in `.lab/release/`, and add its whole content as the secret `MDM_INDEX_PQ_KEY`. The next release then has the signature. After that release, put the printed `index-pq-1:<key>` in the repository variable `MDM_AGENT_INDEX_PQ_KEYS`; images built from then on require it. In this order the newest published index always has the signature by the time an image asks for it. With the variable set and the secret missing, `release.yml` stops before it publishes anything.
- **Rotation:** as for the Ed25519 index key: list both public halves in the variable (comma-separated) for a release or two, then swap the secret. A server that still pins only the old key refuses the index until it is updated by hand or its setting is changed.

A release tag without a provider gives unsigned MSIs and a warning in CI; `install.ps1` then refuses them unless the server's Owner-only setting `enrollment.allow_unsigned_windows_agent` is on ([Unsigned agent packages](one-line-enrollment-scripts-for-windows-and-linux.md#unsigned-agent-packages)).

#### Signing the Windows agent

Owner, 17 Dec 2026: "add a signing step to the release build using Azure's signing service or SignPath, so the setting can stay off" (branch `feature/cloud-signing`). Public CAs have kept code-signing keys in hardware or a cloud service since June 2023, so a new public certificate no longer comes as a `.p12` file: the release build signs through a cloud service instead. The repository variable `MDM_CODESIGN_PROVIDER` picks one; unset, a release with the secret `MDM_CODESIGN_P12` still signs with it as before, and a release with neither stays unsigned with a warning.

| `MDM_CODESIGN_PROVIDER` | Who signs | Where | Repository variables (public) | Secrets (the owner adds them) |
| --- | --- | --- | --- | --- |
| `p12` | A certificate file | `build-msi.sh` with osslsigncode, inside the `packages` job | `MDM_CODESIGN_TIMESTAMP_URL` (default DigiCert's) | `MDM_CODESIGN_P12` (base64), `MDM_CODESIGN_PASSWORD` |
| `azure` | Azure Artifact Signing (called Trusted Signing until 2025) | `build-msi.sh` with [jsign](https://ebourg.github.io/jsign) 7.7 (pinned by SHA-256), inside the `packages` job: the same Linux container signs the programs, builds the MSI and signs it. The job signs in to Azure with GitHub's OpenID Connect token (`azure/login`, [federated credential](#azure-sign-in-without-a-secret)) and passes a short-lived access token to jsign | `MDM_AZURE_SIGNING_ENDPOINT` (the account's region, e.g. `weu.codesigning.azure.net`), `MDM_AZURE_SIGNING_ACCOUNT`, `MDM_AZURE_SIGNING_PROFILE` (certificate profile), `MDM_AZURE_SIGNING_TENANT_ID`, `MDM_AZURE_SIGNING_CLIENT_ID`, optionally `MDM_AZURE_SIGNING_SUBSCRIPTION_ID` | None. Fallback only: `MDM_AZURE_SIGNING_CLIENT_SECRET` (when set, it is used instead of the federated credential) |
| `signpath` | SignPath (signpath.io; free for open source through the SignPath Foundation) | The job `msi-signpath` after `packages`: every MSI of the release goes to SignPath in one request through `signpath/github-action-submit-signing-request@v3`; SignPath signs our programs inside each MSI, packs them in again and signs the MSI ([agent/packaging/signpath/agent-msi.xml](../../agent/packaging/signpath/agent-msi.xml) is the project's artifact configuration). `release.yml` publishes the signed MSIs in place of the unsigned ones | `MDM_SIGNPATH_ORGANIZATION_ID`, `MDM_SIGNPATH_PROJECT` (project slug), `MDM_SIGNPATH_POLICY` (signing policy slug, default `release-signing`) | `MDM_SIGNPATH_API_TOKEN` (a CI user's token) |

Every signature carries an RFC 3161 timestamp (Azure: Microsoft's `http://timestamp.acs.microsoft.com`; its certificates live three days, so the timestamp is what keeps signatures valid). On release tags the Windows job `msi-signatures` then unpacks each MSI with an administrative install (`msiexec /a`, nothing installed) and checks the MSI and every program in it with `Get-AuthenticodeSignature` ([agent/packaging/check-signatures.ps1](../../agent/packaging/check-signatures.ps1)): with a provider set, anything not `Valid` or without a timestamp fails the run before `release.yml` publishes; without one it only lists the unsigned files. The App Store's Windows App SDK files keep Microsoft's own signature.

What each provider asks of the owner, as their pages said in Dec 2026 (check the current terms before signing up; prices were not on the pages read and are left out):

- **Azure Artifact Signing.** A paid Azure subscription (not free, trial or sponsored); an Artifact Signing account in a region; a passed identity validation, done in the portal by someone with the role **Artifact Signing Identity Verifier** (public trust: organizations in the United States, Canada, the EU, the United Kingdom, Australia, New Zealand, Japan, South Korea, Singapore, Switzerland, Norway and Israel; individual developers only in the United States or Canada; 1 to 30 business days, with registration papers issued in the last 12 months and a domain invoice if asked); a public-trust certificate profile ("Verified CN and O"); and an app registration (service principal) given the role **Artifact Signing Certificate Profile Signer** on the account, whose tenant ID and client ID go into the variables above and which trusts GitHub through a federated credential (below). Two tiers (Basic: 5,000 signatures a month, one profile of each type; Premium: 100,000), billed for the whole month from the day the account is made; a release signs 5 programs and an MSI per architecture, about 18 signatures. Windows shows the validated name as the publisher. Nothing expires on GitHub's side with the federated credential; with the fallback client secret, put a new one in the secret before the old one expires (an app registration can hold two at once).
- **SignPath (SignPath Foundation, free for open source).** For projects under an OSI-approved licence (LGPL-3.0-only is one) with no commercial dual licensing and a public repository; the certificate is issued to **SignPath Foundation**, which Windows then shows as the publisher. Every team member uses multi-factor sign-in on SignPath and GitHub; a project member approves every release's signing request on SignPath (`msi-signpath` waits up to five hours); the build runs on GitHub-hosted runners from the checked-in source (SignPath checks the origin). The project publishes a code signing policy page and the attribution "Free code signing provided by SignPath.io, certificate by SignPath Foundation" on its home and download pages, and the artifact configuration checks product name and version. Paid SignPath plans sign with the organization's own certificate the same way.
- **A `.p12` file** only for a certificate that still exists as a file, or a private CA whose root the devices trust (MyDM's own code-signing CA signs uploads, see [code signing](code-signing.md), but not the agent releases).

##### Azure sign-in without a secret

The `packages` job runs in the GitHub environment **`release-signing`** on release tags when the provider is `azure`, asks GitHub for an OpenID Connect token (`permissions: id-token: write`) and signs in with `azure/login`; Azure accepts it because the app registration trusts that environment. No secret is stored, and the access token handed to jsign lasts about an hour. Once, as the owner:

1. GitHub: Settings → Environments → **New environment** `release-signing`. Under *Deployment branches and tags* choose *Selected branches and tags* and add the tag rule `v*`, so only release tags can sign; optionally add yourself as a required reviewer, so each release waits for your click before it signs.
2. Azure portal: Microsoft Entra ID → App registrations → **New registration** (e.g. `mydm-release-signing`, single tenant, no redirect address). Note its *Application (client) ID* and *Directory (tenant) ID*.
3. That app → Certificates & secrets → **Federated credentials** → Add credential → scenario *GitHub Actions deploying Azure resources*: organization `yplo`, repository `mydm`, entity type **Environment**, environment `release-signing`. This makes the subject `repo:yplo/mydm:environment:release-signing`, audience `api://AzureADTokenExchange`, issuer `https://token.actions.githubusercontent.com`. (A subject for a tag such as `repo:yplo/mydm:ref:refs/tags/v26.12.18` matches one tag only, which is why the environment is used.)
4. The Artifact Signing account → Access control (IAM) → **Add role assignment**: role *Artifact Signing Certificate Profile Signer*, member the app registration.
5. GitHub: Settings → Secrets and variables → Actions → Variables: `MDM_CODESIGN_PROVIDER` = `azure`, and `MDM_AZURE_SIGNING_ENDPOINT`, `_ACCOUNT`, `_PROFILE`, `_TENANT_ID`, `_CLIENT_ID` (and `_SUBSCRIPTION_ID` if `azure/login` asks for one). No secret.

Fallback: if the federated credential can't be used, a client secret of the same app registration in the secret `MDM_AZURE_SIGNING_CLIENT_SECRET` makes the job skip `azure/login` and give jsign `<tenant>|<client>|<secret>` instead; delete the secret to go back.

**With the setting "Allow an unsigned Windows agent".** A signed release needs it off: `install.ps1` installs a `Valid` MSI whatever the setting says, and refuses one whose signature is present but not `Valid`. Turn it on only while releases are unsigned, and off again once the first signed release is out (the upgrade wizard's check `windows_agent_signed` then shows OK). Agents update through the signed `agent_release@1`, so devices enrolled while it was on need nothing.

**Lab check without a provider account** (18 Dec 2026): `build-msi.sh` with `SIGN_PROVIDER=azure SIGN_JSIGN_STORETYPE=PKCS12` runs the same jsign command with the lab certificate in place of Artifact Signing, and `SIGN_PROVIDER=p12` the osslsigncode path. On the Windows 11 lab VM, which trusts the lab certificate, `check-signatures.ps1 -Require` found the MSI and its five programs `Valid` and timestamped for both, and refused a copy with one byte changed (`HashMismatch`) and a wrong publisher. SignPath's action, Azure's own service and the OpenID Connect sign-in can only be tried with an account (the workflow itself is checked with actionlint).

Each of these keys is a release-pipeline key, so it is never on the server and never in the key manifest; devices never depend on it alone (they check the SHA-256 the signed install script or `agent_release@1` names). A compromised one is replaced at once by changing the secret and, for Authenticode, revoking the certificate at its CA.

<!-- toc:begin -->
**Contents**

  - [Keys from the server's environment](#keys-from-the-servers-environment)
  - [Release signing](#release-signing)
- [Build spec: two admins for key operations](#build-spec-two-admins-for-key-operations)
  - [What waits](#what-waits)
  - [A request](#a-request)
  - [Who counts as a second admin](#who-counts-as-a-second-admin)
  - [Emergencies](#emergencies)
  - [Nobody is locked out](#nobody-is-locked-out)
  - [Limits](#limits)
- [Signing stored envelopes again](#signing-stored-envelopes-again)
- [What is sealed under the KEK](#what-is-sealed-under-the-kek)
- [A new KEK](#a-new-kek)
- [The rotation drill](#the-rotation-drill)
  - [Gaps the drill found](#gaps-the-drill-found)
  - [Running the drill on a real installation](#running-the-drill-on-a-real-installation)
<!-- toc:end -->

## Build spec: two admins for key operations

Built 25 Dec 2026 on `feature/two-admin-key-changes` (security path: signing keys, certificates and
approvals; the owner's review is needed before it is merged). Code: `mdm-api/src/key_approval.rs`,
`mdm_db::key_requests` (table `key_requests`, migration `20261228000100`), console
`keyRequests.tsx`; test `mdm-device/tests/key_approval_flow.rs`. No agent, device API or signed
format changes: devices never see a request.

The server setting `keys.two_admin` (Owner only, **off by default**) turns operations on keys and
certificate authorities into requests. One Owner asks, a different Owner approves, and only then does
the server do it. `keys.request_hours` (24, 1 to 168) says how long a request waits.

### What waits

| Operation | Waits | At once, by one admin |
| --- | --- | --- |
| Make, activate or retire a signing key; register a trust root or a release key | always | |
| Revoke a signing key | | always |
| Publish a key manifest | unless it only revokes | when it only revokes |
| Register or switch to a root CA; create an intermediate; upload its certificate | always | |
| Retire a root CA, withdraw an intermediate | unless marked as leaked | when marked as leaked |

The endpoints stay as they are. With the setting on they answer `202` with `{"request": …}` instead of
the key or authority; with it off nothing changes. New routes: `GET /api/v1/key-requests[?open=true]`
(`key.view`), `POST /api/v1/key-requests/{id}/approve` with `{"digest": …}` and
`POST /api/v1/key-requests/{id}/deny` (`key.manage`; the person who asked withdraws it that way).

### A request

```mermaid
stateDiagram-v2
  direction LR
  [*] --> pending: an Owner asks
  [*] --> emergency: revoked at once by one admin
  pending --> done: a different Owner approves
  pending --> failed: it can't be done any more
  pending --> stale: the keys changed meanwhile
  pending --> denied: a different Owner refuses
  pending --> withdrawn: the requester withdraws it
  pending --> expired: nobody decided in time
```

(`key_approval.rs` `gate`, `approve` and `deny`; `expired` is worked out when a request is read.)

- **Exactly what was asked for.** The row holds the operation and its body with every default written
  out, and a SHA-256 digest over their canonical JSON. The approver sees it in words (key, role,
  fingerprint, what it replaces, which keys a manifest adds or revokes) and sends the digest back.
- **Tried first.** An operation that would be refused is refused when it is asked for: the server does
  it in a transaction and rolls back. A new intermediate's key is made at the approval, not before.
- **Checked again.** The row also holds the state of the keys or authorities it depends on. If that
  changed, the request closes as `stale`; otherwise the operation runs through the same checks as
  without the setting.
- **Once.** The operation, the status `done` and the audit entries are one transaction, under a lock
  on the row. A second approval finds it decided. The same operation asked for twice is one request.
- **No secrets.** Only public halves, certificates and signed manifests are in a row. A pasted text is
  cut down to its certificate, so a private key pasted with it is never stored.

### Who counts as a second admin

Asking and approving need a person signed in with their own normal account
(`break_glass::normal_account`). API tokens and the bootstrap token can do neither, and neither can the
emergency Owner account: one person could hold them beside their own account. The account is compared by
its ID and by its name in the audit log. A session as another account keeps the real person as the
actor, so it can't approve that person's own request either.

The audit log has `key_request.create`, `.approve`, `.denied`, `.withdrawn`, `.stale`, `.failed` and
`.emergency`. The entry of the operation itself (`signing_key.activate`, `pki.root.register`, …) names
the approver as the actor and carries `requested_by` and `request_id`. Log forwarding sends all of
them as warnings.

### Emergencies

Waiting for a second admin while a leaked key still works is worse than one admin acting alone, so
revoking goes through at once. What makes that acceptable is that it can only take trust away:

- Revoking an active key needs a replacement that a published manifest already lists, and publishing
  that manifest took two admins. **Keep a next policy and command key announced** for this.
- A key manifest goes through at once only if it revokes at least one more `kid` and brings nothing
  new: no new key or root, no changed public key or role, no longer lifetime, no retired key back in
  use, the same required algorithms (`key_approval.rs` `only_revokes`). It must be signed by the
  offline trust root in any case.
- It is listed as **Done at once by one admin** with the other requests, and the audit entries carry
  `without_second_admin`.

The price: one Owner alone can cut devices off by revoking. That Owner could already wipe devices, and
it is visible to everyone who can see the keys.

### Nobody is locked out

- **First key ceremony:** the setting can only be turned on once key setup is complete, and nothing is
  held before the first key manifest exists. Key setup in the browser and demo mode are never held.
- **Two Owners:** it can only be turned on while two enabled, normal Owner accounts exist.
- **Turning it off** needs another Owner's approval, through the settings requests, whatever
  `settings.two_admin` says. While the person asking is the only Owner there is, it applies at once.
- An operation nobody could approve is refused with that advice, instead of waiting for nothing.
- Requests that are open when the setting is turned off can still be decided, or expire.

With `keys.two_admin` on, the older rule of `settings.two_admin` that a root is not switched to by the
admin who registered it is covered by the request, so the same two people can do all steps in turns.

### Limits

- An Owner can create another Owner account and use it. That is in the audit log, not prevented.
- Not covered: signing keys of single sign-on for web apps, SAML keys, code-signing certificates the
  server renews by itself, API tokens and the key-encryption key in the environment.
- Older consoles and scripts that read the key out of the answer find `request` instead. That happens
  only once an Owner turns the setting on.

## Signing stored envelopes again

When a policy or command key is replaced, the server signs what devices can still be sent again with the active key (`mdm_signer::Signer::resign`, `mdm-api/src/resign.rs`). Nobody has to publish or send anything again. Security path: signing and keys.

**What is signed:** every version of the policies that aren't deleted (a rollback can reach each, and MyDM's own policies are among them) and every assigned version, the newest manifest of each group, the newest list of trusted roots (which also gets a new version with the new key, as [Root CA rotation](root-ca-rotation.md) says) and open commands that haven't expired. With dual signing the same goes for the role's active ML-DSA key, also one that replaces a revoked key. Everything else signed online (discovery, signed time, group lists, plan approvals, evidence reports, staging bundles) is signed when it is asked for. The broker sends a command over MQTT only when it is made.

**Where it goes:** the stored envelope and its payload never change. The new signature is a row in the insert-only table `envelope_signatures`, over the same payload bytes, with `alg` `ed25519` or `ml-dsa-65`. Version numbers, revisions and the hashes group manifests name stay as they are. `mdm_db::envelope_signatures::attach` puts signatures on when an envelope is served, in a sync and on the recovery path:

- The primary signature (`kid`, `sig`) is replaced only once its key is retired, revoked or past its end, by the active key's if there is one. While the old key is `retiring`, the envelope goes out as stored.
- ML-DSA signatures by keys that still verify are added, and those of keys that are gone are left out when there is another.

**What devices do:** agents keep the policy they verified, not the envelope, and don't check it again when a key goes. So a device that has the policy, or is offline, needs nothing. The changed signatures change the sync answer's ETag, so each device fetches the answer once more, finds the versions it already has and applies nothing new. Agents of every release verify the replaced signature as any other.

**When:**

```mermaid
flowchart TD
  A[Activate a key] --> S[Sign again with the active keys]
  R[Retire a key: before it is retired] --> S
  V[Revoke a key: after the revocation is stored] --> S
  B[Background round] --> S
  S --> C{Old signature, database row and audit log agree?}
  C -- yes --> D[Signature stored, audited signing_key.resign]
  C -- no --> E[Refused, audited signing_key.resign_refused, listed]
  S -- error --> F[Audited signing_key.resign_failed, tried again after a minute]
```

- A key only signs once it is active, and it can only be activated when a published manifest lists it. So devices know it before they see its signatures.
- Revoking never waits for the signing and never fails because of it. Devices refuse the old key only when they hold the next manifest, which is signed offline afterwards.
- Batches of 200 signatures are stored in one transaction with their audit entry. After a crash the background round does the rest: every minute for ten minutes after a start or a change of the active keys, every minute after an error, hourly otherwise.
- `GET /api/v1/keys/unsigned` (`key.view`) and Settings → Signing keys list what lacks a signature of the active keys, with the reason when it was refused.

**What is refused.** A key is replaced because it may have leaked, so a row in the database is no proof. An envelope is signed again only when all of this holds:

1. Its signature verifies under the key it names, and that key is one of this role.
2. Its payload is the row's: tenant, policy or group or device, version or revision or command ID, and stored hash.
3. The audit entry written with the row is there, unchanged (its hash and the link from the next entry fit) and names the same SHA-256. Entries for groups written before they carried the hash name each policy version with its hash, which is compared instead.
4. For a revoked key, the entry isn't younger than the revocation (one minute is allowed for the transaction).

Commands and root lists made before this release have an audit entry without a hash. They are accepted while their key isn't revoked, since the signature then proves them, and refused once it is.

**Limits.** Somebody with a leaked key but no access to the database gains nothing: only stored rows are signed. Somebody who can also add rows is stopped by the audit log. Somebody who can write every table, the audit log included, is not: the chain has no secret in it, so they can add a fitting entry. Such a person could as well make themselves an admin and let the server sign what they like. Forward the audit log to another machine ([Log forwarding](syslog-and-siem-forwarding.md)) so that such entries are seen there. A key that leaked and is only *replaced* (activate, then retire) instead of revoked gets less scrutiny: revoke it.

## What is sealed under the KEK

The one list is `SEALED` in `server/crates/mdm-db/src/sealed.rs`; anything new sealed under the KEK gets an entry there (the test `sealed_columns.rs` fails for a column with a name like `…_enc`, `…sealed…` or `…wrapped…` that isn't listed, and for a column named like a secret or `held`, or a JSON column of a table of requests, that isn't listed or marked as looked at; a sealed value in a column with another name it can't see). The associated data binds a value to its place and never changes when it moves to another key.

| Entry | Table and column | Associated data | What it is |
| --- | --- | --- | --- |
| `signing_keys` | `signing_key_material.wrapped`, key in `kek_kid` | `signing_key:<tenant>:<kid>` | Policy, command and vault keys, ML-DSA partners |
| `certificate_authorities` | `cert_authorities.key_wrapped`, key in `key_kek_kid` | `ca_key:<tenant>:<role>` | Keys of the intermediate CAs, both key families |
| `code_signing` | `signing_certs.key_wrapped`, key in `key_kek_kid` | `signing_cert:<tenant>:<id>` | Code-signing and time-stamping keys |
| `sign_on_keys` | `secret_keys.wrapped_key` (bytes of `kid$…`), key also in `wrapped_by_kid` | `<purpose>:<tenant>:<kid>`, purpose `sso_oidc`, `saml_sp` or `oidc_client` | Token keys of single sign-on, SAML keys, client keys at the identity provider |
| `settings` | `server_settings.secret_sealed` | `server_setting:<tenant>:<key>` | Secret settings |
| `setting_requests` | `setting_change_requests.changes`, each `{"<key>": {"sealed": …}}` | `server_setting:<tenant>:<key>` | Secret settings in a change for a second Owner, decided ones too |
| `identity_provider` | `identity_providers.client_secret_enc` | `oidc_client_secret:<tenant>` | Client secret at the identity provider |
| `role_requests` | `role_requests.held`, member `client_secret_enc` | `oidc_client_secret:<tenant>` | A new client secret in a single sign-on change that waits for a second Owner. **Counted, never moved:** the request's digest covers it. The old key stays needed until the request is decided or expires (`roles.request_hours`, a week at most) |
| `console_factors` | `user_factors.secret_enc` | `user_factor:<user id>` | TOTP and HOTP secrets, recovery code hashes, open security key challenges |
| `offline_secrets`, `previous_offline_secrets` | `devices.offline_secret_enc`, `.offline_secret_prev_enc` | `offline_secret:<device id>` | Offline codes |
| `signin_factors` | `signin_factors.secret_sealed` | `signin_factor:<id>` | Second factors at the devices' sign-in |
| `signin_tokens` | `signin_tokens.secret_sealed` | `signin_token:<id>` | Seeds of hardware tokens |
| `script_output`, `script_errors` | `script_run_output.stdout`, `.stderr` where `sealed` | `script-output:<run id>` | Output of script runs |
| `environment_keys` | `environment_keys.mark` | `environment_key:<tenant>:<kind>` | SHA-256 of a key from the environment that has no name |

Where no key column is named, the value is `<kid>$<base64url>`.

**Expires by itself, not moved:** what the Windows Update endpoint (`mdm-device/src/wsus.rs`) hands to clients and never stores: the session cookie (`wsus-cookie@1`, 5 days), the authorization cookie (`wsus-auth@1`, one hour) and file links (`wsus-content@1`). A client with one under a removed key gets `InvalidCookie` or a 404 and starts over at its next scan.

**Looks similar, sealed to another key:** `app_feeds.credential_enc` and `.credential_prev_enc`, `staging_secrets.sealed` (feed-credential key), `credential_versions.sealed` (vault key), `user_sync_items.ciphertext` (the person's sync password).

## A new KEK

Security path: secret storage. `mdm_api::kek_rewrap` moves everything in the list to the first key in `MDM_KEK`: at start, again every minute while something is left, and hourly (another service may have sealed something under the old key before its own restart). `mdm-api` does it alone, because the other services' database roles can't change these tables.

```mermaid
stateDiagram-v2
  [*] --> ok: one key, or nothing under an older one
  ok --> moving: new key in front, restart
  moving --> ok: everything moved
  ok --> missing: a key removed that something needs
  moving --> missing: a key removed that something needs
  missing --> moving: key put back after the newest, restart
  [*] --> off: MDM_KEK not set, nothing sealed
```

The states are those of `GET /api/v1/key-encryption` (`get_state`).

- **Batches.** 50 items per transaction, read with `FOR NO KEY UPDATE SKIP LOCKED`, so it never waits for a request or makes a deadlock. Each value is replaced only if it is still the one that was opened. A restart in the middle loses nothing: what is left still names the old key.
- **One instance** at a time, by the advisory lock `mdm.kek_rewrap`.
- **What doesn't open** is counted, logged with its kind and never changed or deleted. The old key is then never shown as removable.
- **Audit:** `kek.rewrap_started` and `kek.rewrap_finished` (moved and failed items per kind) in the default tenant's log, only in rounds that move something.
- **What an admin sees:** `GET /api/v1/key-encryption` (`key.view`): the keys, the tenant's own items per kind and key, and `removable`, which counts the whole server. The console shows it under Settings → Signing keys, `mydmctl` with `pki key-encryption`.
- **A key that is missing** while something needs it, also when `MDM_KEK` is unset: an error in the server log with the key's ID and the kinds, the state `missing`, the upgrade check `kek`, and a line on the supervisor's public status page that names neither key nor number (`MDM-KEK {"state":"missing"}`).
- **Going back:** put the old key in front again with the new one after it; everything moves back the same way. Never start with the old one alone.
- **Several servers:** put the new key **after** the old one on every server first, then in front on every server, so none meets a key it doesn't have.
- **Backups** hold what was sealed when they were made: keep an old key as long as its backups.

## The rotation drill

Every key class of the inventory with the automated test that rotates it while devices keep verifying. `server/services/mdm-device/tests/key_drill_flow.rs` is the combined drill: it rolls the online keys, the trust roots, the vault key and the key-encryption key over the public API, beside a device that syncs all along and one that was offline throughout and then syncs once. Run it with `cargo test -p mdm-device --test key_drill_flow`.

`scripts/check-key-drill.py` (CI) fails when the code gains a key role, a `secret_keys` or `signing_certs` purpose or a CA role without a row here, or when a test named here doesn't exist. A new key class needs one row, with "No test yet" until a test rotates it. IDs starting with `other:` are for keys kept elsewhere and are added by hand.

<!-- key-drill:begin -->
| ID | Key class | What the tests rotate, and what they leave out | Tests |
| --- | --- | --- | --- |
| `role:trust_root` | Trust root | Two roots after the first, one routine, one after a leak; the offline device walks from root to root | `server/services/mdm-device/tests/key_drill_flow.rs::trust_roots_roll_past_an_offline_device`, `server/crates/mdm-core/src/envelope.rs::trust_root_rotation_walks_forward` |
| `role:trust_root/ml-dsa-65` | Trust root, ML-DSA partner | Together with the Ed25519 root | `server/services/mdm-device/tests/key_drill_flow.rs::trust_roots_roll_past_an_offline_device` |
| `role:policy` | Policy key | Routine and emergency, a rollback to a version only the old key had signed, a round that was cut off, and forged rows that are not signed again | `server/services/mdm-device/tests/key_drill_flow.rs::signing_keys_roll_past_an_offline_device`, `server/services/mdm-device/tests/key_drill_flow.rs::leaked_signing_keys_are_replaced_at_once`, `server/services/mdm-device/tests/key_drill_flow.rs::a_cut_off_round_is_finished_later`, `server/services/mdm-device/tests/key_drill_flow.rs::forged_rows_are_not_signed_again`, `server/services/mdm-device/tests/policy_flow.rs::policy_key_rolls_and_revokes_while_devices_verify`, `server/services/mdm-device/tests/policy_flow.rs::active_key_is_only_revoked_with_a_replacement` |
| `role:policy/ml-dsa-65` | Policy key, ML-DSA partner | Routine and emergency | `server/services/mdm-device/tests/key_drill_flow.rs::signing_keys_roll_past_an_offline_device`, `server/services/mdm-device/tests/key_drill_flow.rs::leaked_signing_keys_are_replaced_at_once`; first introduction: `server/services/mdm-device/tests/dual_signing_flow.rs::dual_signed_policies_reach_the_device` |
| `role:command` | Command key | Routine and emergency, with open commands and forged ones | `server/services/mdm-device/tests/key_drill_flow.rs::signing_keys_roll_past_an_offline_device`, `server/services/mdm-device/tests/key_drill_flow.rs::leaked_signing_keys_are_replaced_at_once`, `server/services/mdm-device/tests/key_drill_flow.rs::forged_rows_are_not_signed_again` |
| `role:command/ml-dsa-65` | Command key, ML-DSA partner | Routine and emergency | `server/services/mdm-device/tests/key_drill_flow.rs::signing_keys_roll_past_an_offline_device`, `server/services/mdm-device/tests/key_drill_flow.rs::leaked_signing_keys_are_replaced_at_once` |
| `role:publisher` | Publisher key in the key manifest (automatic agent releases) | A second one beside the first, then the first revoked | `server/services/mdm-device/tests/key_drill_flow.rs::publisher_keys_roll` |
| `role:release` | Release key (offline) | Routine with an overlap, then an emergency; the server and the device refuse releases of the old key | `server/services/mdm-device/tests/key_drill_flow.rs::release_keys_roll` |
| `role:release/ml-dsa-65` | Release key, ML-DSA partner | Together with the Ed25519 key | `server/services/mdm-device/tests/key_drill_flow.rs::release_keys_roll` |
| `role:vault` | Credential vault key (X25519) | Stored passwords re-sealed; an offline device seals to the old key until it is retired | `server/services/mdm-device/tests/key_drill_flow.rs::vault_key_rolls_and_versions_are_resealed` |
| `secret_keys:kek` | Key-encryption key (`MDM_KEK`) | Old and new side by side, new keys under the new one; one item of every kind moves to the new one, then the old one is removed; damaged items, a second instance, a concurrent change, a key removed too early | `server/services/mdm-device/tests/key_drill_flow.rs::key_encryption_keys_work_side_by_side`, `server/services/mdm-device/tests/key_drill_flow.rs::the_old_key_encryption_key_can_be_removed`, `server/services/mdm-device/tests/key_drill_flow.rs::a_key_encryption_key_that_is_still_needed`, `server/crates/mdm-db/tests/sealed_columns.rs::every_sealed_column_is_listed`, `server/services/mdm-device/tests/settings_flow.rs::server_settings`, `server/crates/mdm-signer/src/lib.rs::kek_roundtrip_and_roll` |
| `secret_keys:data` | Versioned data keys | Planned; secrets are sealed under the KEK itself | No test yet |
| `secret_keys:saml_sp` | SAML service provider key | Next, activate, retire | `server/services/mdm-device/tests/saml_flow.rs::saml_sign_in` |
| `secret_keys:sso_oidc` | SSO token signing keys | The next key published 7 days before it signs, old tokens still checked, the old key retired; emergency replacement | `server/services/mdm-device/tests/sso_flow.rs::signing_key_and_client_secret_roll`, `server/services/mdm-device/tests/sso_flow.rs::sso_provider` |
| `secret_keys:oidc_client` | Client key at the OpenID Connect provider | Next, activate, retire | `server/services/mdm-device/tests/oidc_flow.rs::client_certificate_sign_in` |
| `signing_certs:code_signing` | Code-signing certificate for uploads | Renewed, the old one revoked | `server/services/mdm-device/tests/codesign_flow.rs::unsigned_uploads_are_signed_and_time_stamped` |
| `signing_certs:timestamping` | Time-stamping certificate | Replaced by hand, then with its CA | `server/services/mdm-device/tests/ca_rotation_flow.rs::the_code_signing_ca_is_replaced` |
| `ca:root` | Root CA | Two rotations with an agent that was offline, one after a leak | `agent/mdm-agent/tests/root_rotation.rs::a_root_is_replaced_without_losing_a_device`, `server/services/mdm-device/tests/pki_flow.rs::a_second_admin_switches_the_root` |
| `ca:device_identity` | Device identity CA | Replaced, then the old one revoked | `server/services/mdm-device/tests/pki_flow.rs::withdrawing_a_ca` |
| `ca:server_tls` | Server TLS CA | Replaced and revoked; agents refuse the leaked one | `agent/mdm-agent/tests/root_rotation.rs::a_leaked_server_intermediate_is_refused` |
| `ca:network` | Network (802.1X) CA | Replaced, then the old one revoked as leaked, with a phone that hadn't renewed | `server/services/mdm-device/tests/network_cert_flow.rs::the_network_ca_is_replaced` |
| `ca:edge` | Edge CA | Replaced, then the old one revoked as leaked, with an edge that hadn't renewed | `server/services/mdm-device/tests/ca_rotation_flow.rs::the_edge_ca_is_replaced` |
| `ca:staging` | Staging CA | The same for staging machines | `server/services/mdm-device/tests/ca_rotation_flow.rs::the_staging_ca_is_replaced` |
| `ca:code_signing` | Code-signing CA | Replaced, then the old one revoked as leaked | `server/services/mdm-device/tests/ca_rotation_flow.rs::the_code_signing_ca_is_replaced`, `server/services/mdm-device/tests/ca_rotation_flow.rs::a_revoked_code_signing_ca_leaves_the_devices` |
| `other:device_certificate` | Device identity key and certificate | Renewed with a new key; recovery after it expired | `server/services/mdm-device/tests/pki_flow.rs::device_certificates_and_mtls`, `agent/mdm-agent/tests/e2e.rs::https_enrollment_is_pinned_and_logs_in_with_a_certificate` |
| `other:device_credential` | Interim device credential | Old one valid until the new one is used | `server/services/mdm-device/tests/flow.rs::device_credential_rotates_with_grace` |
| `other:network_certificate` | Network client certificate | A new one takes over, the old one works 7 more days | `server/services/mdm-device/tests/network_cert_flow.rs::phones_get_and_lose_network_certificates` |
| `other:offline_secret` | Offline secret of a device | | `server/services/mdm-device/tests/policy_flow.rs::offline_unlock_code_matches_device` |
| `other:device_seal_key` | Device seal key | | `agent/mdm-agent/src/password_reset.rs::keys_rotate_and_old_ones_open_until_no_command_can_be_valid` |
| `other:local_admin_password` | Local admin passwords | After a view, on request, after a rollback | `agent/mdm-agent/tests/vault.rs::credential_vault_end_to_end` |
| `other:recovery_key` | BitLocker recovery keys | | `agent/mdm-agent/tests/bitlocker.rs::bitlocker_recovery_keys_end_to_end` |
| `other:staging_bundle_key` | Remote staging bundle key | | `server/services/mdm-device/tests/staging_pairing_flow.rs::a_staging_machine_pairs_and_rotates_its_bundle_key` |
| `other:feed_credential` | App feed credentials and the feed-credential key | | `server/services/mdm-staging/tests/app_updates_flow.rs::feed_quarantine_approval_and_rollout` |
| `other:virustotal_key` | VirusTotal API key | | `server/crates/mdm-feeds/tests/scan.rs::virustotal_lookups_roll_keys_and_submit_urls` |
| `other:agent_index_key` | Publisher's agent index key | Two pinned at once | `server/crates/mdm-core/src/updates.rs::two_pinned_keys_while_the_publisher_key_rolls` |
| `other:agent_index_key/ml-dsa-65` | Its ML-DSA-65 partner | Two pinned at once, then the new one alone | `server/services/mdm-staging/tests/agent_packages.rs::index_needs_the_ml_dsa_signature_once_its_key_is_pinned` |
| `other:proxy_key` | Reverse proxy key | Two valid at once | `server/crates/mdm-http/src/proxy_cert.rs::believed_only_from_the_proxy_with_a_key` |
| `other:backup_key` | Backup encryption key | Two recipients at once | `server/crates/mdm-backup/src/lib.rs::writes_checks_and_restores_a_backup` |
| `other:admin_token` | Bootstrap admin token | Two valid at once | `server/services/mdm-device/tests/flow.rs::admin_token_rolls_with_overlap` |
| `other:emergency_password` | Emergency account password | | `server/services/mdm-device/tests/break_glass_flow.rs::emergency_account` |
| `other:diagnostics_key` | Diagnostics keys | Two valid at once | `server/services/mdm-device/tests/quiet_flow.rs::diagnostics_keys_roll` |
| `other:sso_client_secret` | Client secrets of SSO apps | Two valid at once, then the old one revoked | `server/services/mdm-device/tests/sso_flow.rs::signing_key_and_client_secret_roll` |
| `other:oidc_client_secret` | Client secret at the identity provider | Replaced while the provider takes both; a secret deleted there too early | `server/services/mdm-device/tests/oidc_flow.rs::the_client_secret_is_replaced` |
<!-- key-drill:end -->

### Gaps the drill found

1. **Nothing signed stored policies again** when a policy or command key was revoked or retired. Closed: see [Signing stored envelopes again](#signing-stored-envelopes-again).
2. **A new KEK re-wrapped only** secret settings, SSO and SAML keys, so the old one could never be removed. Closed on 25 Dec 2026: everything moves, see [A new KEK](#a-new-kek).

### Running the drill on a real installation

Do it on a restored copy first, then on the real server. Take a backup before, and keep one device switched off from start to end.

1. **Online keys.** Under Settings → Signing keys make the next policy and command keys (and their ML-DSA partners, where used), sign the draft manifest offline and publish it. Wait until the devices have synced, then activate the new keys and publish another manifest.
2. **Before retiring the old ones** look at Settings → Signing keys (or `GET /api/v1/keys/unsigned`): it lists what the new keys haven't signed. Items without a reason are signed within the hour. An item with a reason was refused: find out why before you go on, and publish or send it again if it is right. When the list is empty, retire the old keys and publish a manifest.
3. **Emergency.** Make the next key and publish a manifest that lists it, then revoke the active key with the new one as its replacement, publish the next manifest at once. Then look at the list of step 2. Nothing needs publishing again unless it was refused. Open commands sent before the server was updated to the release with this feature are always refused after an emergency (the audit log had no hash of them yet): send them again.
4. **Vault key.** Same steps as the online keys. After the activation wait until nothing is left under the old key: `SELECT vault_kid, count(*) FROM credential_versions GROUP BY 1`. A device that was away may still add one until the old key is retired; it stays readable.
5. **Trust root.** Register the new root, sign that manifest with the **old** root, activate the new root and sign every later manifest with the **new** one, also the one that drops the old root. With ML-DSA roots, sign each manifest with both halves.
6. **Root CA.** As [Root CA rotation](root-ca-rotation.md) says.
7. **KEK.** Put the new one in front in `MDM_KEK`, keep the old one after it, and restart every container that has the variable. Settings → Signing keys → **Key-encryption key** (or `mydmctl pki key-encryption`) shows what is still under the old one. When it says the old one can be removed, take a new backup, remove the key and restart. Keep the old key as long as a backup from before that moment. Then check a sign-in with a second factor, an offline code and a policy change.
8. **The device that was off:** switch it on, let it sync once, and check that it holds the newest key manifest, reports its policy and runs a `lock` or `message` command. Enroll one new device as well.
9. Check the audit log for each step and that its chain is intact.
