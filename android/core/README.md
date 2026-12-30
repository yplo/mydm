# android/core: verification and sync in pure Java

The Android agent's logic with no Android APIs, so it runs as plain JVM tests: envelope and key-manifest verification, the policy merge, offline unlock codes, the `SyncEngine`, the vault seal for the passcode reset token, app-control and store-list rules, processor checks and the security-tools catalog (`schema/inventory` is a resource folder). It mirrors `mdm-core` and is tested against the same vectors in `schema/test-vectors`.

<!-- toc:begin -->
**Contents**

- [Test](#test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Test

```sh
cd android
JAVA_HOME=<JDK 17> ./gradlew :core:test
```

Tests: `VectorsTest`, `SyncEngineTest`, `VaultSealTest`, `AppControlTest`, `StoreListTest`, `AbisTest`, `DiskEncryptionTest`, `HelpdeskTest`, `SecurityToolsTest`.

## See also

[`android/README.md`](../../android/README.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `Abis.java` | Whether an app's APK runs on this device's processor (PLAN.md, "App catalog": packages for another CPU). |
| `AppChoices.java` | What a policy does with an app that is there in another version than it names, or not at all (docs/design/app-version-choices.md, contract §81): the fields of `mdm` in `android.applications@1`, with the same defaults as the server … |
| `AppControl.java` | `android.app_control@1` (PLAN.md, "Application allow and block lists (app control)"): the merge of every held app control setting and the decision for one app. |
| `AppDetails.java` | How the App Store's apps are described (`POST /device/v1/store/details`, contract §25; docs/design/app-lifecycle-and-internal-app-store.md, "Descriptions on devices"): publisher, category, description and website by catalogue app … |
| `AppIcons.java` | Icons of installed apps (docs/contracts/v1.md §62): the limits, and what the server asks for in `icons_wanted`. |
| `B64.java` | base64url without padding, as every binary value in the contract (docs/contracts/v1.md §1). |
| `Backoff.java` | Shared backoff (ARCHITECTURE.md §9.4; docs/contracts/v1.md §37): from 1 minute, doubling, ±20% jitter, capped at 3 days. |
| `ComplianceFacts.java` | The facts of `android` compliance checks (docs/contracts/v1.md §55.2): what each one is made of, and which a personal phone never tells. |
| `ComplianceProfile.java` | Compliance profiles on a phone (`android.compliance_profile@1`, docs/contracts/v1.md §55): the rules, tailoring and exceptions evaluated over what the phone says about itself, the score and the fixes of enforce mode. |
| `ContactLoss.java` | A long time without contact with the server (`mdm.contact_loss@1`, contract §57). |
| `DeviceAddress.java` | A device address without a DNS record of its own (docs/design/device-api-behind-a-reverse-proxy.md, "One DNS name"). |
| `Discovery.java` | The signed discovery document (docs/contracts/v1.md §8). |
| `DiskEncryption.java` | `mdm.disk_encryption@1` on Android (docs/contracts/v1.md §22): phones from Android 10 on use file-based encryption whose credential-encrypted storage is unlocked by the screen lock, so there is no separate pre-boot PIN. |
| `DownloadRules.java` | `mdm.download_rules@1`: downloads held back while roaming, on metered networks and during a pause the person asked for (docs/contracts/v1.md §45; docs/design/roaming-metered-networks-and-user-pause.md). |
| `DownloadTurn.java` | Waiting for a turn to download (docs/contracts/v1.md §37.1; download pacing per group): which packages may be told to wait, since when each does, and how long the server said to wait. |
| `EnterpriseWifi.java` | Company Wi-Fi (docs/contracts/v1.md §54): the `EAP` block of an enterprise network in `android.wifi@1`, and when the phone asks for a new network certificate. |
| `Envelope.java` | Signed envelope `envelope@1` (docs/contracts/v1.md §3). |
| `Helpdesk.java` | Helpdesk details from `mdm.helpdesk@1` (schema/settings/mdm.helpdesk@1.schema.json), the twin of what the Windows and Linux tray show: name, phone, email, website and hours, each shown only when set. |
| `IconPack.java` | An icon package (`.mdmicons`; owner, 5 Dec 2026), mirroring `mdm_core::icon_pack`: `MYDMICONS1\n`, a 4-byte little-endian index length, a JSON index `{"format": 1, "set": ..., "icons": {"<kind>": [offset, length]`}} and the pictures, … |
| `InstallFailure.java` | Why an app didn't install, sorted into the common reasons the app store tells in the user's language. |
| `InstallHistory.java` | The app store's history: what was installed, updated and removed here in the last year, and what didn't work. |
| `InstallPlan.java` | Install plans and short-lived approvals (docs/contracts/v1.md §38), the Java twin of `mdm_core::install_plan`: `#namedItems` says which installable items a merged policy names (the same rule as the server's check), `#verify` checks a … |
| `InstallPrompts.java` | `mdm.install_prompts@1`: asking the person before an app update closes an app or the device restarts, with <b>Later</b> a few times and a deadline (docs/contracts/v1.md §56). |
| `Jcs.java` | RFC 8785 JSON canonicalization (docs/contracts/v1.md §2). |
| `KeyAttestation.java` | What the secure hardware says about how the phone started: the `RootOfTrust` of an Android key attestation (certificate extension 1.3.6.1.4.1.11129.2.1.17). |
| `KeyRole.java` | Signing-key roles and which payload types each may sign (mirrors mdm_core::keys). |
| `KioskHome.java` | The multi-app kiosk's home screen decisions (docs/design/android-kiosk-launcher3.md), shared by the agent, which writes the home screen's configuration, and the Launcher3 fork, which reads it: which apps show, where each goes, and when the … |
| `KioskInstalls.java` | What the kiosk home screen's bar says about app installs (docs/design/android-kiosk-launcher3.md, "Build spec: kiosk home screen options"): running installs first, then how the last ones ended for `#HOLD_MS`, then what waits for a network. |
| `Location.java` | Location reports (docs/contracts/v1.md §42): the `mdm.location@1` setting, the report JSON sent to `POST /device/v1/locations`, the offline queue and when the next report is due. |
| `LostMode.java` | Lost mode on the phone (docs/contracts/v1.md §42.2). |
| `ManagedBookmarks.java` | A person's synced bookmarks as Chrome's managed bookmarks on Android (docs/design/user-settings-sync.md, "Bookmarks on Android"): a read-only folder, filled from the opened `browser.bookmarks@1` items, in Chrome's `ManagedBookmarks` format … |
| `ManagementMode.java` | Android management modes and where a setting lands (docs/design/android-management-modes.md, "Build spec: work profiles"; contract §31): fully managed, work profile on a personal device (BYOD) and work profile on a company-owned device … |
| `NetCheck.java` | The network troubleshooter's rules (docs/design/network-troubleshooter.md), the twin of `mdm_core::netcheck`: the setting `mdm.network_recovery@1` with its defaults (every step on, owner 21 Dec 2026), which steps may run for which trigger, … |
| `OfflineTimer.java` | Countdowns for offline codes that never read the date and time (docs/contracts/v1.md §27.1): the challenge's life, the lockout after wrong codes and the kiosk pause are counted on the time since boot (`SystemClock.elapsedRealtime()`), with … |
| `PolicyMerge.java` | Deterministic merge of group policies (docs/contracts/v1.md §5.3). |
| `PostQuantum.java` | ML-DSA-65 (FIPS 204), the post-quantum half of dual signatures (docs/contracts/v1.md §29): pure ML-DSA with an empty context string, as `mdm_core::pq` signs. |
| `Provenance.java` | Where the apps on this device came from (inventory section `app_provenance`, contract §24, docs/design/app-provenance-tracing.md; the Rust agent's twin is provenance.rs). |
| `RemovalRequests.java` | Removal requests (`mdm.removal_request@1`; docs/design/removal-requests.md): what the person may do now and the notice before an approved unenroll, as pure decisions. |
| `SecurityTools.java` | Security tools inventory for Android (PLAN.md, Device inventory and change history: security tools), the twin of `mdm_core::security_tools`: matches installed packages against the shared catalog `schema/inventory/security-tools.json` … |
| `ServerTrust.java` | The signed list of root CAs a device trusts its server by (`server_trust@1`, docs/contracts/v1.md §50), the Java twin of `mdm_core::server_trust`. |
| `SignedTime.java` | Signed server time and wrong device clocks (docs/contracts/v1.md §33), the Java twin of `mdm_core::signed_time`: the `timestamp` envelope is checked at the payload's own time, for this device and nonce, never before the last-known-good … |
| `Storage.java` | Storage budget and pruning plan, the Java twin of `mdm_core::storage` (docs/design/storage-limits-and-logging-controls.md, "Storage budget" and "Agent storage job"). |
| `StoreIcons.java` | The App Store's category kinds (owner, 5 Dec 2026), mirroring `mdm_core::store_icons`: a store category (free text) maps to one of twenty-three kinds by its words; without one that says a kind, a well-known app's name does … |
| `StoreList.java` | One page of the app store, the Android twin of `mdm_core::store::page` (PLAN.md, "App lifecycle and internal app store": full-screen store). |
| `SyncEngine.java` | One HTTPS sync round (docs/contracts/v1.md §5-7): fetch, verify every envelope against the trust store, refuse downgrades and replays, merge the group policies and hand back what to apply and which commands to run. |
| `SyncRound.java` | What the sync round does now and how the last one went, and the check for changes a person asked for with <b>Refresh</b> or <b>Sync now</b> (docs/design/progress-and-notifications-on-devices.md, "A check somebody asked for"). |
| `TrustStore.java` | Roots from enrollment plus the newest accepted key manifest (docs/contracts/v1.md §3-4). |
| `Unlock.java` | Offline unlock codes `unlock@1` (docs/contracts/v1.md §10). |
| `UpdateSchedule.java` | `mdm.update_schedule@1`: business hours, maintenance windows, activity holds and deferral limits (docs/design/business-hours-and-activity-aware-updates.md). |
| `UsbAccess.java` | What `android.usb@1` does on a phone (docs/design/usb-device-control.md, "Build spec: USB on Android"): which user restrictions the agent keeps on, whether it turns USB data signaling off, and what it reports when the phone can't do what … |
| `UserSync.java` | User settings sync `user_sync@1` on Android (docs/contracts/v1.md §36; twin of `mdm_core::user_sync::crypto`): opens a vault header with the sync password or a recovery code, computes item IDs, and opens and seals items. |
| `UserSyncView.java` | What the Android agent's My settings screen lists from a person's synced items (docs/design/user-settings-sync.md, "Android"): git logins, `gh` and `glab` tokens and environment variables, each with the secret the person may copy. |
| `VaultSeal.java` | Credential vault sealing, `vault_seal@1` (docs/contracts/v1.md §13; PLAN.md, "Credential vault"). |
| `VerifyException.java` | Why a signed item was refused (docs/contracts/v1.md §3). |
| `WebApps.java` | One web app as `android.web_app@1` carries it (contract §28): the fields the agent uses, which icon to take, and which addresses belong to the app. |
| `WorkProfileNotice.java` | Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3; server mdm-device work_profile.rs): which notice the agent's copy on the personal side sends, and the profile notice key it makes at BYOD setup. |
<!-- modules:end -->
