# Google Android Management API (AMAPI) compatibility

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The Android agent works in two ways from one Java codebase, chosen per enrollment: **offline mode** (the default), where it is its own device owner and talks only to the MDM, and **AMAPI mode**, for sites that can reach Google, where Google's Android Management API and its Android Device Policy app manage the device and the MDM drives them. Policies, the console and reporting are the same in both modes; only the path to the device changes.

**Why both:** AMAPI is Google's supported way for EMMs to manage Android, gives access to managed Google Play and Google's integrity checks, and avoids maintaining device-owner code for every Android release. But it needs the internet and Google's cloud for every change, so it can't serve air-gapped sites. Offline mode stays the default and the only mode for offline sites.

| | Offline mode (default) | AMAPI mode (optional, per tenant or device group) |
| --- | --- | --- |
| Device or profile owner | The MDM's Java agent (custom DPC) | Android Device Policy (Google) |
| Role of the MDM's Java app | Agent: applies every setting itself | Extension app through the AMAPI SDK: company portal, settings view, app store screen, inventory extras, MQTT messages, local commands; kiosk launcher as the kiosk app |
| Enrollment | QR with the local server, token or OIDC | AMAPI enrollment token in the QR (`afw#setup`, zero-touch or QR from the console), then the extension app signs in to the MDM |
| Policy path | Signed MDM policy, pulled from the MDM | MDM policy translated to an AMAPI `Policy` resource and patched through the API; Android Device Policy enforces it |
| Commands | Signed, over MQTT or HTTPS polling | AMAPI `devices.issueCommand` (lock, reset password, reboot, lost mode, clear app data, relinquish ownership) and `devices.delete` for wipe; MDM-only actions go to the extension app over MQTT |
| Status and compliance | Agent reports to the MDM | AMAPI device resource and Pub/Sub notifications, plus the extension app's own reports, merged in the device record |
| Apps | APKs from the local content store | Managed Google Play, private apps published through it, and the MDM's content store for apps the extension app installs where AMAPI allows |
| Works offline | Yes | Device keeps enforcing its last policy; changes need Google |
| Offline unlock codes, Launcher3 kiosk, eBPF-style local controls | Yes | Kiosk via AMAPI kiosk settings with the MDM launcher as the kiosk custom launcher; offline unlock codes not available (Android Device Policy owns the device) |

**One app, two backends:**

- The Java app has a `PolicyBackend` interface with two implementations: `DpcBackend` (offline mode, calls `DevicePolicyManager` directly) and `AmapiBackend` (AMAPI mode, hands enforcement to Android Device Policy and keeps only what an extension app may do).
- Two build flavours: `offline`, with no Google libraries, safe for AOSP builds and devices without Google Play services; and `gms`, which adds the AMAPI SDK. Both are signed with the release key and served from the content store.

**Policy compatibility (both modes):**

- The Android setting JSON Schemas follow AMAPI `Policy` field names and enum values wherever they overlap (for example `passwordPolicies`, `applications`, `openNetworkConfiguration`, `systemUpdate`, `kioskCustomization`, user restrictions), so one MDM policy maps to AMAPI with no loss for those fields.
- The offline agent applies the same AMAPI-shaped settings with `DevicePolicyManager`. Settings with no AMAPI equivalent (offline unlock, MQTT, signed time, location reports to the MDM, USB rules) stay MDM settings under an `mdm` namespace and are delivered to the extension app in AMAPI mode where it can carry them out, or reported as `unsupported in AMAPI mode`.
- **Import and export:** admins can paste or upload an AMAPI `Policy` JSON to create an MDM policy draft, and export any Android policy as AMAPI JSON. Unknown fields are kept and passed through in AMAPI mode, so new AMAPI features work before the console has a form for them.
- Each Android setting schema declares the AMAPI `Policy` field it maps to (or none) and which AMAPI API version it was checked against. Settings with no AMAPI field are shown as "not supported in AMAPI mode" in the console's preflight; a CI test validates the translation against AMAPI's published discovery document.

**Server side (`mdm-amapi`):**

- An optional service, off by default, that holds the tenant's Google Cloud service account, binds an AMAPI enterprise (signup URL flow in the console), patches policies, issues commands, creates enrollment tokens and receives Pub/Sub notifications.
- It is the only server component that calls Google. It runs in the `server` role where outbound HTTPS to Google is allowed, or in the `staging` role with an mTLS link to the server where it isn't. Offline-only installs never start it.
- Translation runs from the merged, signed MDM policy for each device group, so versioning, rings, rollback and audit stay the same. The AMAPI policy name records the MDM policy version it came from.
- **Database:** `tenants` gains `amapi_enterprise_id`; `devices` gains `management_backend` (`dpc` or `amapi`) and `amapi_name`; `amapi_enterprises` (tenant, enterprise name, encrypted service account key reference with `kid`, Pub/Sub subscription) and `amapi_policies` (group set, MDM merged-policy hash, AMAPI policy name, version).

**Security and trust in AMAPI mode:**

- Google and Android Device Policy are inside the trust boundary for these devices: the MDM's Ed25519 signatures protect the extension app's commands and settings, but what Android Device Policy enforces is trusted because it came from Google's API.
- The service account key is a managed secret with its own rotation (see Key inventory and rotation), held encrypted by `mdm-amapi` only.
- The extension app is pinned in the AMAPI policy by its signing certificate hash (`extensionConfig`), and talks to the MDM with its own device certificate over mTLS, as in offline mode.

**Switching a device between modes** needs a factory reset (fully managed) or removing and re-creating the work profile, because only one app can own the device. The Replace device flow carries the configuration across.
