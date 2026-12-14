# Android work profiles: what is left

Design of one part of MyDM: the follow-ups of the work profile release (docs/design/android-management-modes.md,
"Not in this release"; TODO.md phase 3 "Modes"). **Status: approved by the owner, 14 Dec 2026**, with
the opt-in for BYOD Wi-Fi (part 4) and sign-in after Android's setup screens, from inside the profile (part 5).
Parts 4 and 5 touch enrollment and sign-in (security paths): the built code needs the owner's review before merging.

<!-- toc:begin -->
**Contents**

- [What is already there](#what-is-already-there)
- [1. Work apps turned off](#1-work-apps-turned-off)
- [2. A device group per mode](#2-a-device-group-per-mode)
- [3. A work profile the person removed](#3-a-work-profile-the-person-removed)
- [4. Wi-Fi networks from a work profile](#4-wi-fi-networks-from-a-work-profile)
- [5. Signing in during BYOD setup](#5-signing-in-during-byod-setup)
- [Phase 0 spike: BYOD work profile from the company portal app](#phase-0-spike-byod-work-profile-from-the-company-portal-app)
- [Order of work and tests](#order-of-work-and-tests)
- [Migration](#migration)
<!-- toc:end -->

## What is already there

Work profiles on personal phones (BYOD) and company-owned phones (COPE) were merged on 6 Dec 2026 (contract §31):
scopes, `android.work_profile@1`, the BYOD link and setup screen, apps in the profile, privacy stripping, `wipe` and
`remove_work_profile`. Pausing work apps of a non-compliant phone is on main too (compliance plans, step
`pause_work_apps`, 12 Dec 2026). This document covers the five pieces that were left out:

1. Work apps turned off: the phone is not "offline" and not non-compliant while the person has paused work.
2. A device group per mode, made and used by itself.
3. A work profile the person removed: told to the server when possible, otherwise "likely removed" after a window.
4. Wi-Fi networks from a work profile.
5. Signing in with the organisation's identity provider during BYOD setup.

Each part says how it behaves for agents and servers that don't have it (AGENTS.md rule 5).

## 1. Work apps turned off

**Today.** When the person turns work apps off (Android's "work profile paused", quiet mode), Android stops every app
in the profile, the agent included. The server sees a silent device: after a while it shows as offline, compliance
plans keep counting their hours, and the phone looks the same as one that was lost or wiped.

**Proposal.**

- The agent's copy on the personal side (the copy that started BYOD setup, and the one managed provisioning installs
  before it makes a COPE profile) tells the server with the **profile notice key** (below):
  `POST /device/v1/work-profile/notice` with `{"event": "work_off" | "work_on", "at"}`. Android sends
  `ACTION_MANAGED_PROFILE_UNAVAILABLE` and `_AVAILABLE` only to receivers registered at run time, so a stopped app
  misses them: the personal copy also checks `UserManager.isQuietModeEnabled` for its profile in a periodic job
  (every few hours, and at boot) and sends the notice when the state differs from the last one it sent.
- The personal side learns nothing else and holds nothing else: no device credential, no policy, no inventory.
- **Profile notice key:** at enrollment the work side asks for a key (`POST /device/v1/work-profile/notice-key`,
  random, stored hashed, `kid` and rotation like the device credential) and hands it to the personal side through a
  cross-profile intent the profile owner allows for this one action. The key can only send the three notices of this
  document (`work_off`, `work_on`, `removed`) for its own device; it can't read anything, sync, or act. The worst a
  stolen key does is mark one's own device as paused or removed (both reversible: the next sync of the work side
  corrects the state and audits the mismatch).
- **Server:** `devices.work_off_since` (new nullable column). While it is set the device page and list show
  **Work apps turned off** instead of offline; compliance plan timers, the "likely removed" window of part 3 and the
  offline alert don't count that time. The next successful sync of the work side clears it (whatever the notices said).
- When the personal copy is missing or the notice never arrives, nothing changes from today.
- **COPE:** `android.work_profile@1` `maxDaysWithWorkOff` keeps its meaning (Android suspends personal apps after N
  days off); the notice only lets the console show the reason.

## 2. A device group per mode

**Today.** Every enrollment link and QR names its group; an admin who wants lighter rules for personal phones makes
the groups and remembers to pick them.

**Proposal.**

- Three server settings, `enrollment.android_group.fully_managed`, `.byod_work_profile`, `.cope_work_profile`
  (group IDs, empty by default). A token without a group enrolls an Android device into the group of its mode; a
  token with a group keeps it, as today.
- Settings → Enrollment gets **Create a group per mode**: makes "Android – company", "Android – personal" and
  "Android – company, personal use" (localised names, renamable) and fills the three settings. Nothing is created
  by itself on an existing installation.
- Devices already enrolled stay where they are; nothing moves when a setting changes.
- Older agents: no change (the server decides the group).

## 3. A work profile the person removed

**Today.** Android tells no server when a person removes the work profile; the record stays "online" until it ages
into offline, forever.

**Proposal, two paths:**

- **Told:** the personal copy's periodic job (or `ACTION_MANAGED_PROFILE_REMOVED`, while it happens to run) finds
  that its work profile is gone and sends `removed` with the profile notice key. The server retires the device as unenrolled with reason
  `person_removed_work_profile`, revokes its certificate and audits it. If the work side syncs again after that
  (key stolen, notice wrong), the server answers as for any retired device (re-enrollment needed) and audits
  `work_profile.removal_disputed`: the admin sees it.
- **Not told** (personal copy uninstalled, phone reset): as the overview in android-management-modes.md says. A BYOD
  phone silent longer than `devices.byod_removed_after_days` (default 30, per group override, work-off time not
  counted) shows **Work profile likely removed**: mesh access removed, certificate limited to the recovery path (not
  revoked), so a phone that was only away still comes back. After `devices.byod_unenroll_after_days` (default 90) or
  an admin's **Confirm removed** it is unenrolled.
- COPE and fully managed phones are never marked "likely removed" (the person can't remove management alone).
- Status values are added to the device lifecycle diagram (AGENTS.md "Lifecycle diagrams").

## 4. Wi-Fi networks from a work profile

**What Android allows.** A work profile's owner can add Wi-Fi networks, but Android has no Wi-Fi network for work
apps only: a network the profile adds is a network of the whole phone, which personal apps use too (Android keeps
the user from changing or seeing its password). Only mobile data has per-profile networks (5G slicing), out of scope.

**Proposal.**

- `android.wifi@1` with scope `device`/`work_profile` on work-profile phones adds the network from the work profile
  (same fields as fully managed, EAP certificates from the work profile's key store) instead of `not_allowed`.
- On BYOD this puts a company network on a personal phone, so it applies only when the setting says
  `allowOnPersonalDevices: true`; otherwise it stays `not_allowed` with that detail. This is a new optional field
  (absent = false = today's behaviour), so older agents and older policies are unchanged.
- The console's form says plainly that the network is usable by every app on the phone.
- Removing the setting removes the network, as everywhere.

Owner's choice (14 Dec 2026): the opt-in above.

## 5. Signing in during BYOD setup

**Today.** The BYOD link carries an enrollment token; whoever has the link enrolls, and the device has no device
user until an admin assigns one.

**Proposal:** the Android agent becomes a client of the sign-in broker (contract §34), which Windows and Linux use
already.

- A BYOD link can **require sign-in** (`POST /api/v1/enrollment/android-byod` `require_signin: true`; new optional
  token flag). Such a token is refused by `POST /device/v1/enroll` without a sign-in ticket, so a forwarded link alone
  enrolls nothing.
- On the setup screen the agent asks for a sign-in request (`purpose: enroll`, the link's token), opens `/s/<code>`
  in a Custom Tab (the system browser, never a WebView, so the app never sees the password), and polls; after the
  person approves, it hands the one-time ticket to Android's setup in the admin extras instead of the token. Inside
  the new profile the agent enrolls with the ticket. The ticket is valid 2 minutes: setup that takes longer asks the
  person to sign in again (owner's choice, 14 Dec 2026: no longer window; the person
  signs in after Android's setup screens instead, from inside the profile, with the work copy of the app).
- The person becomes the device's device user (as on Windows and Linux).
- Offline-only installations without an identity provider simply don't offer the option.
- Older agents can't enroll with a sign-in-only token (refused with a message naming the needed agent version);
  normal BYOD links keep working.

## Phase 0 spike: BYOD work profile from the company portal app

The work profile lab run of 5 Dec 2026 (`android/scripts/work-profile-emulator-test.sh`, 31/31) already went through
the app's **Set up work profile** screen and Android's own setup screens on the API 35 emulator. Silent installs:
fully managed installs silently; in a work profile the first install of an app needs the person's tap (Android
rule), updates are silent on Android 12+. Recorded as the spike's result in TODO.md.

## Order of work and tests

Parts 2 and 4 are small and need no new key; part 1 and 3 share the profile notice key and ship together; part 5
last. Each part gets JVM tests in `android/core`, a flow test in `mdm-device`, and an emulator run
(`work-profile-emulator-test.sh` extended: turn work apps off and on through the quick settings tile, remove the
profile from Settings, a BYOD link with sign-in against the lab Keycloak).

## Migration

New nullable columns and settings only (expand); nothing changes until an admin uses a new option. Upgrade notes go
to docs/UPGRADING.md with the release that ships each part.
