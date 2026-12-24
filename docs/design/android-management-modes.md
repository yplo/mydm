# Android management modes

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The Android agent supports three modes, chosen per enrollment: fully managed for company devices and kiosks, a work profile on personal phones (BYOD), and a work profile on company-owned phones that staff may also use personally.

|  | Fully managed | Work profile on personal device (BYOD) | Work profile on company-owned device |
| --- | --- | --- | --- |
| Agent role | Device owner | Profile owner of the work profile only | Profile owner with organization-owned rights (Android 11+) |
| Enrollment | QR on a factory-reset device | User installs the company portal and signs in with OIDC; the app creates the work profile | QR on a factory-reset device; the agent picks work-profile mode during setup |
| Passcode and screen timeout | Device | Separate work passcode, plus minimum device screen lock and timeout | Work passcode and device-wide rules |
| Apps and app store | Whole device | Work profile only, shown with a briefcase badge | Work profile; personal apps can be blocked by list |
| Allow and block lists | Whole device | Work profile only | Work profile, plus a block list for the personal side |
| Wi-Fi, CA certificates, VPN | Device-wide | Used by work apps only | Work apps; some device-wide Wi-Fi rules |
| OS updates | Schedule and defer | None | Schedule and defer |
| Hardening | Full set | Work profile restrictions, such as no copy-paste or sharing from work to personal | Work restrictions plus device-wide ones, such as camera or USB |
| Inventory the admin sees | All apps and device details | Work apps and basic device facts only, never personal apps or location | Work apps and device facts; personal apps not listed |
| Kiosk mode | Yes | No | No |
| Remote wipe | Factory reset | Remove the work profile only | Remove the work profile or factory reset |
| Unenrollment | Offline code (see kiosk section) | The user can always remove the work profile in Settings | Offline code; user cannot remove it alone |

**How it fits the rest of the design:**

- **Policies:** settings carry a `scope` of `device`, `work_profile` or `personal`. The agent applies each to the right side and reports "not allowed in this mode" rather than failing, so one policy can target all three kinds of device.
- **Device groups by mode:** the console creates a group per mode automatically, so BYOD phones can get lighter policies than company ones.
- **Privacy notice:** on BYOD, the company portal shows what the admin can and can't see before enrollment, and the console hides personal data by design.
- **Compliance:** a non-compliant BYOD phone loses access to work apps (they are paused) until it complies. On company-owned phones, the personal apps can also be paused after a grace period.
- **Offline:** BYOD phones get the agent APK from the company portal link on the local network, or from Google Play where it is reachable. Work profile apps install from the local content store as in other modes.
- **Removal detection:** Android doesn't reliably tell the server when a user removes the work profile, so a removed profile and a phone that is simply offline look the same. A BYOD phone silent for longer than the backoff cap is first shown as offline, like any device. Only after a longer, separate window (default 30 days, configurable per group) is it marked "work profile likely removed": its mesh access is removed and its certificate is limited to the recovery path rather than revoked, so a phone that was merely away still reconnects and carries on. The record becomes unenrolled after the unenroll deadline (default 90 days) or at once if an admin confirms it.
- **Database:** `devices` gains `management_mode` (`fully_managed`, `byod_work_profile`, `cope_work_profile`).

## Build spec: work profiles (5 Dec 2026)

Asked for by the owner on 5 Dec 2026 ("prioritise BYOD and work profile modes"). Built on branch
`feature/android-work-profile`; wire changes are contract §31. This section is the source of
detail; the table above is the overview.

### Where a setting lands (scopes)

A setting's `scope` (contract §5) says which side of the phone it is for. The agent resolves it
against its mode (`android/core` `ManagementMode.target`) and applies it there, or reports
`not_allowed` (which counts as compliant, like `unsupported`), so one policy can serve every kind
of phone:

| Scope | Fully managed | Work profile on personal device (BYOD) | Work profile on company-owned device (COPE) |
| --- | --- | --- | --- |
| `device` (default) | the device | the work profile | the work profile |
| `work_profile` | `not_allowed` (no work profile) | the work profile | the work profile |
| `personal` | `not_allowed` (no personal side) | passcode and screen lock minimums of the device lock only; everything else `not_allowed` | the personal side and the device as a whole: passcode, screen lock, restrictions, camera and screen capture |

`device` meaning "the work profile" on work-profile phones follows Google's Android Management
API, whose policies apply to the work profile unless a field says otherwise: a policy written for
fully managed phones (all of them `device` today) then does the expected thing on a BYOD phone
(work passcode, work apps, restrictions inside the work profile) and never reaches into the
personal side. Reaching the personal side always takes an explicit `personal` scope.

By setting type, in work-profile modes:

| Type | `device` / `work_profile` | `personal` |
| --- | --- | --- |
| `android.password@1` | work passcode (separate work challenge) | device lock through the parent profile: on BYOD only `COMPLEXITY_*` (Android 12+); on COPE every field |
| `android.screen_lock@1` | work profile timeout and lock screen features | device lock timeout and the keyguard features Android lets a profile owner set on the parent |
| `android.restrictions@1` | user restrictions inside the work profile; camera and screen capture for work apps; `statusBarDisabled`, `keyguardDisabled` not applied | COPE: restrictions on the parent profile (camera, screen capture and the user restrictions Android 11+ allows there); BYOD: `not_allowed` |
| `android.system_update@1` | COPE: device update policy; BYOD: `not_allowed` | the same as `device` |
| `android.applications@1`, `android.play_app@1` | installed into the work profile (see "Apps") | `not_allowed` |
| `android.app_control@1` | work apps only | `not_allowed` (personal apps are never listed, so there is nothing to match) |
| `android.ca_certificate@1` | work profile trust store | `not_allowed` |
| `android.wifi@1` | `not_allowed` for now (follow-up: networks for work apps) | `not_allowed` |
| `android.kiosk@1`, `android.user_signin@1`, `android.branding@1` | `not_allowed` (fully managed only) | `not_allowed` |
| `android.work_profile@1` (new) | applied (work-profile modes only; `not_allowed` on fully managed) | `not_allowed` |
| `mdm.*` | as on fully managed | as on fully managed |

When a policy holds both a `device` and a `work_profile` copy of the same type and id, the
`work_profile` one is applied last and wins (merge order, contract §5.3).

### `android.work_profile@1`

Cross-profile rules, named after the Android Management API's `crossProfilePolicies` and
`personalUsagePolicies`:

- `crossProfileCopyPaste`: `COPY_FROM_WORK_TO_PERSONAL_DISALLOWED` (default) or
  `CROSS_PROFILE_COPY_PASTE_ALLOWED` (user restriction `no_cross_profile_copy_paste` in the profile).
- `crossProfileDataSharing`: `CROSS_PROFILE_DATA_SHARING_ALLOWED` (default),
  `DATA_SHARING_FROM_PERSONAL_TO_WORK_DISALLOWED`, `CROSS_PROFILE_DATA_SHARING_DISALLOWED`
  (`no_sharing_into_profile`; sharing from work to personal apps is governed by Android's own
  default intent filters and is not changed in this release).
- `showWorkContactsInPersonalProfile`: `ALLOWED` (default) or `DISALLOWED` (contacts search and
  caller ID from the work profile).
- `bluetoothContactSharingDisabled` (default false).
- `organizationName`, `profileName`: shown by Android in the work profile's settings and banners.
- `maxDaysWithWorkOff` (COPE, Android 11+): after the work profile has been off this many days
  (at least 3; 0 = no limit) Android suspends the personal apps until it is turned on again.
  On BYOD the field is reported in `detail` as not applied.

Anything the agent sets is undone when no policy asks for it any more, as for every other type.

### Enrollment

- **Company-owned (COPE):** the Android provisioning QR with `m=cope_work_profile` (console:
  Enroll, Android, "Company-owned work profile"). Provisioning asks the agent for the mode and it
  answers "managed profile"; on Android 11+ a QR-provisioned work profile is organization-owned.
  On Android 8–10 there is no organization-owned work profile, so the agent asks for a fully
  managed device instead and enrolls as `fully_managed` (the company keeps full control).
- **Personal (BYOD):** the console's **Personal device** card makes an enrollment link
  (`POST /api/v1/enrollment/android-byod`): `<bootstrap URL>/mdm/byod#s=…&t=…&p=…`, with its QR
  code. The token travels in the fragment, which browsers never send to a server, so it can't land
  in web server or proxy logs (the rule "tokens never go in a URL" is about what reaches a server).
  `/mdm/byod` is a static public page: it explains what the organisation can and can't see, links
  the current agent APK (`/mdm/byod/app.apk`), and its **Set up work profile** button hands the
  fragment to the app (`intent://enroll#Intent;scheme=mydm;package=…;S.s=…;end`). The app's
  **Set up work profile** screen (`ui/WorkProfileSetupActivity`, also reachable from the status
  screen with a form for server address and enrollment code) shows the server's host name and the
  privacy notice, checks the server answers (`/device/discovery`, pinned to `p`), and only on the
  person's tap starts Android's `ACTION_PROVISION_MANAGED_PROFILE` with the admin extras. It
  never acts without that tap, refuses when the app already manages anything, and the token is
  forgotten on the personal side once Android has the extras. Inside the new profile the agent
  enables the profile, names it, and enrolls with `management_mode: byod_work_profile` through the
  queued enrollment (retries with backoff).
- **Tokens know their mode:** a token from the Android QR or BYOD endpoints stores its
  `management_mode`; `mdm-device` refuses (`403 enrollment_denied`) an enrollment that reports
  another mode, so a BYOD link can't enroll a fully managed phone into BYOD groups or the reverse.
  Tokens without a mode (generic tokens, older tokens) accept any mode, as before.
- **After setup on the personal side** the app's status screen says the work profile is set up and
  opens the work copy of the app (the one with the briefcase), which holds the status, store and
  unlock screens.

The BYOD flow from the code: `WorkProfileSetupActivity.start` checks the server and starts
Android's setup with `WorkProfileSetup.request`; inside the new profile
`PolicyComplianceActivity` and `AdminReceiver.onProfileProvisioningComplete` call
`WorkProfileSetup.finishProfile` and `Enrollment.startFromExtras`, which queues the enrollment;
`SyncJobService` carries it out through `Enrollment.runPending`, and `mdm-device` checks the
token's mode.

```mermaid
sequenceDiagram
    actor Admin
    participant Console
    participant API as mdm-api
    actor Person
    participant Page as /mdm/byod page
    participant App as Agent (personal side)
    participant Android
    participant Work as Agent (work profile)
    participant Device as mdm-device
    Admin->>Console: Personal device card
    Console->>API: POST /api/v1/enrollment/android-byod
    API-->>Console: link with token in the fragment, QR
    Console-->>Person: link or QR
    Person->>Page: opens the link
    Page-->>Person: privacy notice and app download
    Person->>App: Set up work profile (mydm://enroll)
    App->>Device: GET /device/discovery (pinned)
    Device-->>App: reachable
    Person->>App: taps Set up
    App->>Android: ACTION_PROVISION_MANAGED_PROFILE with admin extras
    App->>App: forgets the token
    Android->>Work: creates the profile, profile owner
    Android->>Work: ADMIN_POLICY_COMPLIANCE and PROFILE_PROVISIONING_COMPLETE
    Work->>Work: enables and names the profile, queues the enrollment
    Work->>Device: POST /device/v1/enroll (mode byod_work_profile)
    alt token bound to another mode
        Device-->>Work: 403 enrollment_denied
    else
        Device-->>Work: 201 device record, certificate
        Work->>Device: sync, settings in the work profile and on the parent
    end
```

### Apps in the work profile

The agent installs from the content store into the work profile with the same checks (hash,
package, signer). Android installs silently only for device owners: in a work profile the first
install of an app needs the person's confirmation, so the agent posts a notification ("Tap to
install <app>") that opens Android's confirmation, and reports `pending` with detail
`waiting_for_user` until it is installed. Android also blocks installs from other sources
(`no_install_unknown_sources`) in every new work profile, and with that block on it answers the
confirmation with "Blocked by work policy" (found on the API 35 emulator, 20 Dec 2026). So the
notification opens `ui/InstallConfirmActivity`, which lifts the block while Android's question is on
the screen, for five minutes at most, and puts it back (`backend/InstallSourceWindow`: what was lifted
is written down first and put back at the app's next start after a crash). Clearing the block for
good would let people install anything into the work profile. Android may first ask to allow the agent
as a source, once per phone; that permission works only while the block is lifted. Updates of apps the agent installed are silent on
Android 12+ (`setRequireUserAction(USER_ACTION_NOT_REQUIRED)`), but in a work profile only while that block is
off: Android checks for blocked sources before it looks at the agent's right to update without asking
(`PackageInstallerSession.computeUserActionRequirement`, Android 15). So for an update of an app it installed,
once the person has allowed the agent as a source, the agent lifts the block for that one install and puts it
back when Android answers (`AppInstaller.liftForSilentUpdate`; a crash or no answer puts it back within the
same five minutes). Without that permission the update asks like a first install. An app already installed on the
personal side is copied into the work profile silently (`installExistingPackage`). Blocked apps,
hiding and the uninstall block work as on fully managed, inside the profile.

### Commands

| Command | Fully managed | BYOD | COPE |
| --- | --- | --- | --- |
| `wipe` | factory reset | removes the work profile (never the personal data) | factory reset (parent profile, Android 11+) |
| `remove_work_profile` | `not_allowed` | removes the work profile | removes the work profile; the phone stays usable without management |
| `unenroll` | (unchanged) | removes the work profile | removes the work profile |
| `lock` | locks the device | locks the work profile when it has its own challenge, else the device | the same |
| `reboot` | reboots | `unsupported` | `unsupported` |

The console offers **Remove work profile** instead of **Wipe** on BYOD phones.

### Privacy: what is collected from a personal phone

The agent runs inside the work profile, so it sees only work apps, work accounts and work data.
On top of that, on BYOD:

- the agent never reads or sends the serial number, IMEIs or MAC addresses, never sends the
  `network` inventory section (addresses reveal home networks) and never collects location;
- `mdm-device` enforces the same for devices recorded as `byod_work_profile`, whatever the agent
  sends (`mdm_core::android_privacy`): it drops `hardware.serial`, `hardware.imeis`, the
  `network` section and the enrollment request's `serial` before storing anything, so an older or
  modified agent can't add them;
- the console shows a "Personal device" note on the device page listing what is and isn't
  collected.

COPE phones report serial and IMEIs (Android 11+ allows it for organization-owned profiles) and
the network section; personal apps are never listed in any mode.

### Older agents and servers (rule 5)

- An older agent reports work-profile settings `unsupported` (as today: "scope … needs a work
  profile"), which counts as compliant; it never receives `android.work_profile@1` effects.
- A newer agent against an older server: the server has no `/api/v1/enrollment/android-byod`
  (the console offers it only when the server does) and ignores the token mode; the agent's
  enrollment and reports are unchanged.
- Devices enrolled before this release keep their recorded mode; nothing is migrated.

### Lab

`android/scripts/work-profile-emulator-test.sh` on the API 35 emulator (`mdm35`; 31/31 on 5 Dec 2026): a
managed profile created and handed to the agent over adb (`pm create-user --profileOf 0
--managed`, `dpm set-profile-owner --user N`), enrollment as BYOD, settings per scope, an app into
the profile, the inventory privacy checks and `remove_work_profile`; then the same as COPE
(`dpm mark-profile-owner-on-organization-owned-device`); and the link flow through the personal
side's **Set up work profile** screen and Android's own setup screens. Android hands the new profile
to the agent (`ADMIN_POLICY_COMPLIANCE`, `PROFILE_PROVISIONING_COMPLETE`, with the admin extras)
only after the person leaves its last setup screen; until then the profile exists but its owner has
no enrollment details. A password policy on the work profile reads `pending` until the person sets a
work challenge, as intended.

### Not in this release

The proposal for what is left is [Android work profiles: what is left](android-work-profile-follow-ups.md) (waiting for the owner's approval, 13 Dec 2026).

Pausing work apps of a non-compliant BYOD phone and suspending personal apps after a grace period
(compliance actions); per-mode device groups created automatically (the enrollment link picks the
group instead); "work profile likely removed" detection; Wi-Fi for work apps; OIDC sign-in in the
enrollment flow (needs the OIDC user enrollment work). Listed in `TODO.md`.
