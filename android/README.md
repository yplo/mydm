# MyDM Android agent (Java)

Device-owner / profile-owner agent for offline mode, with `offline` and `gms` build flavours
(AGENTS.md, Android conventions). Java only, no Kotlin.

| Module | What it is |
| --- | --- |
| `core` | Pure Java, no Android APIs: `Envelope` + `TrustStore` (envelope@1, key_manifest@1, BouncyCastle Ed25519), `Jcs` (RFC 8785), `PolicyMerge`, `Unlock` (unlock@1), `Backoff`, `SyncEngine` (one sync round: verify, refuse downgrades and replays, merge). Unit-tested on the JVM against `../schema/test-vectors` |
| `app` | The agent: `AdminReceiver`, QR provisioning activities, `Enrollment`, `AgentStore` (state files + Keystore-sealed secrets), `HttpClient` (CA pinning), `SyncJobService`, `backend/PolicyBackend` with `DpcBackend`, the Material 3 screens in `ui/` |
| `launcher3`, `launcher3-icons` | The kiosk launcher: a fork of AOSP Launcher3 from Android 13 and its icon loader (Apache-2.0), built into the agent; see [launcher3/README.md](launcher3/README.md) |

<!-- toc:begin -->
**Contents**

- [User interface (Material Design 3)](#user-interface-material-design-3)
- [Build and test](#build-and-test)
- [Lab run on the emulator](#lab-run-on-the-emulator)
- [Settings implemented (offline mode)](#settings-implemented-offline-mode)
- [Languages](#languages)
- [Not done yet](#not-done-yet)
- [Certificate renewal and recovery](#certificate-renewal-and-recovery)
<!-- toc:end -->

## User interface (Material Design 3)

The screens (`ui/StatusActivity`, `StoreActivity`, `UnlockActivity`, `KioskActivity`, `SigninActivity`, `SyncActivity` (My settings: synced logins and tokens),
all on `ui/AgentActivity`) use **Material Components for Android** (`com.google.android.material:material`,
`materialVersion` in `build.gradle`; open source, no Play services, so it is in both flavours and
`checkOfflineHasNoGoogle` still passes). Theme `AgentTheme` (`res/values/themes.xml`) is
`Theme.Material3.DayNight.NoActionBar` with a colour scheme from the MyDM blue (light and dark,
`md_*` colours); on Android 12+ `DynamicColors` takes the wallpaper's colours where the device has
them. The four status tones (good, attention, busy, off) stay fixed: they mean the same as the
Windows and Linux tray. Android 15 keeps content clear of the system bars (`values-v35`). Every word
comes from the string resources (see Languages); `AgentActivity` applies the language picked on the
status screen.

- Components: top app bar (`layout/app_bar.xml`), filled cards, filled/tonal/outlined/text buttons,
  state chips with symbols, a linear progress indicator while syncing or signing in, outlined text
  fields (search, unlock code, sign-in with a password toggle), filter chips and a category chip in
  the store, a Material switch for unapproved apps, Material dialogs and Snackbars.
- Icons: **Material Symbols** (outlined, Apache-2.0, `app/NOTICE-material-symbols.txt`) as vector
  drawables `res/drawable/ic_*.xml`; the notification icon is `ic_stat_shield` (plain white).
- Layouts by window size, chosen by resource qualifiers (no runtime size checks): phones in
  portrait get one column; landscape (`values-land`) and tablets (`values-sw600dp`,
  `values-sw600dp-land`) alias `activity_status` to `activity_status_two_pane` (status and this
  device beside the settings) and `activity_unlock` to `activity_unlock_two_pane` or, on tablets in
  portrait, `activity_unlock_centered`; the store grid and the kiosk grid take their column counts
  from `@integer/store_columns` and `@integer/kiosk_columns` (`values`, `-land`, `-sw600dp`,
  `-sw600dp-land`, `-sw840dp`); the sign-in screen is one column at most 560 dp wide.
- Screenshots (3 Dec 2026, mdm35 emulator enrolled against the store test server
  `server/deploy/lab-store-run.sh` seeded by `lab-store-seed.py`): `sh android/scripts/screenshots.sh`
  on the running emulator writes `docs/images/android-{status,store,unlock}[-tablet].png` (light theme, phone and tablet; the docs keep one screenshot per screen and layout, no dark-mode copies)
  (phone, landscape and a 1600x2560 tablet display, light and dark) and puts the display back
  afterwards; `SHOTS=docs/images sh android/scripts/store-emulator-test.sh` takes the store's own
  screenshots (installed, unapproved, request, approved).

## Build and test

```sh
export JAVA_HOME=<JDK 17>                       # Gradle 8.14 does not run on JDK 25+
./gradlew :core:test                            # vectors and sync rules on the JVM
./gradlew :app:assembleOfflineDebug :app:checkOfflineHasNoGoogle
```

`local.properties` needs `sdk.dir=<Android SDK>` (git-ignored).

## Lab run on the emulator

1. Start PostgreSQL, `mdm-api` and `mdm-device` with the same `MDM_KEK` (see `server/README.md`).
2. `ADMIN=<token> sh server/deploy/lab-setup.sh` once, to create the lab trust root and keys.
3. `sh android/scripts/fresh-emulator-e2e.sh` wipes and boots the AVD headless and runs
   `android/scripts/emulator-e2e.sh` (or run that yourself against a booted emulator). Set `CA_DER` to a
   DER certificate to include the CA step. `server/deploy/lab-container.sh` runs the lab server.

The script installs the agent, makes it device owner (`dpm set-device-owner`), enrolls it over adb
(`AdbEnrollActivity`, the same path QR provisioning takes with the admin extras), publishes policy
v1 and v2 and checks the device applies and then undoes them, and sends a signed lock command.
Always pass the emulator's serial: a real phone may be attached.

Lab-only entry points are exported but guarded by `android.permission.DUMP`, which only the shell
and system hold: `.provisioning.AdbEnrollActivity` and `.sync.SyncNowReceiver`.

## Settings implemented (offline mode)

`android.password@1`, `android.screen_lock@1`, `android.restrictions@1`, `android.system_update@1`,
`android.wifi@1` (open, WPA2/WPA3 personal), `android.ca_certificate@1`, `android.kiosk@1` (lock task;
single app or a basic multi-app grid as home screen; seven taps in the top-left corner open the offline unlock
screen, whose `exit_kiosk` code suspends the kiosk for `mdm.exitMinutes`), `mdm.kiosk_unlock@1`;
`mdm.agent_config@1` and `mdm.agent_ui@1` are read by the agent. Settings the agent set and a later
policy drops are undone. Other types and unknown majors are reported `unsupported`.
`android.applications@1` installs silently from the content store (hash, package and signer checked before install), keeps apps updated to the policy's version, removes BLOCKED apps, and applies `disabled` and `mdm.uninstallBlocked`.
Commands: `lock`, `reboot`, `sync`, `message`, `wipe` / `remove_work_profile` (acknowledged before
wiping); others are acknowledged `unsupported`.

Work profiles (contract §31): the agent runs as device owner (fully managed) or as profile owner of a
work profile, on a personal phone (BYOD) or a company-owned one (COPE, Android 11+).
`core/ManagementMode.java` decides per mode where each setting goes (`device`, `work_profile` and
`personal` scopes: the work profile, the parent profile through `getParentProfileInstance`, or
`not_allowed`) and what each command does (on BYOD, `wipe` and `unenroll` remove only the work
profile). `android.work_profile@1` is `backend/WorkProfileManager`. BYOD setup starts from the
`mydm://enroll` link (or typed details) in `ui/WorkProfileSetupActivity`, which starts
`ACTION_PROVISION_MANAGED_PROFILE` only on the person's tap (`provisioning/WorkProfileSetup`); the work
copy enrolls through the same `Enrollment` queue and leaves the serial, IMEIs and networks out of every
report. Apps install into the profile; where Android asks the person to confirm, a notification opens
the prompt. Lab: `scripts/work-profile-emulator-test.sh` (31/31 on `mdm35`, 5 Dec 2026). QR provisioning, fully managed and company-owned work profile, from the console's QR JSON: `scripts/qr-provisioning-emulator-test.sh` (14 Dec 2026; the emulator has no camera or setup wizard, so `scripts/qr/StartProvisioning.java` starts and finishes provisioning as the wizard does).

Device identity: at enrollment the agent creates a P-256 key in the Android Keystore (never exported),
sends a PKCS#10 request, checks the returned chain contains the pinned root (`ca_sha256`) and stores it
on the Keystore entry. Over HTTPS it then logs in with that client certificate only (mTLS) and stops
sending the interim bearer credential. `fresh-emulator-e2e.sh` runs over HTTPS (port 8443, pinned lab
root) once `lab-setup.sh` has created the lab PKI; `PLAIN_HTTP=1` keeps the old plain-HTTP run.

MQTT push: with an HTTPS server and a pinned root, `push/PushService` (a `systemExempted` foreground
service, allowed for device owners) keeps an MQTT connection to the broker on port 8883 with the
device certificate, subscribes to its own `cmd`/`msg` topics and its group's `notify`, and runs a sync on
any message. `push/MqttLite` is a minimal MQTT 3.1.1 client (no library).

The status screen's Help card shows the helpdesk details from `mdm.helpdesk@1` (name, phone, email,
website, hours; tap to call, email or open the https site) and falls back to `mdm.agent_ui@1`
`support_contact` when the setting is absent; values that fail the schema's patterns are dropped on the
device too (`core/Helpdesk.java`). Lab: `scripts/helpdesk-emulator-test.sh` (card, dialler, fallback) 13/13 on
the API 35 emulator against the lab container, 3 Dec 2026.

Also: an app store screen (status screen and kiosk) lists AVAILABLE apps from the signed policy and
installs them on request with the same hash/package/signer checks; the kiosk comes back locked after a
reboot (checked on the emulator). `scripts/ui.sh` has tap-by-text helpers for lab scripts.
**Install all updates ({n})** at the top of All apps and Updates asks for every update the policy leaves to the person (`when_older: offer`), one after the other as each Update button would; optional apps keep their own button (`core/StoreList.waitsForPerson`, contract §85).

Also: inventory (hardware, OS, apps, security, network, and security tools: security apps from
`schema/inventory/security-tools.json` matched by package, `core/SecurityTools.java`) sent when it changes; offline unlock screen
(`unlock@1`, lockout, audit events in the next report) with secret rotation after use.

Also: the passcode reset token in the credential vault (`sync/ResetTokenVault.java`, account
`android_reset_token`): on a device or profile owner with a vault key in the manifest, the agent makes
a 32-byte token, seals it with `core/VaultSeal.java` (`vault_seal@1`, the Java twin of
`mdm_core::vault`, checked against `schema/test-vectors/vault-seal.json`), escrows it, then installs it
with `setResetPasswordToken`; it rotates when the server asks (rollback, unknown version, request,
view) or after an interrupted rotation. The offline unlock action `reset_passcode` clears the passcode
with it (`resetPasswordWithToken`; the token works once the user has unlocked after it was set).

## Languages

All text is in string resources: `res/values/strings.xml` (English) and `res/values-de/strings.xml`
(German). The agent follows the system language; **Language** on the status screen picks another
(`ui/Lang.java`: on Android 13+ the platform's per-app language, listed in
`res/xml/locales_config.xml`; older Android keeps it in the app's preferences). `StringsTest` (JVM)
fails when a language misses a string or a placeholder. To add a language, add `values-<tag>/`,
its entry in `locales_config.xml` and in `Lang.SUPPORTED`.

## Not done yet

WPA-Enterprise and client certificates, the kiosk mode on the Launcher3 fork (the fork builds into the agent; enabling it as the kiosk's home screen is next), an online "reset passcode" command,
lost mode, pausing compliance while the work profile is off, recovery path,
AMAPI backend (`gms`, phase 13).

## Certificate renewal and recovery

The device key lives in the Android Keystore under two aliases used in turn: renewal (at 70 % of the
certificate's lifetime) makes a new key under the other alias and switches only once the server has
issued its certificate. When the server stops accepting the certificate (it expired while the phone
was away), the agent renews through `/device/v1/recover/renew`; beyond the grace window it only
collects and runs pending unenroll and wipe commands. Lab check: `SERIAL=emulator-5554 sh
android/scripts/recovery-e2e.sh` (marks the certificate expired in the lab database and waits for
the replacement).
