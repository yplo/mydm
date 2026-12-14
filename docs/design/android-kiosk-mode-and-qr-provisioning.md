# Android kiosk mode and QR provisioning

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Both are Android-only plugins (`kiosk`, `provisioning`). Admins set them up in the console; forms are built from each plugin's schema.

**Kiosk mode (`kiosk` setting type):**

| Console option | How the agent applies it |
| --- | --- |
| Mode: single app or multi-app launcher | Single: `setLockTaskPackages` + `startLockTask` on that app. Multi: the agent's own launcher shows only allowed apps |
| Allowed apps | Lock-task allow list; all other apps hidden |
| System UI: home, recents, notifications, status bar, power menu | `setLockTaskFeatures`, `setStatusBarDisabled` |
| Keyguard (lock screen) off | `setKeyguardDisabled` |
| Screen always on while charging | Global setting `stay_on_while_plugged_in` |
| Block safe boot, factory reset, USB file transfer, adding users | User restrictions via `addUserRestriction` |
| Start on boot | Agent set as the persistent home app |
| Admin exit PIN | Hidden gesture + PIN, stored as a hash; exit is logged and reported |
| Branding | Wallpaper, title, colors from the content store |

Kiosk profiles are policies like any other: versioned, signed, assigned to device groups, with rollback. Turning kiosk off is a new policy version.

**Kiosk launcher app:**

- The kiosk launcher is a fork of AOSP Launcher3, the open-source launcher the Pixel Launcher is built on, so it looks and feels like a Pixel home screen. It is set as the persistent home screen while kiosk is on and shows only the allowed apps; nothing else can be opened, and Back and Recents do nothing.
- Single-app mode starts the one allowed app straight away and relaunches it if it closes.
- After a reboot, the launcher comes back automatically and locks the device again.
- A hidden gesture (7 quick taps in the top-left corner) opens the admin unlock screen.

**Pixel look, built on Launcher3:**

> The Launcher3 spike (14 Dec 2026, [android-launcher3-spike.md](android-launcher3-spike.md)) found that no Launcher3 release builds outside the AOSP tree, and that Android 17's Launcher3 is mostly Kotlin. The owner chose to fork the last all-Java Launcher3, Android 13's, and keep it at that release (14 Dec 2026): no rebase per Android release, and fixes from later releases are taken over by hand when needed.

- **Why not the Pixel Launcher itself:** it is Google's closed-source app and can't be modified or redistributed. Launcher3 (Apache 2.0 licence) gives the same layout, animations and Material You colours from the wallpaper.
- **Not Lawnchair:** it is a popular Pixel-style fork, but it is GPLv3 and past versions were reported to include decompiled Pixel Launcher code. Forking Launcher3 directly avoids both issues.
- **What we change:** the home screen and app drawer show only allowed apps; editing, widgets, wallpaper picker, settings and search are removed; the layout is locked. Kiosk title, wallpaper and icon grid come from the kiosk profile.
- **What we leave out:** the Recents/gesture-navigation part of the Pixel launcher only works when built into the system image, and kiosk mode disables Recents anyway.
- **Hidden admin gesture** and the unlock screen are added as a small module, keeping changes to Launcher3's own code minimal so it is easy to update.
- **Keeping current:** rebase on Launcher3 from each new Android release. Budget 2–3 extra weeks in phase 4, plus a few days per Android release.

**Optional settings view and app store button (all Android screens):**

Every Android screen the MDM provides can show two optional entry points: "Device settings", a read-only view of what the MDM has configured, and "App store", which opens the internal app store. Admins turn each on or off in the console with an `agent_ui` policy setting, per device group.

| Screen | Where the buttons appear | App store opens |
| --- | --- | --- |
| Kiosk launcher (multi-app) | Small icons in the top bar, or as tiles in the app grid | Only apps that are both available in the store and in the kiosk allow list |
| Kiosk launcher (single-app) | Not shown by default; can be reached through the admin gesture | Not available |
| Fully managed, no kiosk | MDM app icon in the normal launcher | Full store for the user's groups |
| Work profile (BYOD and company-owned) | Company portal app, with the work badge | Work apps only, installed into the work profile |

**What the settings view shows** (each part can be hidden by the admin):

- **Device:** device ID, management mode, enrolled user, groups, MDM server, support contact.
- **Status:** policy revision, last check-in, channel (MQTT or HTTPS polling) and current backoff, overall compliance.
- **Settings applied:** passcode rules, screen timeout, restrictions, kiosk profile, allow or block lists, update schedule, each with its compliance state and a short reason when it fails.
- **Network and certificates:** Wi-Fi networks with their security type and EAP method, installed CA and client certificates with expiry dates, mesh VPN status.
- **Apps:** managed apps with installed and target version, pending updates.
- **Privacy (work profile):** what the organization can and can't see on this phone.
- **Actions:** "Sync now", "Pause downloads and updates" (up to 7 days), "Request removal from management" and "Send logs to IT", each of which can also be turned off.

**Rules:**

- Read-only: nothing can be changed from the settings view.
- Secrets are never shown: no Wi-Fi passwords, private keys, offline secrets or reset tokens.
- Both entry points open inside lock task in kiosk mode, so they can't be used to leave the kiosk.
- `agent_ui` options: `show_settings` (off / basic / full), `show_app_store` (on / off), `show_sync_button`, `show_send_logs`, `support_contact`.

**Offline unlock with a device-unique code:**

Each device gets a random 32-byte secret at enrollment, sent over mTLS (never in the QR) and kept encrypted with a hardware-backed Android Keystore key. The server stores its copy encrypted.

1. The unlock screen shows the device ID, a random 8-digit challenge and two actions: exit kiosk mode, or remove the device from the MDM.
2. The user reads the device ID and challenge to an admin, who enters them in the console's offline unlock page.
3. The console computes an 8-digit response from the device secret, the action, the device ID and the challenge (HMAC-SHA256, truncated as in HOTP). The request is logged with the admin's name.
4. The device computes the same value and compares. It works with no network on either side of the phone call.

- **Unique and single-use:** a code only works for one device, one action and one challenge. The challenge changes after every attempt and expires after 15 minutes.
- **Brute-force protection:** after 5 wrong codes, the screen locks for 1 minute, doubling up to 1 hour.
- **Exit kiosk:** lasts the time set in the profile (for example 30 minutes), then kiosk mode returns by itself. Setting 0 keeps it off until the next policy.
- **Local admin PIN (optional):** a profile can set a PIN, stored as a salted PBKDF2 hash. It can exit kiosk mode but can never unenroll.
- **Unenroll:** the profile chooses "release" (removes all controls and gives up device owner, keeping data) or "wipe" (factory reset). Release relies on an Android call that Google has deprecated, so test it on your device models.
- **Audit:** every exit, unenroll and failed attempt is stored on the device and uploaded at the next sync; the console flags devices that were unlocked offline.
- **Database:** `devices` gains `offline_secret_enc`; `audit_log` records each code an admin generates.
- **No clock, offline unenroll and break-glass codes** (owner, 3 Dec 2026; contract §27, guide `docs/OFFLINE-CODES.md`): the challenge's life, the lockout and the kiosk pause are counted on the time since boot (Android) or the agent service's monotonic clock (Windows, Linux), never the date and time, so codes work with a wrong or corrected clock. Windows and Linux also unenroll with a code (Admin unlock tile, `mydm-agent offline-unlock`), reported to the server as `offline_unlock.unenroll`, which retires the device. Break-glass codes: one per action listed in `mdm.offline_codes@1`, made on the device, escrowed in the credential vault as `breakglass:<action>` before they are armed, kept on the device only as a hash, single use, replaced at the next contact (`used`), after a view (grace hours) or a rollback; viewing needs `secret.view_breakglass` and a fresh second factor. The console makes at most `offline_codes.max_per_hour` codes per device and per admin.

**QR provisioning:**

1. In the console, the admin picks a device group, token expiry and maximum uses, and optionally Wi-Fi (SSID, security type, password, hidden) and a kiosk profile to apply on first boot.
2. The server builds the standard Android provisioning JSON and shows it as a QR code to print or display.
3. On a factory-reset device, tapping the welcome screen 6 times opens the QR scanner. The device joins the Wi-Fi from the QR, downloads the agent from the local server, checks its signature checksum and makes it device owner.
4. The agent reads the enrollment token and server details from the admin extras, enrolls over mTLS and pulls its policy.

The QR carries these fields:

```json
{
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME": "org.example.mdm/.AdminReceiver",
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": "http://mdm.lan/agent/mdm-agent.apk",
  "android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM": "<base64url SHA-256 of the APK signing cert>",
  "android.app.extra.PROVISIONING_WIFI_SSID": "\"Warehouse\"",
  "android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE": "WPA",
  "android.app.extra.PROVISIONING_WIFI_PASSWORD": "…",
  "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED": true,
  "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE": {
    "server_url": "https://mdm.lan",
    "enroll_token": "…",
    "ca_sha256": "…",
    "kiosk_profile": "front-desk"
  }
}
```

- **Wi-Fi fields are optional.** Leave them out when the device already has network, for example over Ethernet. The SSID goes in double quotes (`mdm-api` `provisioning_ssid` adds them): managed provisioning copies it into the Wi-Fi configuration unchanged, and Android reads an unquoted SSID as hexadecimal and refuses it (QR spike, below). The password needs no quotes; provisioning adds them itself.
- **Trust:** a new device does not trust your local CA. Serve the APK from a plain HTTP URL on the LAN or with a publicly trusted certificate; the signature checksum protects integrity. The optional `ca_sha256` extra lets the agent pin your CA once installed. Test both on your phone models.
- **The QR is a secret:** it holds a Wi-Fi password and an enrollment token. Tokens expire, have a use limit and are scoped to one device group; printed kiosk QR codes should use a short-lived token or a guest Wi-Fi.
- **Database:** `enrollment_tokens` gains `max_uses`, `use_count`, `wifi_profile_id` and `kiosk_profile_id`. Wi-Fi passwords stay encrypted at rest and only appear in the generated QR.

**QR spike results** (phase 0, 14 Dec 2026, API 35 emulator, `android/scripts/qr-provisioning-emulator-test.sh` against a branch lab server on plain HTTP): both modes pass from the console's own QR JSON. Fully managed: the emulator joins the QR's Wi-Fi, downloads the agent over HTTP, checks its checksum, makes it device owner, and the agent enrolls with the QR's admin extras as `fully_managed` and reports its policy. Company-owned work profile: Android makes the profile, the agent owns it and enrolls as `cope_work_profile`, and a personal-side restriction applies. What the spike found and fixed:

- **Unquoted SSID.** Android 15 refused the QR's Wi-Fi ("validateSsid failed"); the server now quotes it (above).
- **Downloads could not resume.** Android's DownloadManager resumes with `Range` and `If-Match`; the public APK routes ignored both and answered 200, which DownloadManager takes as an error (1008). `mdm-device` `content::serve` now answers byte ranges (206, `Accept-Ranges`, `ETag`) and sends the whole file when `If-Match` names another one.

How the emulator stands in for a phone, since it has no camera scan and no setup wizard: the lab tool `android/scripts/qr/StartProvisioning.java` (run as root through `app_process`) starts managed provisioning the way the setup wizard does after a scan (`PROVISION_MANAGED_DEVICE_FROM_TRUSTED_SOURCE`, trigger QR), keeps setup unfinished while it runs (`--hold`: the emulator keeps marking itself provisioned), and at the end does what the wizard does when it finishes (`--finalize`: setup complete, then `PROVISION_FINALIZATION`). Without that last step provisioning stops at "pre-finalization" and the agent never receives the admin extras. A real phone's camera scan and maker setup screens still need a run on hardware.
