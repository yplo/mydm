# Enrolling Android devices

How a phone or tablet joins MyDM, in one of three modes:

| Mode | Who owns the phone | What MyDM manages | How it enrolls |
| --- | --- | --- | --- |
| **Fully managed** | The organisation | The whole phone (the agent is device owner) | QR code on a factory-reset phone (option A) or adb (B) |
| **Company-owned with a work profile** | The organisation, with personal use allowed | The work profile, plus device-wide security on the personal side (Android 11 or later) | QR code on a factory-reset phone (option A) |
| **Personal phone with a work profile** (BYOD) | The person | Only the work profile; the personal side stays private | A link or QR code the person opens on their own phone (option C) |

AMAPI mode comes later (phase 13 of [`PLAN.md`](../PLAN.md)).

<!-- toc:begin -->
**Contents**

- [What you need first (once per server)](#what-you-need-first-once-per-server)
- [Option A: QR code on a factory-reset phone (production path)](#option-a-qr-code-on-a-factory-reset-phone-production-path)
- [Option B: adb (lab and development)](#option-b-adb-lab-and-development)
- [Option C: a work profile on a personal phone (BYOD)](#option-c-a-work-profile-on-a-personal-phone-byod)
- [After enrollment](#after-enrollment)
- [Troubleshooting](#troubleshooting)
<!-- toc:end -->

## What you need first (once per server)

1. **Signing set up** – trust root, policy and command keys, key manifest. See
   `server/README.md` "Setting up signing"; in the lab, `server/deploy/lab-setup.sh` does it.
2. **Certificate authority set up** – offline root CA, device identity and server TLS intermediates
   (Keys and `/api/v1/pki`, or `lab-setup.sh`). Devices then get their own certificate at enrollment
   and talk to the server over HTTPS with it.
3. **An agent release** uploaded in **Apps → Agent packages** (the signed `offline` APK). The QR code
   points phones at this exact file by its SHA-256. The
   [release page](https://github.com/yplo/mydm/releases/latest) has it as
   `mydm-agent-<version>-android.apk`. Where it is named `…-android-unsigned.apk`, that release came
   without a signing key and Android won't install the file as it is: sign it with a key of your own
   (`android/scripts/sign-apk.sh`) and keep that key, because a phone takes updates only from the
   key its agent was installed with.

![Apps and agent releases](images/console-apps.png)

## Option A: QR code on a factory-reset phone (production path)

1. In the console open **Enrollment**, pick the **device group** the phone should join, the mode
   (*Fully managed* or *Company-owned with a work profile*), and optionally a Wi-Fi network the phone
   should join during setup. The token only enrolls phones in the mode you picked; a phone with
   Android 8 to 10 can't have a company-owned work profile and becomes fully managed instead.
2. Click **Generate QR**. The code is valid for 24 hours and one phone.

   ![Generating an Android QR code](images/console-enroll-qr.png)

3. On the new or factory-reset phone, tap the welcome screen **six times**. The QR scanner opens.
4. Scan the code. The phone joins the Wi-Fi from the QR (if any), downloads the agent from your
   server, checks the APK's signature checksum from the QR, and makes it the **device owner**.
5. The agent enrolls by itself with the token from the QR: it creates its key in the Android
   Keystore (the key never leaves the phone), receives its certificate, checks the server's root
   against the hash pinned in the QR, and starts syncing. It retries until the network is up.

```mermaid
sequenceDiagram
  autonumber
  actor A as Admin
  participant S as MyDM server
  participant P as Phone (setup wizard)
  participant AG as MyDM agent
  A->>S: Generate QR (group, mode, Wi-Fi)
  S-->>A: QR: server, token, root CA hash, APK checksum
  P->>P: Tap six times, scan the QR, join the Wi-Fi
  P->>S: Download the agent APK
  P->>P: Check the APK signature checksum, make it device owner
  AG->>AG: Create its key in the Android Keystore
  AG->>S: Enroll with the token and a CSR (TLS pinned to the root hash)
  S-->>AG: Device certificate, trust roots, key manifest, offline secret
  AG->>S: Sync: signed policies, apps, commands
```

The QR is a secret: it contains an enrollment token and the Wi-Fi password. Don't print long-lived
codes; generate a fresh one per batch.

> Tested so far on the Android emulator. Scanning a printed QR with a real camera and phone-maker
> setup screens still need a check on real hardware (README, "What the emulator and VMs can't prove").

## Option B: adb (lab and development)

On a device or emulator without accounts:

```sh
adb -s <serial> install mydm-agent-offline-debug.apk
adb -s <serial> shell dpm set-device-owner net.yplo.mydm.agent/.AdminReceiver
adb -s <serial> shell am start -n net.yplo.mydm.agent/.provisioning.AdbEnrollActivity \
    --es server_url https://<server>:8443 --es enroll_token <token> --es ca_sha256 <root sha256>
```

`AdbEnrollActivity` only accepts calls from the shell (it is guarded by `android.permission.DUMP`), so
no installed app can point the phone at another server. `android/scripts/fresh-emulator-e2e.sh` runs
this end to end against a lab server.

## Option C: a work profile on a personal phone (BYOD)

1. In the console open **Enrollment**, go to **Personal Android phones**, pick the device group
   and how many phones the link may enroll, and click **Generate link (7 days)**.
2. Send the link (or show the QR code) to your staff. The link keeps the enrollment details after
   `#`, so they never reach a web server or proxy log, but it is still a secret: share it only with
   your own staff.
3. On their phone the person opens the link. The page explains what the organisation can and can't
   see, offers **Download the app** (the agent APK from your server) and then **Set up work profile**.
4. The app shows the server it will connect to and the same privacy notes, checks that the server
   answers, and starts Android's own work profile setup only when the person taps **Set up work
   profile**. Android then creates the profile, the work copy of the app enrolls with the token and
   the profile appears with the briefcase badge on its apps.
5. Instead of the link, the person can open the MyDM app and type the server address and the
   enrollment code (the token).

A personal phone sends only work apps and basic facts (make, model, Android version, patch level,
encryption, passcode): no personal apps, location, serial number, IMEI or networks. The server drops
those fields too, even from an agent that sends them. The person can remove the work profile in
Android's settings at any time; the device then stops checking in.

## After enrollment

The device appears in **Devices** with its group, mode and compliance:

![Devices list](images/console-devices.png)

On the phone, the **MyDM** app shows at a glance whether the device meets your policy (a green
shield; amber with "N settings need attention" when something failed, blue while it syncs), when it
last synced, each setting your policy applies with its state, and the device's details (device ID,
policy revision, agent version) to read out to the help desk. **Sync now**, and **Refresh** in the
App Store, look for changes and say how it ended: "Checked just now. Nothing new", the number of
changes, or why it failed; **App store** and **Sync now** can be hidden with `mdm.agent_ui@1`, which can also
add your help desk's contact. **Admin unlock…** opens the offline unlock screen. The app follows the
phone's light or dark theme (Material Design 3, with the wallpaper's colours on Android 12 and
later) and adapts to the screen: one column on a phone, two panes in landscape and on tablets.

| Phone | Tablet |
| --- | --- |
| ![Agent status screen](images/android-status.png) | ![Agent status screen on a tablet](images/android-status-tablet.png) |

A phone that was out of contact for so long that its certificate expired more than 180 days ago
can't reconnect by itself. The status screen then says **Re-enrollment needed**, and one
notification tells the person. The phone keeps enforcing the settings it has, and an unenroll or
wipe you send still reaches it. To bring it back, press [**Let it reconnect**](WEB-ADMIN.md#let-a-device-back-in)
on its page in the console. Or send **Unenroll** or **Wipe** and enroll it again, which makes a new
record and retires the old one.

<img src="images/android-status-reenroll.png" width="320" alt="Status screen that says Re-enrollment needed">

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Device never appears | Token expired or already used (Enrollment tokens); the phone can't reach `server_url`; `adb logcat -s mdm.enroll mdm.sync` |
| "chain does not contain the pinned root" | The `ca_sha256` in the QR doesn't match the server's root CA (`.lab/ca_sha256.txt` in the lab) |
| The status screen says **Re-enrollment needed** | The device certificate expired more than 180 days ago: [let it back in](WEB-ADMIN.md#let-a-device-back-in) |
| Enrolled but no policy | The device's group has no policy assigned (**Groups**), or signing isn't set up |

Next: [Managing Android devices](ANDROID-MANAGEMENT.md).
