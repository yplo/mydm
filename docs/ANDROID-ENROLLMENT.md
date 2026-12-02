# Enrolling Android devices

How a phone or tablet joins MyDM. Today the agent supports **fully managed** company devices (the
agent is device owner). Work profiles (BYOD and company-owned) and AMAPI mode come later (README
phases 3 and 13).

## What you need first (once per server)

1. **Signing set up** – trust root, policy and command keys, key manifest. See
   `server/README.md` "Setting up signing"; in the lab, `server/deploy/lab-setup.sh` does it.
2. **Certificate authority set up** – offline root CA, device identity and server TLS intermediates
   (Keys and `/api/v1/pki`, or `lab-setup.sh`). Devices then get their own certificate at enrollment
   and talk to the server over HTTPS with it.
3. **An agent release** uploaded in **Apps → Agent releases** (the signed `offline` APK). The QR code
   points phones at this exact file by its SHA-256.

![Apps and agent releases](images/web-apps.png)

## Option A: QR code on a factory-reset phone (production path)

1. In the console open **Enrollment**, pick the **device group** the phone should join, the mode
   (*Fully managed*), and optionally a Wi-Fi network the phone should join during setup.
2. Click **Generate QR**. The code is valid for 24 hours and one phone.

   ![Generating an Android QR code](images/web-enroll-qr.png)

3. On the new or factory-reset phone, tap the welcome screen **six times**. The QR scanner opens.
4. Scan the code. The phone joins the Wi-Fi from the QR (if any), downloads the agent from your
   server, checks the APK's signature checksum from the QR, and makes it the **device owner**.
5. The agent enrolls by itself with the token from the QR: it creates its key in the Android
   Keystore (the key never leaves the phone), receives its certificate, checks the server's root
   against the hash pinned in the QR, and starts syncing. It retries until the network is up.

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

## After enrollment

The device appears in **Devices** with its group, mode and compliance:

![Devices list](images/web-devices.png)

On the phone, the **MyDM** app shows at a glance whether the device meets your policy (a green
shield; amber with "N settings need attention" when something failed, blue while it syncs), when it
last synced, each setting your policy applies with its state, and the device's details (device ID,
policy revision, agent version) to read out to the help desk. **Sync now** shows progress until the
round finishes; **App store** and **Sync now** can be hidden with `mdm.agent_ui@1`, which can also
add your help desk's contact. **Admin unlock…** opens the offline unlock screen. The app follows the
phone's light or dark theme (Material Design 3, with the wallpaper's colours on Android 12 and
later) and adapts to the screen: one column on a phone, two panes in landscape and on tablets.

| Phone | Phone, dark |
| --- | --- |
| ![Agent status screen](images/android-status.png) | ![Agent status screen in dark mode](images/android-status-dark.png) |

![Agent status screen in landscape: status and this device beside the settings](images/android-status-land.png)

![Agent status screen on a tablet](images/android-status-tablet.png)

![Agent status screen on a tablet in landscape, dark](images/android-status-tablet-land-dark.png)

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Device never appears | Token expired or already used (Enrollment tokens); the phone can't reach `server_url`; `adb logcat -s mdm.enroll mdm.sync` |
| "chain does not contain the pinned root" | The `ca_sha256` in the QR doesn't match the server's root CA (`.lab/ca_sha256.txt` in the lab) |
| Enrolled but no policy | The device's group has no policy assigned (**Groups**), or signing isn't set up |

Next: [Managing Android devices](ANDROID-MANAGEMENT.md).
