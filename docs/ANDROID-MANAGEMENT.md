# Managing Android devices

What you can control on an enrolled, fully managed Android device today, and how it reaches the
phone. Everything below works offline: the phone only needs your server, never the internet.

<!-- toc:begin -->
**Contents**

- [How a change reaches the phone](#how-a-change-reaches-the-phone)
- [Policies](#policies)
- [Groups, assignment and rollback](#groups-assignment-and-rollback)
- [Apps](#apps)
  - [Apps from F-Droid](#apps-from-f-droid)
  - [Apps from Google Play](#apps-from-google-play)
- [Company Wi-Fi](#company-wi-fi)
- [USB](#usb)
- [Kiosk](#kiosk)
- [Wallpaper](#wallpaper)
- [Work profiles](#work-profiles)
  - [A group per mode](#a-group-per-mode)
  - [Work apps turned off, and a removed work profile](#work-apps-turned-off-and-a-removed-work-profile)
  - [Links that need a sign-in](#links-that-need-a-sign-in)
- [Remote actions](#remote-actions)
- [Replace a device](#replace-a-device)
- [Location and lost mode](#location-and-lost-mode)
- [Offline unlock (no network needed)](#offline-unlock-no-network-needed)
- [Helpdesk details](#helpdesk-details)
- [Changing passwords](#changing-passwords)
- [Compliance and inventory](#compliance-and-inventory)
  - [Compliance checks](#compliance-checks)
- [Business hours and update timing](#business-hours-and-update-timing)
  - [Ask before updates and restarts](#ask-before-updates-and-restarts)
- [Roaming, metered networks and pauses](#roaming-metered-networks-and-pauses)
- [Not available yet](#not-available-yet)
<!-- toc:end -->

## How a change reaches the phone

1. You publish a **policy version** (signed once with the policy key) and assign it to a **group**
   (which signs a new group manifest).
2. The server nudges connected phones over **MQTT** (port 8883, device certificate). Phones without
   MQTT pick the change up at their next **HTTPS sync** (every 15 minutes, with backoff).
3. The agent verifies every signature against its key manifest, refuses anything older than what it
   holds, applies the merged policy, and reports each setting's state.

## Policies

**Policies → (policy)** edits the next version with forms generated from the setting schemas.
**Publish** signs it; nothing changes on phones until it is assigned to a group.

![Editing a policy](images/console-policy.png)

| Setting | What it does on Android |
| --- | --- |
| `android.password@1` | Passcode rules (quality or complexity, length, history, expiry, wipe after failed attempts) |
| `android.screen_lock@1` | Screen timeout, lock-screen features (camera, notifications, …) |
| `android.restrictions@1` | Camera, screen capture, factory reset, safe boot, add user, USB file transfer, Bluetooth, Wi-Fi config, VPN config, wallpaper, debugging… (AMAPI field names) |
| `android.system_update@1` | Automatic, windowed or postponed OS updates |
| `android.wifi@1` | Saved Wi-Fi networks: open, WPA2 and WPA3 personal, and [company Wi-Fi](#company-wi-fi) (enterprise, 802.1X) |
| `android.time@1` | Automatic date and time, and a fixed time zone |
| `android.ca_certificate@1` | Trusted CA certificates. **Import from file** takes PEM, CRT, CER, DER, P12 and PFX files, or paste the certificate; its name is its common name (CN). In new policies, add **Trusted CA certificates** and tick **Android**, alone or with the computers' platforms |
| `android.applications@1` | Required, available, blocked apps from the content store. What happens with an older or newer version, and going back to an older one, which deletes the app's data: [What happens with an app on devices](WEB-ADMIN.md#what-happens-with-an-app-on-devices) |
| `android.kiosk@1` | Single-app or multi-app kiosk |
| `mdm.removal_request@1` | People may ask to remove the phone from management; instructions, who decides, notice |
| `android.kiosk_home@1` | Wallpaper, grid, icon size and install bar of the multi-app kiosk's home screen |
| `mdm.kiosk_unlock@1` | Which offline unlock actions are allowed; unenroll by wipe or release |
| `mdm.agent_config@1`, `mdm.agent_ui@1` | Agent intervals and on-device UI options |

Settings a later version drops are **undone** on the phone (restrictions lifted, Wi-Fi removed,
certificates uninstalled). Setting types or versions the agent doesn't know are reported
`unsupported`, never applied half-way.

## Groups, assignment and rollback

**Groups** lists device groups; pick one to assign policy versions with a priority (higher wins when
two policies set the same thing). **Save and sign** publishes a new group manifest. To roll back,
pick an older version and save again.

![Group policy assignment](images/console-groups.png)

## Apps

Upload an APK in **Apps**. The server reads the package name, version and signing certificate and
keeps every version. Add the returned `android.applications@1` value to a policy:

- `FORCE_INSTALLED` installs silently and keeps it at the policy's version.
- `AVAILABLE` lists it in the phone's **App store** for the user to install (a walkthrough with
  screenshots: [From a feed to the app store](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step)).
- `BLOCKED` removes it.

The agent checks the file's SHA-256, package name and signer against the signed policy before
installing anything.

The **App store** (**MyDM Store** in the launcher, or from the agent's status screen) lists every app you offer, installed or not,
with a search box, **All / Installed / Available / Updates** with counts, and categories (`category`
under `mdm` in `android.applications@1`). The list only draws what is on screen, so it stays quick
with thousands of apps. Where **Let people list unapproved apps** is on (`mdm.agent_ui@1`), a
**Show unapproved apps** switch lists F-Droid apps from your feeds that the phone isn't offered; the
user can only **Request** one, with a reason, and sees your answer there (see
[App store management](APP-STORE.md#what-users-see)). **History** lists what was installed, updated and
removed in the last year.

An app that isn't installed yet shows the icon from its package or feed. The phone downloads the
icons when it syncs and keeps them, so they are there offline as well, and on the **History** page.
Until an icon has arrived, and for apps without one, the store shows the [icon of the app's category](APP-STORE.md#app-store-icons).

<p>
<img src="images/android-store.png" alt="The app store with four approved apps" width="24%">
<img src="images/android-store-unapproved.png" alt="Unapproved apps from F-Droid" width="24%">
<img src="images/android-store-request.png" alt="Requesting an unapproved app" width="24%">
</p>

In landscape and on tablets the store shows its apps in two or three columns:

![The app store on a tablet](images/android-store-tablet.png)

While an app downloads and installs, the phone shows a notification with a progress bar: the
download with its size ("75 MB of 157 MB") and percent, then checking the file and installing with a
moving bar. Its title and the button in the store say which of the two runs. It uses its own **Downloads** notification channel, which never makes a sound, so users
can turn it down without losing messages from IT. When the user asked for the app in the store, a
short notice says it is installed (or why it didn't install); the store button then says **Open**.
As device owner the agent allows its own notifications on Android 13 and later, so nobody has to
answer a permission prompt.

<p>
<img src="images/android-install-progress.png" alt="Install progress notification with a progress bar" width="32%">
<img src="images/android-install-done.png" alt="The notice that the app is installed" width="32%">
<img src="images/android-store-installed.png" alt="The app store after the install: Open" width="32%">
</p>

### Apps from F-Droid

Add an F-Droid repository under **Settings → App feeds** (type *F-Droid repository*; the address and
key fingerprint of f-droid.org are filled in, other repositories publish theirs). The MDM reads the
repository's index only when it is signed by that key, so the **Package browser** can then list and
search its apps by name. Tick the apps you allow and **Track** them: the MDM downloads each APK,
checks it against the signed index (SHA-256, package name, version code and signing certificate)
and offers it as an `android.applications@1` value under the tracked app. Put that value in a
policy (any install type); approved new versions then replace the APK in the policy automatically or
when you roll them out, as for desktop apps. Apps that ship one APK per processor type get the one
for the ABI you pick on the tracked app (most phones: arm64-v8a). Phones install them from the MDM,
without Google Play.

### Apps from Google Play

With **Google Play** picked in the feed list under **Apps → Feeds**, paste package names or Google Play links. The
MDM never contacts Google: it records the package name and gives you an `android.play_app@1`
value. In a policy:

- `AVAILABLE` lists it in the phone's **App store**; **Install** opens its Google Play page.
- `FORCE_INSTALLED` asks the user (a notification, at most once a day) to install it from Google
  Play until it is there; the device reports it as pending meanwhile. Silent installs from Google
  Play need AMAPI mode (managed Google Play).
- `BLOCKED` removes it.

The phone needs the Play Store and a Google account; without the Play Store the setting is
reported unsupported. Older agents report the setting unsupported too.

## Company Wi-Fi

With the security **WPA2/WPA3 enterprise** every phone signs in to the network by itself, so there is no shared password to change when somebody leaves. The access points ask a RADIUS server (FreeRADIUS, Windows NPS, the one in your Wi-Fi controller) whether a phone may join. MyDM is not that server; it gives phones what they need to sign in.

| Method | Phones sign in with | Choose it when |
| --- | --- | --- |
| **EAP-TLS** | A certificate MyDM makes for each phone | You can let the RADIUS server trust MyDM's network CA. Safest: nothing to type, share or guess |
| **PEAP**, **EAP-TTLS** | A user name and password in the policy | The RADIUS server knows only accounts. All phones with the policy share them |

**Set up EAP-TLS**

1. Make the CA: **Settings → Key setup**, add **Network**. Until it exists, the policy can't be published.
2. On the RADIUS server, trust it for client certificates: the MyDM root CA and the network CA, both under **Settings → Certificate authorities**. Let the server check revoked certificates at `<your device address>/pki/crl/<CA id>`; the address is also in every certificate.
3. Add **Wi-Fi network (Android)** to a policy: the network's name, security **WPA2/WPA3 enterprise**, method **EAP-TLS**.
4. Fill in **RADIUS server CA** (the CA that issued the *RADIUS server's own* certificate) and **RADIUS server name**. Both are required: without them an access point with the same name could pose as yours.
5. Publish the policy and assign it.

Each phone makes its own key, which never leaves it, and reports the network as **pending** until its certificate is there. On Android 12 and later the key stays in the system's key store, where only Wi-Fi can use it.

```mermaid
sequenceDiagram
    participant P as Phone
    participant M as MyDM
    participant R as RADIUS server
    P->>P: Makes a key
    P->>M: Asks for a certificate
    M->>P: Certificate from the network CA
    P->>R: Joins the Wi-Fi with it
    R->>M: Reads the list of revoked certificates
    R->>P: Access
```

**Renewal and losing access.** Phones renew by themselves after 70% of the certificate's life. The old certificate works for seven more days. Retiring, wiping or replacing a phone revokes its certificate at once; dropping the network from its policy does so within ten minutes. How soon the RADIUS server turns the phone away depends on how often it reads the list.

**A phone that can't join** shows the reason at the setting on its device page. If the setting is fine but the phone doesn't connect, look in the RADIUS server's log: the phone names itself by its device ID. Keep another way to reach MyDM (mobile data or a second network), because a phone must get its first certificate before it can join.

## USB

Android doesn't let a management app block a USB device by its type or ID, so the **USB** setting
(`android.usb@1`) does what Android allows:

| USB data | What the phone does |
| --- | --- |
| Allowed | Nothing changes |
| No file transfer to computers | A computer can't read the phone's files; charging and other USB use still work |
| Charging only | All USB data off: no file transfer, tethering, debugging, keyboards or drives |

**Charging only** needs Android 12, a fully managed phone or a company-owned phone with a work
profile, and hardware that supports it. Elsewhere MyDM blocks USB file transfer and USB storage
instead and shows the setting as not supported, with what it did. On a personal phone only file
transfer from the work profile is blocked. USB debugging goes off with USB data, so a phone you
test with adb needs a policy without it.

**Report USB devices and connections** sends, as it changes, whether the phone is connected to a
computer (and for what: files, photos, tethering, MIDI, debugging) and what is plugged into it:
vendor and product ID, device type and names, and the serial number where Android lets MyDM read
it. The device's history then shows when each device was plugged in and taken out. Personal phones
never send it. Blocking SD cards and USB storage stays under **Restrictions**; if both settings
block USB file transfer, it stays blocked until neither asks for it.

## Kiosk

`android.kiosk@1` with `mode: multi_app` turns the agent into the home screen in lock task, showing
only the allowed apps (`single_app` starts one app and keeps it in front). The kiosk comes back
locked after a reboot. Seven quick taps on the left of the top bar open the admin unlock screen.
The app grid has more columns in landscape and on tablets. The full guide for every platform is
[Kiosks](KIOSK.md).

**How the home screen looks.** Add **Kiosk home screen (Android)** (`android.kiosk_home@1`) to the kiosk's policy to change it:

- **Wallpaper**: a picture shown behind the kiosk's apps. The phone's own wallpaper stays as it is, so nothing has to be put back when the kiosk ends. On a light picture the labels are dark.
- **Apps in a row** (3 to 6) and **Rows on a page** (3 to 8): lowered on a screen where the icons would get too small to tap, also when the phone is held sideways. The first page's top row holds the title. Apps keep the policy's order and go on to further pages.
- **Icon size**: small, medium or large.
- **Say when an app is being installed** (on unless you turn it off): a bar at the bottom while one of the kiosk's apps is downloaded, installed or updated, waits for Wi-Fi or couldn't be installed. It can't be tapped and goes away 10 seconds after the last install. An app being updated stays in its place, greyed.

The setting does nothing without a multi-app kiosk. While the basic screen is in use because the home screen stopped three times, it shows without these options. Agents that don't know the setting report it as not supported, which counts as compliant, and keep their home screen.

![Kiosk home screen (earlier design)](images/android-kiosk.png)

## Wallpaper

`android.branding@1` sets the home screen and lock screen wallpaper from images in the content
store (upload one or create one in the console). Without a lock screen image the home image is used
on both. The agent keeps the images, so a wallpaper the user changed is put back at the next sync
even offline. **Users can't change them** blocks the wallpaper picker (device owner only; the
AMAPI name is `setWallpaperDisabled`). Removing the setting brings back the system's default.

Wallpapers are small, so [download rules](#roaming-metered-networks-and-pauses) don't hold them
back: they download on metered and roaming networks and during a pause. Each image is downloaded
once and kept by its SHA-256; a new policy version that names the same image downloads nothing,
and neither does putting back a wallpaper the user changed.

![Home screen with a generated wallpaper](images/android-branding-home.png)

The boot animation can't be changed: it is part of the phone's system image, which only the maker
(or a custom ROM) can change, not a device owner app.

## Work profiles

On phones with a work profile ([enrollment option A or C](ANDROID-ENROLLMENT.md)) each Android setting
in a policy has **On Android phones with a work profile** in the policy editor:

| Choice | Fully managed phone | Personal phone (BYOD) | Company-owned with a work profile |
| --- | --- | --- | --- |
| **Device** (default) | The phone | The work profile | The work profile; system updates for the whole phone |
| **Work profile** | Not allowed | The work profile | The work profile |
| **Personal side and device lock** | Not allowed | The phone's screen lock and passcode only | The phone's lock, restrictions and system updates for the personal side |

A setting that has no place in a phone's mode (kiosk, branding and sign-in on work-profile phones;
anything personal on a fully managed phone) is reported **not allowed** and counts as compliant.
**Wi-Fi networks** are added from the work profile on company-owned phones, and on personal phones
only when the setting's **Also on personal phones with a work profile** is on: Android has no Wi-Fi
network for work apps only, so such a network is the whole phone's and personal apps can use it too
(the person can't see or change its password). Without that option a personal phone reports the
setting not allowed. Apps are installed into the work profile; where Android asks the person to confirm an
install, the phone shows a notification. The first time, Android may ask to allow MyDM as a source of
apps: the person turns **Allow from this source** on and goes back. Installs from other sources stay
blocked in the work profile. The setting type **Work profile (Android)**
(`android.work_profile@1`) controls copy and paste and sharing between work and personal apps, work
contacts on the personal side, the profile's name and organisation, and how long the work profile of
a company-owned phone may stay off before personal apps are suspended.

The device page shows the mode, and for personal phones a note on what is not collected.

### A group per mode

**Settings → Enrollment and check-in → Android groups by mode** names the device group a phone joins
when its QR code or link names none: one for company phones, one for personal phones with a work
profile, one for company phones with personal use. **Create a group per mode** makes the missing
groups and fills these settings. A QR code or link that names a group keeps it, and changing the
settings moves no phone that is enrolled already.

### Work apps turned off, and a removed work profile

When the person turns work apps off, Android stops every work app, the MyDM app too, so the server
hears nothing from the work side. The MyDM app on the personal side of a personal phone tells the
server instead: it looks at the work profile every three hours and after a restart, and sends
**work apps turned off**, **on** or **removed** with a key that can do nothing else (it can't read
or change anything, and only for its own phone). The device page then shows **Work apps turned
off** instead of offline. The next time the work side syncs, whatever a notice said is corrected.

A removed work profile retires the phone (its certificates and keys are revoked, audited as
`person_removed_work_profile`). If the work side syncs after that, the audit log records
`work_profile.removal_disputed` once. A personal phone that tells nothing (the app was removed from
the personal side, the phone was reset) and stays silent longer than **Personal phone likely
removed after** (Settings, Enrollment and devices; 30 days, time with work apps off not counted)
shows **Work profile likely removed**; after **Unenroll a likely removed personal phone after** (90
days) it is retired. A phone that syncs again in between is back to normal. Company-owned phones
are never marked: the person can't remove management alone. Phones set up before this release have
no notice key and simply age as before.

```mermaid
stateDiagram-v2
    [*] --> Active: enrolled
    Active --> WorkOff: work_off notice
    WorkOff --> Active: work_on notice, or the work side syncs
    Active --> LikelyRemoved: personal phone silent past byod_removed_after_days
    LikelyRemoved --> Active: the work side syncs
    LikelyRemoved --> Retired: byod_unenroll_after_days passed
    Active --> Retired: removed notice (personal phones)
    WorkOff --> Retired: removed notice (personal phones)
    Retired --> Disputed: the work side syncs again (audited once)
    Retired --> [*]
```

The states come from `devices.work_off_since`, `work_profile_likely_removed_at`,
`work_profile_removed_at` and `work_profile_removal_disputed_at`, moved by `mdm-device`
`work_profile.rs` (notices), `sync.rs` (a sync clears work off and likely removed) and `mdm-api`
`work_profile_sweep.rs` (the hourly look at silent personal phones). Disputed is shown in the audit
log only; the device stays retired.

### Links that need a sign-in

**Require sign-in** on a personal phone link (Enrollment, Personal Android phones) makes the person
sign in with their work account before the phone enrolls; they become the phone's device user, as
on Windows and Linux. Android's setup screens run first; then the MyDM app in the new work profile
shows a notification **Sign in to finish setting up work apps**, which opens the sign-in page in
the browser (never inside the app, so the app never sees the password). After the person approves,
the phone enrolls with the one-time ticket. A forwarded link alone enrolls nothing: the server
refuses it with `signin_required`, which an older MyDM app shows as a failed enrollment. It needs
single sign-on (Settings, Single sign-on).

A new work profile has no browser of its own, so the MyDM app turns on the phone's built-in browser
inside the work profile before it shows the notification (a preinstalled app only; it stays on
afterwards and is the work profile's browser). On a phone without one, the notification shows the
page's address instead: the person opens it in any browser, on the phone's personal side or on
another device, and checks that the page shows the same code.

## Remote actions

On a device's page in **Devices**: sync, lock, reboot, message, wipe, unenroll, and on phones with a
work profile **Remove work profile**. On a personal phone, wipe and unenroll remove only the work
profile and never touch personal data; the console hides **Wipe** for these phones and **Reboot**
for every work-profile phone. Commands are signed
with the command key and expire (wipe and unenroll: 90 days); the phone verifies, runs and
acknowledges each one once. Wipe and unenroll need the Admin role or higher.

**Unenroll** on a fully managed phone releases it: the agent removes every setting it made
(restrictions, passcode rules, Wi-Fi and certificates, kiosk and lost mode), gives up device owner
and leaves apps and the person's data where they are. The MyDM app stays installed; the person can
remove it in Android's settings. To erase the phone as well, send **Wipe** instead. Agents before
this release answered `unsupported` and stayed managed.

**Removal requests.** Where a policy has the setting **Removal requests** (`mdm.removal_request@1`), the
MyDM app's status screen offers **Remove from management**. The person gives a reason, and an admin
approves or declines it in the [console](WEB-ADMIN.md#removal-requests). After an approval the phone
shows a notification and leaves a few minutes later: a fully managed phone is released as described
above, and on a work-profile phone the work profile with its apps and data goes. Requests from personal
phones can be approved automatically.

**Reset passcode** (fully managed phones) removes a forgotten passcode while the phone is online and
asks the person to set a new one. It needs a reason and your own second factor, and works once the
phone was unlocked after enrollment. Until a new passcode is set, anyone holding the phone can open
it. For a phone without a network use the offline code below.

![Device page](images/console-device.png)

## Replace a device

When a phone breaks or is swapped for a new model, open the old phone's page and choose
**Replace device** (Admin role or higher; contract §43). The new phone takes over the old one's
group, device user and management mode, so a kiosk or a company-owned phone with a work profile
comes back the same. [Replacing and resetting devices](REPLACE-AND-RESET.md#replace-a-device) has
the steps with pictures, what happens to the old phone, and how to reset one.

## Location and lost mode

Turn location reports on with the **Location reporting** setting (`mdm.location@1`, contract §42) in
a policy. Fully managed phones then report where they are on a schedule (every 15 minutes by
default), after moving more than the set distance, after a network change, when they shut down,
when the battery reaches the last-report level, and after a restart. Each report holds the position
from GPS or the mobile network (when the setting's sources allow them), the Wi-Fi network the phone
is on and the ones it sees (for sites without coordinates), and the battery level. Reports wait on
the phone while it is offline (the newest 2000) and are sent oldest first when it reconnects. The
status screen says **Your organization can see where this phone is** unless the setting turns the
notice off; phones with a work profile always show it. Company-owned phones with a work profile
report only in lost mode, and personal phones never do: the setting shows **not allowed** there.

**Lost mode** (on the device's page, or `mydmctl devices lost-mode start`) takes over a fully
managed phone's screen: your message, a phone number with a **Call** button, and nothing else. The
power menu, status bar and notifications are hidden, safe boot and airplane mode are blocked,
location is turned on, and the phone reports where it is every 2 minutes. It survives a restart:
the screen is back before the person can use the phone. Optionally the phone plays the alarm at
full volume for 2 minutes, and wipes itself after a number of hours in lost mode (counted by the
phone's trusted time, so a clock moved back doesn't delay it). While the phone is lost it still
runs **Stop lost mode**, **Wipe**, **Locate** and messages; other commands wait until lost mode
ends. **Stop lost mode** puts back what it changed: the kiosk or home screen and any restrictions
the policy didn't set itself. On a company-owned phone with a work profile, lost mode only turns
location reports on (Android doesn't let a work profile take over the screen); personal phones
refuse it.

**Locate** asks for one report now, in any mode where reports are allowed.

**On the map.** **Devices → Locations** draws the last known position of every device, and a phone's
**Location** section draws its last 50 reports as a path, the newest in green. The map is to scale with
north at the top, but has no streets: the console loads nothing from the internet. Your location sites
(yellow squares) show where things are, so give the important ones a latitude and longitude. The shaded
circle around a position shows how exact it is; positions close together are one dot with their number.
Choose a dot to see which devices and times it stands for and to move the map there, then **Closer**.
Reports without a position are only in the table.

![Last known positions of four phones and two sites](images/console-locations-map.png)

![A phone's path over three hours](images/console-device-location-map.png)

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> Lost: start_lost_mode (screen up, acknowledged done)
    Lost --> Lost: restart (screen back first) / start again (new text, same wipe deadline)
    Lost --> Normal: stop_lost_mode, or an exit_lost_mode offline code
    Lost --> Wiped: wipe command, or wipe_after_hours passed
    Normal --> [*]
```

## Offline unlock (no network needed)

When a kiosk must be exited or a device released and the phone is offline:

1. On the phone, open the unlock screen (kiosk: seven taps on the left of the top bar; otherwise **Admin unlock…**).
   It shows the device ID and an 8-digit challenge.
2. The user reads both to IT. In the console, on the device's page, choose the action and enter the
   challenge, then **Get code**. The request is audited with your name.
3. The user types the 8-digit code. Exit kiosk lasts the profile's exit time, then the kiosk returns.

In lost mode the unlock screen opens with seven taps on the title, and offers **Leave lost mode**
first; a right code ends lost mode as **Stop lost mode** would.

![Offline unlock screen](images/android-unlock.png)

In landscape the challenge and the code field sit side by side, so the keyboard doesn't cover the
challenge; on a tablet in portrait the screen is a centred column.

![Offline unlock screen on a tablet](images/android-unlock-tablet.png)

**Reset passcode** (when the policy's unlock actions allow it) removes a forgotten passcode; the user
then sets a new one. It uses a reset token the agent keeps on the phone and in the MDM's credential
vault (shown on the device page as **Passcode reset token (Android)**, with its history and **Rotate
now**). It works on fully managed phones once the user has unlocked the phone after the token was set.

Codes work once, for one device, action and challenge; challenges expire after 15 minutes; wrong
codes lock the screen with growing delays; every attempt is reported at the next sync, and the
device's secret is replaced after a code is used.

## Helpdesk details

A policy with **Helpdesk details** (`mdm.helpdesk@1`: name, phone, email, website, opening hours)
shows them in the **Help** card of the MyDM status screen. Tapping the phone number opens the dialler,
the email address the mail app and the website the browser (https addresses only). Fields left empty
are not shown; without the setting the card shows the free-text support contact of **Agent app**
(`mdm.agent_ui@1`). Agents older than this change report the setting `unsupported`, which counts as
compliant.

![The Help card with the helpdesk details](images/android-status-help.png)

## Changing passwords

The MyDM status screen has a **Passwords** card. **Screen lock** opens Android's own screen to
change the PIN, pattern or password (the screen lock never goes to MyDM; your passcode policy still
applies). On a phone where a person signed in with **Sign in with a MyDM account**
(`android.user_signin@1`), **MyDM password** shows their username: they type the current password
and the new one twice, and MyDM checks the current password, the password rules and the lockout on
the server. The new password works wherever they sign in with MyDM. It needs the network; without it
the screen says the server can't be reached and nothing changes.

## Compliance and inventory

Each sync reports every setting's state (compliant, applied, pending, failed, unsupported). The
device page shows the latest report, command history and inventory (hardware, OS, apps, security
posture, network), and the **Audit** page shows every admin and device action in a hash chain.

![Audit log](images/console-audit.png)

### Compliance checks

**Compliance profile (Android)** (`android.compliance_profile@1`) tests a phone against rules no single setting covers, such as an old security patch or an unlocked bootloader, and reports a pass or fail per rule, a score and a state under **Compliance** and on the device page. The [CIS, NIST and PCI DSS templates](CIS-HARDENING.md) for Android carry one, so the quickest start is **Policies**, **Start from a template**. Phones test after every policy change, every 24 hours (**Test every**), and when you press **Check now** on the device page, also without a connection.

A rule tests one fact: `os.sdk`, `os.patch_age_days`, `screen_lock.set`, `screen_lock.sufficient`, `screen_lock.timeout_seconds`, `encryption`, `boot.verified_state`, `boot.bootloader_locked`, `developer.options`, `developer.usb_debugging`, `restriction:<name>` (a field of the restrictions setting, such as `restriction:safeBootDisabled`) or `app:<package>` (installed or not). In the policy editor you turn rules off or expect another value, each with a reason.

- **Audit** only reports. **Enforce** also applies the fix of a failing rule, where the rule names one, and tests again. A setting your policy carries itself always wins over a fix, and everything is undone when you drop the profile or go back to audit.
- **Not supported** is not a failure: a phone without the right security hardware can't tell how it started, and agents before this release don't know the setting.
- **Verified boot** is what the phone says about itself. It finds a phone somebody unlocked and forgot; it is no proof against one that was tampered with to lie.
- **Personal phones** (work profile) never test the bootloader, verified boot or developer options, because those are the owner's own. Screen lock, restrictions and apps are those of the work profile.

## Business hours and update timing

**Update schedule** (`mdm.update_schedule@1`) works on Android too ([design](design/business-hours-and-activity-aware-updates.md)): app updates from the content store wait outside business hours (the MDM's quiet hours) and maintenance windows, while the screen is on and unlocked, during a phone or video call and on battery, up to the deferral limit (72 hours, 24 for security). **Restart when allowed** restarts the phone at a later sync once the schedule allows it. Android installs its own system updates: for those use **System updates** with the window type `WINDOWED` and the same hours.

### Ask before updates and restarts

With **Ask before updates and restarts** (`mdm.install_prompts@1`, contract §56) the phone asks before an update closes an app somebody may be using, and before a restart sent with **Restart when allowed**:

- **While the phone is in use**, a notification says which updates are ready, with **Install now** and **Later**. Tapping it shows the list, the deadline and how often it can still be put off. **Later** offers 1 hour, 4 hours and tomorrow at 08:00.
- **When nobody has used the phone for 10 minutes**, updates install quietly. A restart never does: until somebody unlocks a restarted phone, its alarms and messages don't work.
- **At the deadline** (default 72 hours after the first question) a countdown of 15 minutes warns the person, then it happens. On company-owned phones the countdown opens by itself; in a work profile it is a notification.
- **A restart on a low battery** waits for the charger or for the level you set (default 30%).

| The notification | Tapping it | The countdown at the deadline |
| --- | --- | --- |
| ![The notification with Install now and Later](images/android-install-prompt-notification.png) | ![The list of updates, the deadline and how often it can be put off](images/android-install-prompt.png) | ![The countdown before the updates install](images/android-install-prompt-countdown.png) |

Business hours and maintenance windows come first: nobody is asked during business hours, and the deadline starts with the first question. First installs, apps the person installs from the App store, apps marked **Critical**, **Force now**, and phones in a kiosk or in lost mode never ask. While something waits, the app reports **pending** with the reason, and the device's timeline shows each question and answer. Agents that don't know the setting report it as not supported, which counts as compliant, and install as before.

## Roaming, metered networks and pauses

**Downloads on roaming and metered networks** (`mdm.download_rules@1`, [design](design/roaming-metered-networks-and-user-pause.md), contract §45) keeps phones from spending mobile data on app installs and updates:

- **While roaming** (default **Hold back downloads**): required apps and their updates wait until the phone is back on its home network.
- **On a metered network** (default **Download items up to the size limit**, 50 MB): bigger items, and items whose size isn't known, wait for Wi-Fi or another unmetered network. **Hold back downloads** holds everything back; **Download as usual** turns the limit off.
- **Pause by the user**: with **Allow pausing** on, the status screen shows **Pause downloads** (1 hour, 1 day, 3 days or 7 days, no longer than **Longest pause**) and **Resume downloads**. **Pauses per 30 days** limits how often (0: no limit). The App store offers the same in its top bar menu. In a kiosk the pause is offered only with **Also in kiosk mode** (`in_kiosk`) on, in the store and on the kiosk's Device settings screen alike; **Resume downloads** is always there while a pause runs. The reminder an hour before the end opens, when tapped in a kiosk, only a screen the kiosk's own buttons open (the store when the pause is offered there, else Device settings, else nothing): it stays inside the kiosk, and Back returns to it. A kiosk shows the reminder only when its status bar shows notifications.
- **Critical items go anyway** (on by default): apps with **Critical** set under their package details install while roaming, on a metered network and during a pause.

**Force one version now.** For a fix that can't wait, open the app under **Apps** and use **Force now** on a group (or **Force on every group**). The app's current version then installs while roaming, on a metered network and during a pause; connected phones are told to sync at once. Downloading over a roaming connection can cost money. The force ends by itself when the app moves to its next version; **End** stops it sooner. It works where a policy installs the app, not where the app is only offered in the store. If the group's rules have **Critical items go anyway** turned off, the app still waits and the page says so. An update also still waits for business hours where a policy sets them. On the command line: `mydmctl apps force-install <app id> --group <group id> --reason "…"`, and `--end` to stop it. Each use is in the audit log (`app.force_install`).

Sync, commands, reports, inventory and push messages always go through. Apps the person installs from the app store themselves are not held back. Held apps report **pending** with the reason (`held_roaming`, `held_metered`, `held_user_pause until …`), which keeps compliance in its grace period; the setting itself reports compliant, with how many downloads it holds back. When something waits, the phone schedules a sync for when the network allows it (or the pause ends), after a random delay of up to 30 minutes so a fleet doesn't start at once.

The device page shows a **Downloads** line ("Paused by the user until …", "Held back: roaming", the waiting items), **Only devices with downloads held back or paused** filters the device list (`mydmctl devices list --downloads-held`), and the device's timeline shows each pause starting and ending. On a personal phone with a work profile the server keeps only what waits, never whether the phone is roaming. Phones with an agent that doesn't know the setting keep downloading as before and report it as not supported, which counts as compliant.

The pause on the phone (`DownloadGate`, decisions in `core/DownloadRules`):

```mermaid
stateDiagram-v2
    [*] --> Downloading
    Downloading --> Paused: Pause downloads (allowed, under the monthly limit)
    Paused --> Reminded: an hour before the end (notification, once per pause)
    Paused --> Downloading: Resume downloads (event ended, who user)
    Reminded --> Downloading: Resume downloads (event ended, who user)
    Reminded --> Downloading: end time reached (event ended, who expired)
    Paused --> Downloading: end time reached (event ended, who expired)
```

An hour before the pause ends the phone shows **Downloads resume soon** with the end time (later when the phone was off or asleep then, never after the end); tapping it opens the status screen, where **Resume downloads** is. It comes once per pause (`DownloadRules.reminderAt`, `reminderDue`, `reminded` in `core/DownloadRules`; shown by `DownloadGate.remindIfDue` from an alarm, every sync round and after a restart, by the agent's time), never for a 1-hour pause (the person chose it a moment ago) nor once a policy without **Downloads on roaming and metered networks** lets everything download, and disappears when the person resumes or the pause ends. A clock moved back doesn't extend a pause (the phone keeps the latest time it saw); a clock moved forward ends it early. Not built yet: holding back branding images over the metered limit.

## Not available yet

Pausing compliance while a work profile is turned off, Wi-Fi for work apps only, sign-in with
single sign-on during work profile setup, offline
streets on the location map, and AMAPI mode (with silent
installs from managed Google Play and searching Google Play in the console). The plan is in
[`PLAN.md`](../PLAN.md), phases 4 and 13.
