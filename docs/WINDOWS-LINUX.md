# Windows and Linux devices

**Status: the one-line install works end to end on Linux and Windows.** Tested on Ubuntu 24.04,
Rocky 9 and Windows 11 25H2: the script's and the package's SHA-256 are checked (and on Windows the
MSI's Authenticode signature), the service starts, the device enrolls with a certificate, policies
apply (password and lockout rules, screen lock, registry values on Windows; kernel parameters on
Linux), hand changes are put back, and enforcement continues offline.

## Enrolling (one-line install)

To install the OS and the agent together on an empty or broken machine, start it from the network
instead: [Installing and recovering PCs from the network](NETBOOT.md).

In the console open **Enrollment → Windows and Linux: one-line install** and click
**Generate commands**. You get a PowerShell command for Windows and a bash command for Linux, with
the token masked unless you tick **show token**.

![One-line install commands](images/web-enroll-oneliner.png)

Run the matching command as administrator (Windows) or root (Linux). What it does:

1. Downloads the bootstrap script from `/mdm/install.ps1` or `/mdm/install.sh` on your server and
   **checks its SHA-256** before running it (the hash is written into the command), so a changed
   script never runs.
2. The script detects the OS, distribution and architecture, downloads the matching agent package
   (MSI, .deb, .rpm or a static binary), **checks the package's SHA-256** against the list the
   server wrote into the script (and, on Windows, its Authenticode signature), installs it and
   enrolls with the token.

Upload the agent packages first, under **Apps → Agent releases → Windows and Linux agent package**.
Uploading a new package changes the scripts, so install commands copied before stop working with a
hash mismatch; generate new ones.
3. The token is passed only as an argument, never in a URL, and only sent over TLS pinned to your
   root CA (`--ca-sha256`).

Logs: `%ProgramData%\MyDM\enroll.log` on Windows, `/var/log/mydm/enroll.log` on Linux.


## What users see: the MyDM tray icon

After the install, every user who signs in gets the MyDM icon in the notification area (Windows)
or the system tray (Linux desktops: KDE Plasma, Xfce, Cinnamon, MATE, Budgie, and GNOME with the
AppIndicator extension, which Ubuntu ships). Its colour shows the state at a glance: green with a
check when the device meets your policy, amber with "!" when a setting needs attention, blue while
it syncs, grey when the device isn't enrolled or the agent isn't running.

Clicking it opens a menu with the status, the last sync, a **Settings** list with each setting's
state, **Sync now** and **Device status…** (device ID, policy revision, agent version, and the
details of any setting that needs attention, to read out to the help desk). Users get a
notification when a sync they asked for finishes and when the device stops meeting policy.

![The MyDM tray menu on Windows 11](images/windows-tray-menu.png)

![Device status on Windows 11](images/windows-tray-details.png)

### Helpdesk details

Add the **Helpdesk details** setting (`mdm.helpdesk@1`) to show users how to reach you: a name,
phone number, email address, website (https only) and opening hours. Each one is off until you
fill it in. They appear under the helpdesk's name in the tray menu and in Device status; choosing
the email address or the website opens the mail app or the browser. Agents older than 0.3.2 report
the setting as unsupported and stay compliant, and keep showing `support_contact` from
`mdm.agent_ui@1`.

### Desktops

The tray menu is the same on every desktop: Windows, KDE Plasma, GNOME, Xfce and the others with a
tray area. On GNOME the icon needs the AppIndicator extension (Ubuntu turns it on; the .rpm installs
it where GNOME is installed, and the .deb suggests it). Without it the tray says once how to turn it
on, and **MyDM** in the applications menu (Start menu on Windows) opens Device status on every
desktop. Device status is a dialog with **Sync now** (kdialog on KDE, zenity on GNOME and others).

![The MyDM tray menu on KDE Plasma, with helpdesk details](images/kde-tray-menu.png)

![Device status on KDE Plasma](images/kde-tray-details.png)

![The MyDM tray menu in the GNOME top bar (AppIndicator extension)](images/gnome-tray-menu.png)

![Device status on GNOME](images/gnome-tray-details.png)

### App store

The tray menu has one entry for the store: **Open App Store** (also **MyDM App Store** in the Start
menu). It opens a full-screen store with every app you offer, installed or not, so the menu stays
short however many apps you offer. Apps reach the store through the **App store app** setting
(`desktop.store_app@1`). The quickest way to that setting is a tracked app from a feed: see
[From a feed to the app store, step by step](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step).

- **Search** finds any word of an app's name, publisher, description or category.
- **All, Installed, Available, Updates** narrow the list, each with how many apps it holds.
- **Categories** come from the setting's `category` (Office, Development, Utilities…). The store
  shows them only when apps have one.
- The store shows one page at a time (48 apps) and the agent does the searching, so it stays quick
  with thousands of apps and works without a network connection.
- Icons and descriptions come from the app catalogue: an app tracked from a feed brings its own,
  and the server adds them when you publish the policy.

Nothing is downloaded or installed until a user picks **Install**. Then the agent downloads the
package from the MDM, checks its hash and installs it silently, without admin rights for the user.
A progress bar shows in the store and in the desktop's notifications (see "Install progress"
below). An installed app shows **Installed** with its version; when you offer a newer version it
shows **Update**. If an install fails, the app says why and offers **Try again**. Apps built for
another processor are never listed. Apps you want on every device belong in an **Application**
setting instead. `show_app_store: false` in `mdm.agent_ui@1` hides the store and its menu entry.

![The App Store on Windows 11 (WinUI 3) with five approved apps in five categories](images/windows-store.png)

![Team Notes installed from the store; the Installed filter](images/windows-store-installed.png)

**Which store opens.** On Windows 10 1809 and later the store is a WinUI 3 app installed with the
agent (`store\MyDM.Store.exe`). On Linux, and on older Windows or when the MSI was built without
it, the tray serves the same store as a web page on a local address and opens it as an app window
of Microsoft Edge or Chromium, or in the default browser. Only the browser the tray opened can use
that page: each opening carries a one-time address, and the page can only ask the agent for what
the store shows.

![The web store in an Edge app window on Windows 11, with Team Notes installed](images/windows-web-store.png)

![The same web store served by the tray on Ubuntu 24.04 (an update for Team Notes offered)](images/linux-web-store.png)

#### Unapproved apps

By default the store lists only the apps you approved and offered. Turn on **Let people list
unapproved apps** (`store_show_unapproved` in **Agent app on the device**, `mdm.agent_ui@1`) and the
store gets a **Show unapproved apps** switch. It searches the packages your feeds hold (Chocolatey
and winget for Windows, apt and rpm repositories for Linux, F-Droid for Android), for the device's platform only and
never anything on the blocklist. People can't install these; they pick **Request**, say why, and
the request waits under **App store requests** on the console's **App updates** page.
**Approve** tracks the package, so its newest version goes through the usual quarantine and
approval before you offer it with **Add to a policy**; **Deny** sends a note the store shows. Every
open request for the same app is decided at once. Listing unapproved apps needs the connection to
the server; agents older than this store ignore the setting.

![Unapproved apps from the Chocolatey feed, one requested](images/windows-store-unapproved.png)

![App store requests in the console](images/web-store-requests.png)

#### Install progress

While an app installs, the user sees how far it got in the desktop's own notifications: what is
happening (waiting, downloading with sizes such as "30.4 MB of 48.6 MB", checking the download,
running the installer) and a progress bar, updated about once a second without a sound after the
first alert. The store shows the same progress bar on the app. When the install ends the progress goes away and
a notice says the app is ready (or why it didn't install). An older agent that doesn't report
progress yet is still shown as installing, with a moving bar and no percent.

| Desktop | How progress shows |
| --- | --- |
| Windows 10 and 11 | A notification with Windows' own progress bar, updated in place |
| KDE Plasma | A job in Plasma's progress view in the system tray, with details under the arrow |
| GNOME | A notification updated in place, with the percent in the text (GNOME draws no bar in notifications) |
| Xfce and others | A notification updated in place; servers that draw a bar from the `value` hint (dunst, Mako) show one |

![Windows 11: the install as a notification with Windows' progress bar](images/windows-install-progress.png)

![Windows 11: the same notification in the notification centre, updated in place](images/windows-install-progress-center.png)

![GNOME: the install starts with a banner](images/gnome-install-progress.png)

![GNOME: the notification list while the app downloads](images/gnome-install-progress-list.png)

![GNOME: the app is installed](images/gnome-install-done.png)

![KDE Plasma: the install as a job with a progress bar](images/kde-install-progress.png)

![KDE Plasma: job details with the download size](images/kde-install-progress-details.png)

![KDE Plasma: the job finished and the app is installed](images/kde-install-done.png)

![Xfce: the progress notification](images/xfce-install-progress.png)

![The notification when an app from the store is installed (Xfce)](images/linux-tray-installed.png)

The tray runs as the user and needs no admin rights; it only reads the agent's status over a local
socket and can ask for a sync or for an app you offer (the store too), never change a setting or see a password. Control it with the
`mdm.agent_ui@1` setting: `show_sync_button` hides **Sync now**, `show_settings: off` hides the
settings list, and `support_contact` adds your help desk's phone number or address to the menu.
On a server without a desktop, `mydm-tray --print` (or `mydm-agent status`) shows the same in a
terminal.

### Temporary admin rights

When a policy has the **Temporary admin rights** setting (`desktop.temporary_admin@1`), the tray
menu offers **Request admin rights…**: pick how long and say why. Your IT department approves or
declines it in the console, and you get a notification either way. Accounts and groups your IT
department listed for automatic approval get the rights at once, even offline. A request nobody
answers closes after the time your IT department set (a day unless they changed it); the menu shows
until when it waits. While the rights last
the menu shows until when, with **Give admin rights back now**.

- **Windows:** your account joins the local Administrators group. Choose **Run as administrator**
  and enter your own password in the prompt, or sign out and in again.
- **Linux:** sudo works at once (the agent adds a sudo rule for your account). On desktops without
  zenity or kdialog, ask in a terminal. On Linux the menu lists the
  durations to pick from, then asks why.

![Request admin rights in the GNOME tray menu: pick how long](images/gnome-tray-admin-request.png)

![The KDE Plasma tray menu while admin rights last](images/kde-tray-admin-granted.png)

**Waiting for an answer:** after you ask, MyDM waits up to a minute for your IT department. If
nobody answers in that time your request stays queued, and you get the rights by themselves (with a
notification) as soon as it is approved.

**Windows: Run as administrator (ask IT).** Right-click a program or installer and choose **Run as
administrator (ask IT)**. If you have admin rights already, Windows' own prompt opens it. Otherwise
MyDM asks how long and why, waits up to a minute, and opens it with Windows' prompt if IT approves;
if not, it opens by itself once your request is approved.

**Windows: Ask IT in the administrator prompt.** If your IT department turned it on, the Windows
prompt that asks for an administrator's password shows **Ask IT for admin rights** first. Say why
you need the rights, pick how long, and press Enter. If IT approves within a minute (or your
account is on the automatic list) the prompt closes and MyDM starts the program for you with admin
rights; you type no password. If nobody answers in that time the prompt closes and your request
stays queued: MyDM starts the program as soon as it is approved. While your rights last, the tile
starts any further program at once. To use an administrator's password instead, pick that account
in the prompt.

![The Windows administrator prompt with the Ask IT tile](images/windows-uac-ask-it.png)

![While the rights last, the tile starts the program at once](images/windows-uac-ask-it-granted.png)

**Linux: sudo on demand.** `mydm-agent admin sudo -- apt install htop` runs the command with sudo
straight away when you have the rights. Otherwise it asks, waits up to a minute, and runs it if IT
approves. If not, the command is queued with your request: IT sees it, and once approved it runs
once as root (its output is kept in `/var/log/mydm/` and shown to IT). Only programs that are part of
the system (owned by root) can be queued this way. If your IT department turned on **plain sudo
asks for rights**, typing `sudo <command>` does the same by itself; `sudo -i` and other options,
and scripts that call `/usr/bin/sudo` directly, behave as usual.

In a terminal: `mydm-agent admin status`, `mydm-agent admin request --minutes 30 --reason "install
the printer driver"`, `mydm-agent admin end`. Administrators see every request on the device with
`mydm-agent admin list`. The rights end by themselves when the time is up; programs you started as
administrator keep running until you close them.

## Signing in with a MyDM account

A device can be handed out without an account on it. The person who gets it signs in on the
sign-in screen with their **MyDM username and password**; the device checks them with MyDM,
**sets itself up completely** (every app installed, every setting applied), creates a local account
for them with the same password, and signs them in. The device is then assigned to that person
under **Device users**.

The MyDM sign-in is offered **only until the first account has been made** on the device. After
that the device shows its normal sign-in screen and the person signs in to their own account, also
with the server out of reach.

### Setting it up

1. On **Device users**, create the person (or import a CSV) and, under **Device sign-in password**,
   choose **Generate password** (shown once) or type one. With **Must change at first sign-in**
   (the default) it is a one-time password: the person picks their own at the first sign-in.

   ![The device user's sign-in password](images/signin-console-user.png)

2. Add **Sign in with a MyDM account** (`desktop.user_signin@1`) to the device group's policy:
   who may sign in (the assigned person, or anyone for shared PCs), standard or administrator
   account, and an optional prefix for the account name. On Android the setting is
   `android.user_signin@1`.

### What the person sees (Windows)

The sign-in screen shows a **Sign in with your work account** tile. Enter moves from the username to
the password.

![The work-account tile on the Windows sign-in screen](images/signin-win-tile.png)

![Username and one-time password typed](images/signin-win-typed.png)

A one-time password asks for a new password, twice:

![Choosing a new password](images/signin-win-must-change.png)

The PC then installs its apps and applies its settings (this can take several minutes the first
time), creates the account and signs in:

![Windows signs the new account in](images/signin-win-welcome.png)

From then on the tile is gone and the person's own account is on the sign-in screen:

![After the first account: Windows' own sign-in](images/signin-win-after.png)

If the MyDM server can't be reached, the tile says so; the first sign-in needs the network:

![The server out of reach](images/signin-win-offline.png)

Wrong passwords lock the person out for a while (on every device), and a device that tries many
names is slowed down; both limits are under **Settings → Device user sign-in**. Passwords are never
logged or kept by MyDM except as a one-way hash; the local account's password is the person's own.

### Linux

The same sign-in works on the Linux sign-in screen (GDM, LightDM, SDDM) and on the text console:
the setting adds the MyDM PAM module to those sign-ins only (never to SSH). Usernames of accounts
that were on the device already are left to the normal sign-in, and their passwords are never sent
to MyDM.

![Signing in at the Ubuntu console with a one-time password](images/signin-linux-console.png)

### Android

With `android.user_signin@1`, a newly enrolled phone or tablet shows only the sign-in screen
(lock task: no launcher, notifications or Settings) until the person signs in. It sets itself up
before letting them in, and the phone is then assigned to them.

![The Android sign-in screen](images/signin-android-screen.png)

![Choosing a new password on Android](images/signin-android-new-password.png)

## Kiosks

`windows.kiosk@1` and `linux.kiosk@1` lock a PC to one app or a few, set in the policy with the
package to install first (`android.kiosk@1` does the same on Android). The device switches to kiosk
mode only once every app is installed. Ready-made policies are under **Policies → Start from a
template**: *Hardened kiosk with sign-in* and *Unattended kiosk with automatic sign-in* for Windows
and Linux, and *Hardened kiosk* for Android.

- **Windows** uses Assigned Access: no desktop, Explorer, Task Manager, Run box, command prompt or
  Settings. With automatic sign-in, Windows creates and signs in its own kiosk account, so there is
  no password for anyone to know.
- **Linux** runs the app alone in a full-screen `cage` session; text consoles, USB storage and SysRq
  are off.
- **Leaving the kiosk without a network:** on Windows, the **Admin unlock** tile on the sign-in
  screen (sign out of the kiosk with Ctrl+Alt+Del); on Linux, Ctrl+Alt+F6. Both show the device ID
  and a challenge; read them to IT, who make an **Exit kiosk** code under the device's **Offline
  unlock**. The kiosk pauses for the policy's time (30 minutes by default) and comes back by itself.
- **Leaving it remotely:** **Pause kiosk** on the device page (minutes; 0 ends a pause).

The full guide, with every field, the setup steps and troubleshooting, is [Kiosks](KIOSK.md).

![A Windows kiosk: Edge full screen, signed in by Windows' own kiosk account](images/kiosk-windows-edge.png)

![The Linux kiosk's offline unlock console on Ctrl+Alt+F6](images/kiosk-linux-unlock.png)

## Branding images

`desktop.branding@1` puts your organization's images on Windows and Linux PCs. Every part is
optional; leave one out and the PC keeps its own. Make the images in the console (see the web admin
guide, "Branding images") or upload your own.

| Part | Windows | Linux |
| --- | --- | --- |
| Desktop wallpaper | Desktop Wallpaper policy for every user (all editions), at the next sign-in or policy refresh | GNOME, Cinnamon and MATE (dconf) |
| Lock screen | Each user's lock screen, set by the MyDM tray at sign-in on every edition. Enterprise and Education also show it before anyone signs in after a restart (device policy) | GNOME, Cinnamon and MATE lock screen, LightDM greeter, KDE lock screen. Recent GNOME blurs the wallpaper instead |
| Screensaver | The MyDM screensaver shows the image full screen after the idle time, optionally asking for the password | Not available: use the lock screen and `desktop.screen_lock@1` |
| Boot logo | Not possible: Windows shows the PC firmware's logo (reported as a note) | Plymouth splash with the logo, a background colour and the disk password prompt; the initramfs is rebuilt |
| About this PC | Logo, organization and support details under Settings → System → About | Not available |

**Users can't change them** (on by default) locks the wallpaper page, and on Enterprise and Education
the lock screen page; on Pro the tray puts the lock screen picture back within two minutes if a user
changes it. The images
are kept in `C:\Windows\Web\MyDM` or `/usr/share/mydm/branding`. Removing the setting puts back
the previous wallpaper policy, lock screen, screensaver, boot theme and OEM details.

The Linux boot logo needs Plymouth's graphical pieces (`plymouth-themes`, which desktop installs
have); where they are missing the agent leaves the boot screen alone and says so, and if the
initramfs ever fails to build with the logo it puts the previous theme back. The logo shows only
where the kernel command line has `splash` and no serial console (desktop installs; cloud images
send the console to `ttyS0`, which makes Plymouth show text);
servers and cloud images boot in text mode and the agent says so in the setting's state. It never
edits the boot loader.

![Windows desktop with a generated wallpaper](images/win-branding-desktop.png)
![Windows lock screen](images/win-branding-lockscreen.png)
![Linux boot logo with the disk password prompt](images/linux-branding-plymouth.png)

## Managing

Add these settings to a policy (Policies page) and assign it to the device's group:

| Setting | Windows | Linux |
| --- | --- | --- |
| `desktop.password@1` | Length, complexity, history, age, lockout (local security policy) | Same, through pwquality, pwhistory, faillock and login.defs; shown as failed if the PAM module isn't enabled |
| `desktop.screen_lock@1` | Lock after idle seconds | GNOME lock after idle seconds, locked for users |
| `linux.sysctl@1` | - | Kernel parameters, put back if changed by hand |
| `windows.group_policy@1` | Local group policy (Administrative Template values) for the computer or all users, no domain needed; shows in gpedit.msc and gpresult | - |
| `windows.admin_templates@1` | Any Administrative Template policy by name (Windows, Edge, Office, Chrome or any ADMX you import under Admin Templates), Enabled or Disabled with its options, for the computer or every user; written into local group policy like `windows.group_policy@1` | - |
| `windows.security_policy@1` | Security Settings: password and lockout policy, Administrator and Guest accounts, user rights, advanced audit policy, registry security options | - |
| `windows.updates@1` | Offline scan against Microsoft's update catalog (wsusscn2.cab from the content store): reports missing (security) updates without contacting Microsoft, and installs approved ones through Windows Update itself (they show in Windows Update history); the client that installed them is recorded as "MyDM agent", and they install with the PC cut off from the internet, since the files come from the MDM. Approved updates install after a deferral (**Defer installs**, 3 days by default, or per update) | - |
| `windows.update_source@1` | Points Windows Update at MyDM's built-in WSUS endpoint: Windows Update then installs only the updates approved in **Windows updates**, downloading them from MyDM, and optionally never contacts Microsoft. The previous Windows Update settings come back when the setting is dropped | - |
| `windows.driver_updates@1` | Driver updates approved on the **Driver updates** page, installed from MyDM only where the PC has hardware the driver fits and an older driver; rolled back from the same page. Drivers you **Offer** instead show in the tray's **App store** on those PCs, as an update of the driver in use, and install when the user picks them. Kept by the server in a policy per group (`Drivers: <group>`): you don't add it yourself. Windows Update stops installing drivers on its own | - |
| `windows.remove_apps@1` | Removes preinstalled or unwanted apps: Store apps for every user and for new users, and desktop programs (OneDrive, Microsoft 365 / Office) through their silent uninstallers; removes them again if they come back | Removed apps are not reinstalled |
| `windows.pinned_apps@1` | Sets the apps pinned to the taskbar for every user at their next sign-in, so removed apps don't stay pinned (Windows unpins removed apps from Start by itself), and with **Unpin everything from Start** empties Start once for every existing user and for new users, including the LinkedIn, WhatsApp and Get Started placeholders; users can still pin and unpin afterwards | - |
| `windows.registry@1` | Any HKLM value; restored when dropped | - |
| `mdm.agent_config@1` | How often the agent syncs | Same |
| `desktop.credential_rotation@1` | Rotating password for the built-in Administrator or a named local admin | Same for root or a named sudo account |
| `windows.bitlocker@1` | BitLocker recovery keys stored in the vault and replaced after use | - |
| `mdm.disk_encryption@1` | BitLocker turned on, TPM or TPM + startup PIN | LUKS2 root: recovery key escrowed, TPM or TPM + PIN enrolled |
| `desktop.temporary_admin@1` | Users ask for local admin rights for a while; approved in the console or automatically for listed accounts and groups; removed when the time is up | Same, as a sudo rule |
| `desktop.firewall@1` | Windows Defender Firewall on, incoming connections blocked by default, allow and block rules | Same, in an nftables table of its own |
| `desktop.ca_certificates@1` | Company CA certificates in the machine's trusted root or intermediate store | Same, in the system trust store |
| `desktop.network@1` | Wi-Fi profile for all users (open, WPA2, WPA3 personal); enterprise and wired 802.1X planned | Wi-Fi (open, WPA2/WPA3 personal and enterprise) and wired 802.1X (PEAP, EAP-TTLS) as NetworkManager connections |
| `desktop.time@1` | Time servers (Windows Time service) and time zone | Time servers (chrony or systemd-timesyncd) and time zone |
| `desktop.applications@1` | Install, update or remove an application from an MSI or a silent EXE | Same from a .deb or .rpm |

**Local admin passwords (credential vault).** With `desktop.credential_rotation@1` in a policy, the
agent gives the account a new random password (24 characters by default), stores it encrypted in
the vault first and only then changes the account. It rotates again every 30 days, a few hours
after someone views it, when you click **Rotate now**, when someone changes it on the device by hand, and whenever the device turns out to have
been restored from a VM snapshot or backup. On the device page, **Local admin passwords** shows
each account; **Show password** asks for a reason and a fresh code from your authenticator app (or
your security key), and every view is in the audit log. The history keeps every version, so a
machine restored to an earlier state can still be signed in to: the page says "Restored from an
earlier state" and **Show password** offers the version that machine has. To keep a password for a job, choose **check out for** 1 to 24 hours under **Show password**: the
device keeps it until you click **Check in** or the time is up, then gets a new one. Viewing needs the helpdesk role or
higher and a fresh second factor: a code from your authenticator app or your security key for a local
console account, or, if you signed in with single sign-on, a new sign-in at your identity provider
(it opens in a small window; then click **I've confirmed it: show password**). API tokens and the
bootstrap token can't view passwords. If the server runs with `MDM_VAULT_APPROVAL=required`, **Show password** first
asks a second admin: click **Ask a second admin to approve**; the request appears on the same device
page for other admins, who approve it with their own authenticator code; then **Show password**
works once within an hour.

**BitLocker recovery keys.** With `windows.bitlocker@1` (*BitLocker recovery keys* in the policy
editor) in a policy, the agent stores the recovery key of every BitLocker-encrypted drive in the
vault: the key a drive already has, as it is, or a new one if it has none (or if you choose
**Replace the existing key the first time**). The setting does not turn BitLocker on. When a PC
stops at the blue BitLocker recovery screen, type the **key ID** it shows (the first 8 characters
are enough) into **Find a BitLocker recovery key** on the Devices page, open the device, and click
**Show recovery key** under **BitLocker recovery keys**: like a password, it needs a reason and a
fresh second factor and is audited (and, with `MDM_VAULT_APPROVAL=required`, a second admin's
approval). An hour after a view (by default) the PC gets a new key, so each key you read out works
once; **Rotate now** does it at once. New keys are always stored in the vault before Windows uses
them, and recovery keys added on the PC outside the MDM are removed unless you turn off
**Remove recovery keys the MDM doesn't hold**; TPM and PIN unlock are never changed. A PC restored
from a VM snapshot is spotted like for passwords, and **Show recovery key** then offers the key that
snapshot has.

![BitLocker recovery keys on a Windows device page](images/web-bitlocker-device.png)

**Disk encryption and the startup PIN.** With `mdm.disk_encryption@1` (*Disk encryption and startup
PIN* in the policy editor), Windows PCs turn BitLocker on by themselves: the agent first stores a
recovery key in the vault and puts it on the drive, then adds the TPM unlock and starts encrypting
in the background (used space only by default, XTS-AES 256). A PC without a ready TPM is reported
not compliant and is never encrypted with a password instead (turn off **Require a TPM** to leave
such PCs alone). With **Startup unlock: TPM and a PIN**, users get a notification and a **Set
startup PIN…** entry in the MyDM tray menu; they choose a PIN of the length you set and type it
every time the PC starts. The PIN never leaves the PC. A user who forgets it starts the PC with
the recovery key, which you read out on the device page and which is then replaced. Dropping the
setting puts the BitLocker policy values back; encryption stays on. On Linux the system drive must
already be LUKS2-encrypted (the agent never encrypts a running system). On distributions with
`systemd-cryptenroll` and dracut (Fedora, RHEL, Rocky, AlmaLinux) the tray asks the user once for
the drive's passphrase (and the new PIN); the agent then stores a recovery key in the vault, adds
it to the drive and enrolls the TPM, so the next start asks only for the PIN (or nothing). The
user's own passphrase keeps working. When you view the recovery key, the tray asks for the
passphrase once more so the agent can replace it. Ubuntu's initramfs-tools can't unlock with the
TPM and is reported not compliant with the reason. On Android it checks that storage is encrypted and a
screen lock is set.

![The BitLocker startup PIN prompt on a Windows 11 lab VM](images/win-bitlocker-preboot-pin.png)

**Applications.** Upload the package (MSI, EXE, .deb or .rpm) under Apps, **Desktop applications**: the
console shows a ready `desktop.applications@1` value with the hash, the MSI product code or package name and
the version read from the package. Add it to a policy, one setting per application: the product code or the
package name tells the agent whether it is installed, and a version makes devices with another version
update. **Install for all users** (the default) installs an MSI per machine (`ALLUSERS=1`), also one built
per user, and adds `/ALLUSERS` for Inno Setup EXEs; the agent runs as the system account, so a per-user
install would land in that account's profile. **Remove desktop shortcuts** deletes the shortcuts an install
or update adds to the shared desktop (ones already there stay). EXEs from NSIS, Inno Setup and WiX bundles
are recognised on upload: their silent switches are filled in and the app is found by the start of its
installed name (`display_name_match: prefix`), as installers add the version or architecture to it
("Notepad++ (64-bit x64)", "WinMerge 2.16.60.2 x64"). The agent downloads the package once, checks the hash, keeps a copy so it can reinstall it with the
server unreachable, and installs it silently. If someone uninstalls it, the next sync puts it back. With
**Uninstall when this setting is removed**, dropping the setting (or unenrolling) removes what the agent
installed. A .deb or .rpm gets its dependencies from the device's own repositories: the agent
installs a .deb with `apt-get` and an .rpm with `dnf`, `yum` (RHEL and CentOS 7, Amazon Linux 2)
or `zypper` (openSUSE, SLES), and falls back to `dpkg` or `rpm` only where there is no package
manager.

Remote actions on the device page: sync, message (`wall` on Linux, a pop-up on Windows), lock,
restart (after one minute), unlock account (clears a lockout after too many failed sign-ins) and
unenroll. Wipe isn't available on desktops.
`mydm-agent status` and `mydm-agent sync` on the device show what the agent holds and did.

**Unenroll** opens a panel with two choices. By default it undoes every setting, putting back the
values the PC had before, and then uninstalls the agent. **Keep the security hardening** is for a
machine set up through the MDM that will then run offline. Password and lockout rules, screen lock,
firewall, registry, group policy, security policy, kernel parameters and compliance fixes stay. The
MDM's update server, certificates, Wi-Fi profiles and admin rights grants are still removed. Untick
**Also remove the agent** to leave it installed. The values from before the MDM's changes are kept in
`kept-settings.json` in the agent's folder. While the agent is installed, `mydm-agent
restore-settings` (as administrator or root, no network needed) puts them back. `--list` shows what
it would undo. Nothing corrects changes after unenrollment. The vault-managed admin password and the
BitLocker recovery keys stay as they are, so view them in the console first. Agents older than this
feature don't offer the option.

Still planned for phase 5 and later, with the same policies, groups, signed commands, offline unlock
and console pages as Android:

- Windows: ADMX template sync and a console policy editor, per-user local policies, BitLocker escrow, USB
  control, updates from the WSUS catalog through the built-in WSUS
  endpoint (phase 14) or the agent.
- Linux: files, sysctl, systemd, packages from a local mirror, eBPF-based app and USB control (phase
  6).
- User apps: WinUI 3 on Windows, GTK and Qt on Linux.

Enrolled Windows and Linux devices show up in **Devices** with their inventory (hardware, OS,
installed packages or programs, network) and a per-setting compliance report.

## Upgrading from v26.12.2 or older: agent renamed to mydm-agent

Since the release after v26.12.2 ([Upgrading](UPGRADING.md)) the agent's packages and files carry the product name: `mydm-agent`
instead of `mdm-agent`. Nothing changes in how devices are enrolled or managed, and agents move over
by themselves; this section says what changes and what (little) an admin may want to do.

### What changes

| | Up to v26.12.2 | From the next release |
| --- | --- | --- |
| Windows files (`C:\Program Files\MyDM`) | `mdm-agent.exe`, `mdm-tray.exe`, `mdm-credprov.dll` | `mydm-agent.exe`, `mydm-tray.exe`, `mydm-credprov.dll` |
| Windows service | `MyDMAgent` | `MyDMAgent` (unchanged) |
| Windows MSI file | `mdm-agent-<version>-<arch>.msi` | `mydm-agent-<version>-<arch>.msi` (same product, same UpgradeCode) |
| Linux packages | `mdm-agent`, `mdm-agent-desktop` | `mydm-agent`, `mydm-agent-desktop` |
| Linux files | `/usr/bin/mdm-agent`, `/usr/bin/mdm-tray` | `/usr/bin/mydm-agent` (`/usr/bin/mdm-agent` stays as a link), `/usr/bin/mydm-tray` |
| Linux service | `mdm-agent.service` | `mydm-agent.service` |
| Linux release files | `mdm-agent_<v>_<arch>.deb`, `mdm-agent-<v>-1.<arch>.rpm`, `mdm-agent-<v>-<arch>` | the same with `mydm-agent` |
| Yocto recipe | `mdm-agent`, `mdm-agent-enroll` | `mydm-agent`, `mydm-agent-enroll` (they provide and replace the old names) |
| Android APK file | `app-offline-debug.apk` | `mydm-agent-offline-debug.apk` (same app, `net.yplo.mydm.agent`) |
| State and logs | `C:\ProgramData\MDM`, `/var/lib/mdm`, `/var/log/mdm` | `C:\ProgramData\MyDM`, `/var/lib/mydm`, `/var/log/mydm` (the old names stay as links) |
| Install log | `%ProgramData%\MDM\enroll.log`, `/var/log/mdm/enroll.log` | `%ProgramData%\MyDM\enroll.log`, `/var/log/mydm/enroll.log` |
| Admin command line | `mdmctl`, `mdmctl.json`, `MDMCTL_*` | `mydmctl`, `mydmctl.json`, `MYDMCTL_*` ([details](ADMIN-CLI.md#upgrading-from-mdmctl)) |
| Yocto provisioning | `mdm-provision`, `/usr/lib/mdm/built-in` | `mydm-provision`, `/usr/lib/mydm/built-in` |

Not renamed: enrollment, certificates, policies, the local socket (`/run/mdm`) and everything on
the server. A device keeps its identity, its held policy and its vault history through the
upgrade.

**State folder move.** When the new agent's service starts, it moves the state folder (and on Linux
the log folder) to the new name and leaves a link under the old one (a junction on Windows), so an
older agent restored by a rollback, your scripts and paths saved in settings keep working. If
Windows refuses the move because a file in the folder is open, the agent keeps using the old folder
and tries again at its next start. Lab copies run with `--dir` and static Linux installs still named
`mdm-agent` keep their folders.

### How existing agents move over

- **Self-update (the usual way).** Approve the new release on the console's **Updates** page as
  for any release. The device's current agent downloads and installs it:
  - Windows: `msiexec` upgrades the MSI in place (the old files go, the new ones come, the
    `MyDMAgent` service keeps its name). The Ask IT and sign-in tiles point at the new DLL from
    the agent's next round.
  - Debian and Ubuntu: `dpkg` installs `mydm-agent` (and `mydm-agent-desktop` where the desktop
    add-on was installed), which removes `mdm-agent` and `mdm-agent-desktop`.
  - RHEL family, Fedora and SUSE: `rpm` installs `mydm-agent`, which obsoletes `mdm-agent`.
  - The old `mdm-agent.service` is stopped and removed, `mydm-agent.service` started; the agent is
    never running twice.
  - If the new agent can't complete a sync within 10 minutes, the old agent's rollback still works:
    the older version takes over the service again and reports the update as rolled back. On Linux
    that older agent no longer finds its package under its old name, so it can't update itself any
    more: after fixing the release, run the one-line install again on those devices (the
    console lists them with the update as failed).
- **Static Linux installs** (distributions without .deb or .rpm) keep the file
  `/usr/local/bin/mdm-agent` and `mdm-agent.service` after a self-update; the agent works the same.
  Running the one-line install again (it repairs in place) moves them to the new names.
- **Reinstall or repair** with the one-line command works with old and new packages alike: the
  install scripts look for `mydm-agent` first and `mdm-agent` second, so a server that still offers
  v26.12.2 packages can enroll devices with them.
- **Agent releases you upload by hand** (Apps, Agent releases) may use either name; the server
  accepts `mydm-agent`/`mydm-agent-desktop` and `mdm-agent`/`mdm-agent-desktop` packages, and
  `mydmctl keytool index-make` recognises both file names.
- **Android** is not affected on devices: only the APK's file name changes.
- **Yocto images** pick the new recipe up at their next build: change `IMAGE_INSTALL` to
  ` mydm-agent` (the old name still works through `RPROVIDES`), and point `MDM_AGENT_FILE` at
  `mydm-agent-<version>-<arch>` (or keep it at an older `mdm-agent-…` file). Devices get it with the
  next image update.

### Manual steps to check

- Scripts, monitoring checks and runbooks that name the files or the service: change `mdm-agent`
  to `mydm-agent` (Linux keeps `/usr/bin/mdm-agent` as a link, so commands still work; the service
  is now `systemctl status mydm-agent`). On Windows, `C:\Program Files\MyDM\mdm-agent.exe` is gone:
  use `mydm-agent.exe`.
- Allow lists outside MyDM (endpoint protection exclusions, AppLocker or WDAC rules you manage
  yourself) that name `mdm-agent.exe`, `mdm-tray.exe` or `mdm-credprov.dll` by file name: add the
  new names before you roll the release out. MyDM's own app control already allows both.
- Configuration management that installs the package by name (Ansible, Puppet, Salt): install
  `mydm-agent` (it replaces `mdm-agent`, so removing the old one first is not needed).
