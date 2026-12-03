# App store management

MyDM gives every managed device a company app store: you choose which apps are offered, and the
people using the device install them when they need them, without admin rights. This guide shows
where apps come from (Chocolatey, NuGet and winget for Windows, apt, yum/dnf (rpm) and Alpine
(apk) repositories for Linux, F-Droid and Google Play for Android), how to search for them and add them,
and what users see on each platform while an app installs.

## Contents

- [How an app reaches the store](#how-an-app-reaches-the-store)
- [Adding feeds](#adding-feeds)
- [Finding apps](#finding-apps)
  - [Type ahead in the allow list](#type-ahead-in-the-allow-list)
  - [Searching a Chocolatey or NuGet feed](#searching-a-chocolatey-or-nuget-feed)
  - [Searching winget](#searching-winget)
  - [Searching an apt repository](#searching-an-apt-repository)
  - [Searching a yum or dnf repository](#searching-a-yum-or-dnf-repository)
  - [Searching an Alpine repository](#searching-an-alpine-repository)
  - [Searching F-Droid](#searching-f-droid)
  - [Adding Google Play apps](#adding-google-play-apps)
  - [Pasting a list](#pasting-a-list)
- [Tracking, approving and offering](#tracking-approving-and-offering)
  - [Malware scan of new versions](#malware-scan-of-new-versions)
- [What users see](#what-users-see)
- [More detail](#more-detail)

## How an app reaches the store

1. **Add a feed** under **App updates → Feeds** (once per source).
2. **Pick the apps you allow** on the **Package browser** page: type a name into the allow list and
   pick from the suggestions, or search a feed's tab and tick packages. Picks from several feeds
   collect in one allow list.
3. **Track** them. Staging fetches each package, checks it and converts it into the content store.
4. **Approve a version**. New versions wait out a quarantine first; approval is manual or automatic
   per app.
5. **Offer it in the app store** from the tracked app's page (**Add to a policy**), and assign the
   policy to a group. Only devices in that group see the app.

Steps 4 and 5 are shown with screenshots in
[From a feed to the app store, step by step](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step).

<p>
<img src="images/web-store-3-feeds.png" alt="Feeds: Chocolatey, Debian, winget" width="32%">
<img src="images/web-store-6-browse-apt-picks.png" alt="Package browser with three picks" width="32%">
<img src="images/web-store-10-offer.png" alt="Offering an approved app in the app store" width="32%">
</p>

The app reaches devices as a setting in a signed policy: **App store app** (`desktop.store_app@1`)
on Windows and Linux, an `AVAILABLE` app in `android.applications@1` for an APK (uploaded or from
F-Droid), or `android.play_app@1` for a Google Play app.

## Adding feeds

**App updates → Feeds → Add feed**. Pick the type; the community sources fill in their own name and
address.

| Type | Platform | What to fill in |
| --- | --- | --- |
| Chocolatey or NuGet v2 feed | Windows | Nothing for the Chocolatey community feed; for your own feed its address and, if it needs one, an API key |
| NuGet v3 feed | Windows | The feed's `index.json` address |
| winget community repository | Windows | Nothing |
| winget REST source | Windows | The source's address |
| apt repository | Linux (Debian, Ubuntu, vendor repositories) | Address, suite, components and architecture as a `sources.list` line names them (`deb https://deb.debian.org/debian bookworm main`), and the repository's signing key (its `.asc` file, for Debian 12 `debian-archive-bookworm-automatic.asc` from `/etc/apt/trusted.gpg.d/` on any Debian 12 system) |
| RPM repository (yum/dnf) | Linux (Rocky, Alma, RHEL, Fedora, EPEL, vendor repositories) | The repository's `baseurl` as its `.repo` file names it (the folder that holds `repodata/`), the architecture (`x86_64`, `aarch64`) and the repository's signing key (its `gpgkey` file, as in `/etc/pki/rpm-gpg/`); for Fedora and EPEL also tick **Check each package's signature instead** (see [Searching a yum or dnf repository](#searching-a-yum-or-dnf-repository)) |
| Alpine repository (apk) | Linux (Alpine) | The repository as a line of `/etc/apk/repositories` names it (`https://dl-cdn.alpinelinux.org/alpine/v3.23/main`), the architecture (`x86_64`, `aarch64`, `x86`), the index format (`APKINDEX.tar.gz`, which every Alpine release has, or apk-tools 3's `packages.adb`; an address ending in `.adb` is the index itself) and the repository's public keys (the `.rsa.pub` files of `/etc/apk/keys`). **Start from a preset** fills in Alpine 3.22, 3.23 or edge, `main` or `community`, with Alpine's keys |
| F-Droid repository | Android | Nothing for f-droid.org (its key fingerprint is filled in); for another repository its address and the SHA-256 fingerprint of its signing key as the repository publishes it |

![Adding the Chocolatey community feed](images/web-store-1-feed-chocolatey.png)

![Adding Debian 12 as an apt repository](images/web-store-2-feed-apt.png)

**Start from a preset** fills the form for a ready-made feed with the publisher's signing key, whose
fingerprint is shown so you can compare it with the one the publisher documents: Chocolatey and
winget; Debian 11 to 13 and Ubuntu 22.04 and 24.04 with their updates and security suites; Rocky
8 and 9, AlmaLinux 9, EPEL 9 and 10, and Fedora 44 and 45 with their updates; Microsoft's, Visual
Studio Code's, Docker's and Google Chrome's repositories; and F-Droid. Change the architecture if
your devices need another one, then **Add feed**.

![Starting from the EPEL 9 preset](images/appstore-feed-rpm-preset.png)

Staging is the only part of MyDM that reaches the internet. For an apt, rpm or F-Droid repository
it reads the whole signed index (Debian 12 main: 63,436 packages; f-droid.org: about 5,000 apps)
and checks its signature before it lists anything; the tab then shows how many packages it holds and
when the index was read. For the Chocolatey community feed and the winget
community repository it copies the catalog once a day (names, versions, summaries and tags, a few
MB), so those can be searched offline too. Feeds can go through a proxy (per feed, or staging's
default).

Google Play needs no feed: Play apps are added by package name (see
[Adding Google Play apps](#adding-google-play-apps)).

## Finding apps

Open **Package browser**. The **Allow list** box at the top collects the apps you pick; under
**Packages** each feed has a tab, plus **Google Play** and (once a Windows update catalog is
imported) **Windows Update products**.

### Type ahead in the allow list

Type two or more letters into **Type an app name or package ID**: the box suggests apps as you type,
from what the server already knows:

- packages in the apt, rpm and F-Droid indexes and the Chocolatey and winget catalogs staging has
  copied,
- packages a feed search found in the last day, apps you already track, and app names devices report
  as installed.

A suggestion matches when every word you typed is part of its name, package ID, tags or summary
(`zip` finds NanaZip and 7-Zip, `archiver` finds them by tag), or when the name is a near miss
(`nanzip` still finds NanaZip).

Typing `zip` first lists the repository indexes: `zip`, `zipcmp` and `ziproxy` from Debian 12, and
Arcanum (`zip.arcanum`) and Zipline from F-Droid:

![Typing zip: suggestions from the Debian and F-Droid indexes](images/appstore-autocomplete-zip.png)

Further down the same list come the Chocolatey packages an earlier search found: Info-ZIP, gzip,
7-Zip, PeaZip, NanaZip, Bandizip and more, each with its package ID, version and feed:

![Typing zip: NanaZip, 7-Zip and PeaZip from the Chocolatey feed](images/appstore-autocomplete-zip-feeds.png)

Pick one with the mouse, or with the arrow keys and Enter; it joins the allow list and the box clears
for the next name. Here NanaZip and 7-Zip (Install) from Chocolatey, and `zip` from Debian 12 for
Linux, typed as `zip`, `7-zip` and `zip` again:

![Three picks from two feeds in the allow list](images/appstore-allowlist-picks.png)

A suggestion that comes only from devices (an installed app with no known package) says **search the
feed for it**: picking it searches the current feed tab for that name. A suggestion the blocklist
covers is shown greyed out with the rule that blocks it.

The box never asks a feed itself. Packages of apt, rpm and F-Droid repositories and of the
Chocolatey and winget community catalogs are there as soon as staging has read or copied them;
packages of other NuGet feeds and private winget sources appear after a search of that feed (below)
or once devices report them installed.

### Searching a Chocolatey or NuGet feed

On the feed's tab, type a word and press **Search** (or leave it empty to list everything, 40 at a
time). Once staging has copied the Chocolatey community catalog the tab searches that copy at once,
offline, matching any part of a name or tag. Until then, and for other NuGet feeds, staging asks the
feed, so the answer takes a few seconds and the feed's own search decides what matches: `zip` on the Chocolatey community feed lists Info-ZIP, NanaZip, PeaZip,
7-Zip, 7-Zip (Install), Bandizip and more. Tick the packages you allow; each tick joins the allow
list.

![Searching Chocolatey for zip, NanaZip ticked](images/appstore-search-chocolatey.png)

Chocolatey often has several packages for one app: `7zip` (a meta package that pulls in
`7zip.install`), `7zip.install` and `7zip.portable`. Pick the `.install` package: it wraps the MSI or
EXE installer that MyDM runs silently. Packages that need more than one silent installer (unpacking
a zip, changing PATH, running scripts) stay in review.

### Searching winget

Staging copies the winget community repository's index once a day (about 16,600 packages), so its
tab lists and searches every package by any part of its name or ID, offline. Before the first
copy, and for a private winget REST source, search by the full package ID (`Publisher.App`, as
`winget search` shows it), for example `M2Team.NanaZip` or `7zip.7zip`:

![Searching winget for M2Team.NanaZip](images/appstore-search-winget.png)

### Searching an apt repository

The tab lists the repository's index straight from the server, so searches answer at once and match
anywhere in the package name: `zip` lists `zip`, `zipalign`, `zipcmp`, `zipmerge`, `zipper.app` and
more. The line above the list says how many packages the index holds, when staging read it and that
its signature was checked; **Read the index now** rereads it.

![Searching Debian 12 for zip](images/appstore-search-apt.png)

A tracked `.deb` reaches devices as an application setting; its dependencies come from the device's
own repositories.

### Searching a yum or dnf repository

An rpm repository (Rocky, Alma, RHEL, Fedora, EPEL, or a vendor's, such as Microsoft's or Google
Chrome's) works like an apt repository: staging reads its whole package list, so the tab lists and
searches it at once, with the packages for the feed's architecture plus `noarch` ones. `top` on
EPEL 9 lists `pg_top`, `gkrellm-top` and every other package with `top` in its name or summary; the
line above the list says how many packages EPEL holds (26,825 for x86_64) and that each package's
signature is checked on download:

![Searching EPEL 9 for top](images/appstore-search-rpm.png)

How staging trusts what it reads depends on the repository:

- **Signed package list** (Rocky, Alma, RHEL, Microsoft, Google): `repodata/repomd.xml` must carry
  a valid signature from the feed's key (`repomd.xml.asc`). The list gives the SHA-256 of every
  package, and each download is checked against it. The tab says **signature checked**.
- **Signed packages** (Fedora and EPEL sign each package, not the list): tick **Check each
  package's signature instead**. Staging then reads the list unsigned but accepts a downloaded
  package only when it carries an OpenPGP signature from the feed's key and its contents match the
  digest in that signed header, as `dnf` does with `gpgcheck=1`. A package that fails stays in
  review with the reason. The tab says **each package's signature checked on download**. The EPEL
  and Fedora presets set this.
- **Unsigned** (an internal repository without keys): tick **Unsigned repository**. Every version
  then needs review before it can be approved.

A tracked `.rpm` reaches devices as an application setting (format `rpm`). The agent installs it
with the device's own package manager, so dependencies come from the device's repositories: `dnf`
(Rocky, Alma, RHEL 8 and later, Fedora), `yum` (RHEL and CentOS 7, Amazon Linux 2) or `zypper`
(openSUSE, SLES), and bare `rpm` only where none of them is installed. Each feed holds one
architecture: for a fleet with `x86_64` and `aarch64` PCs, add the repository twice. The MDM reads
the architecture from each package, and a device never installs a package built for another
processor.

On a Rocky Linux 9 lab VM without EPEL configured (2 Dec 2026), `htop` from the EPEL 9 feed went
through this path: staging checked its signature (EPEL's key `8A3872BF3228467C`), the version was
approved and put in a policy, and the agent installed it with `dnf`, which fetched its dependency
`hwloc-libs` from the VM's own Rocky repositories. Removed by hand, it came back at the next round;
dropped from the policy, it was removed again.

<p>
<img src="images/appstore-rpm-tracked.png" alt="htop from EPEL 9: version approved, rolled out to the group" width="49%">
<img src="images/appstore-rpm-device.png" alt="The Rocky device with the application setting applied" width="49%">
</p>

### Searching an Alpine repository

Like apt, the whole signed index is on the server (Alpine 3.23 `main`: about 5,900 packages; edge
`community`: about 22,500), searched by name and description, with the maintainer, licence and
latest version. Staging reads the index only when its signature comes from one of the feed's keys
(`APKINDEX.tar.gz`: the `.SIGN.RSA` file abuild adds; `packages.adb`: the index's own signature
block), and keeps only the feed's architecture and `noarch` packages.

A tracked package is downloaded and checked against the index before it is kept: the part of the
`.apk` the index names must have the digest the index gives, the files must have the SHA-256 the
package itself lists, and the package must be signed by one of the feed's keys (otherwise the version
waits for review). It reaches devices as an **Alpine package** setting (`linux.apk_package@1`), only
to install or remove (not offered in the app store). The agent installs it with `apk add`, its
dependencies coming from the device's own repositories or mirror; Linux devices without `apk`, and
agents older than this setting, report it as not supported rather than failed. `apk` pins a package installed this way to that exact file, so `apk upgrade` on the device leaves it where it is: new versions arrive through the feed, after approval.

### Searching F-Droid

Like apt, F-Droid's whole signed index is on the server: `zip` lists Zipline, Arcanum
(`zip.arcanum`), ReSearch (which mentions DictZip) and more, with the author and latest version.
Staging downloads a tracked app's APK and accepts it only when its SHA-256, package name, version
code and signing certificate match the signed index. Devices install it from the MDM, without
Google Play.

![Searching F-Droid for zip](images/appstore-search-fdroid.png)

### Adding Google Play apps

Google Play has no public catalog to search or download from, so on the **Google Play** tab you paste
package names or Play links, one per line (`org.mozilla.firefox`,
`https://play.google.com/store/apps/details?id=com.microsoft.teams`) and click **Add to the app
catalog**. Each app is listed with the policy value to use (`android.play_app@1`, `AVAILABLE` to
offer it in the device's app store) and a link to its Play page.

![Adding Firefox and Teams from Google Play](images/appstore-play.png)

The server never contacts Google and never stores Play APKs: the phone installs the app from the
Play Store itself, so it needs the Play Store and a Google account. Without managed Google Play a
required app can't install silently; the phone asks the user to install it.

### Pasting a list

**Import a list of packages** takes one package ID per line for one feed. The output of
`choco list`, `winget export`, `apt list` and `dnf list installed` works as it is, so you can copy
the apps of a reference PC.

## Tracking, approving and offering

With the allow list filled, choose how new versions are approved (**Manual**, **Automatic after the
quarantine**, **Automatic once enough earlier versions were approved by a person**, or the default
from Settings) and click **Track N packages**. Staging fetches each package at once, converts it into
the content store and checks it. Then approve a version and offer it in the app store, as shown in
[the web admin guide](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step). Later versions follow
the app's approval setting and each group's rollout rules (automatic or manual, extra days, pinned
versions), and replace the offered version in the policy.

### Malware scan of new versions

Staging can scan every package it converts before a version can be approved: with **ClamAV** (a
clamd you run, for example the `scan` profile of `deploy/compose.yml`) and/or **VirusTotal** (an API
key). It is off until you set it up on the **Settings** page under **Malware scan**:

1. Run clamd and give its address (`tcp://clamav:3310` with the compose profile, or set
   `MDM_CLAMD`), and/or enter a VirusTotal API key.
2. Pick **Warn** (a detection is a review note; the version can still be approved by hand) or
   **Block** (a detected version is rejected). Each tracked app can override this under its
   settings (**Malware scan**).

Each version's row on the tracked app's page shows the newest result of each scanner (with a link to
the VirusTotal report). A scan that fails, times out or has no answer yet never counts as clean: with
**Wait for every scanner** on (the default) the version waits for review, and approving it by hand
needs a reason. Only an Owner can approve a version the scan rejected (**Approve anyway**, with a
reason); it is recorded in the audit log.

What goes to VirusTotal depends on the feed, shown in the **Malware scan** column of the feed list:
a **private** feed (one with a credential, an intranet address, or marked private) only ever sends a
file's SHA-256. A **public** feed may also send the package's public download address when
VirusTotal doesn't know the file yet. Marking a feed public that looks private needs an Owner.
ClamAV needs 1.5 to 3 GB of memory for its signatures (see **Server sizing** on the Settings page).

**Scanning again with newer signatures:** on the App updates page, in **All versions**, tick the
versions to check (or click **Select older scans**: versions never scanned, scanned with older ClamAV
signatures than the newest on the page, or looked up on VirusTotal more than a day ago) and click
**Rescan**. Staging scans the stored packages again within a few minutes; every result is kept. A
version still waiting for approval is noted or rejected as on its first scan. An approved version
that is now detected halts its app's automatic rollout: roll it back, or resume once you're sure
(**App updates**, the app's page).

## What users see

The offered apps appear in each platform's store: the **App store** entry of the MyDM tray menu on
Windows and Linux, and the app store screen of the MyDM app on Android. When a user picks an app,
the agent downloads it from the MDM, checks its SHA-256 and installs it silently. The device shows
how far it got with a progress bar in the system's own notifications: a progress toast on Windows,
the job view on KDE Plasma, and a notification updated in place on GNOME, Xfce and Android.

Apps built for another processor are not shown. Each app in a policy carries the processor
architectures its package is built for, which the MDM reads from the package when the policy is
published (MSI, .deb, .rpm, APK) or takes from the feed for EXE installers. A PC or phone with
another processor leaves the app out of its store and never downloads it; a required app of that
kind is reported as "not for this device" rather than as a failure. Windows on Arm runs x64 and x86
packages too, and 64-bit Windows runs x86 ones; Linux runs packages of its own architecture only;
an Android app runs where the phone supports one of its native code ABIs, and an app without
native code runs everywhere.

| | Store | Install in progress |
| --- | --- | --- |
| Windows 11 | <img src="images/windows-store.png" alt="The App Store on Windows 11" width="380"> | <img src="images/windows-install-progress.png" alt="Windows install progress notification with a progress bar" width="380"> |
| Linux (web store) | <img src="images/linux-web-store.png" alt="The web store on Ubuntu" width="380"> | <img src="images/gnome-install-progress-list.png" alt="GNOME install progress notification" width="380"> |
| KDE Plasma | | <img src="images/kde-install-progress-details.png" alt="KDE Plasma job progress with sizes" width="380"> |
| Xfce | | <img src="images/xfce-install-progress.png" alt="Xfce install progress notification" width="380"> |
| Android | <img src="images/android-store.png" alt="Android app store" width="180"> <img src="images/android-store-installed.png" alt="Android app store after the install" width="180"> | <img src="images/android-install-progress.png" alt="Android install progress notification" width="180"> |

The store opens from **Open App Store** in the tray menu (the menu never lists apps) and shows every
app you offer, installed or not, with search, **All / Installed / Available / Updates** and
categories. Where a policy allows it, people can also list **unapproved apps** from your feeds and
request one; the requests wait under **App store requests** on the **App updates** page. Details:
[Windows and Linux: App store](WINDOWS-LINUX.md#app-store),
[Android: Apps](ANDROID-MANAGEMENT.md#apps).

<p>
<img src="images/windows-store-unapproved.png" alt="Unapproved apps from the Chocolatey feed" width="49%">
<img src="images/web-store-requests.png" alt="App store requests in the console" width="49%">
</p>

## More detail

- [The web admin console](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step): approving a
  version, offering it in a policy, uploading APKs and assigning the policy, step by step.
- [Windows and Linux devices: App store](WINDOWS-LINUX.md#app-store): the store app, how the agent
  installs a requested app, and [install progress](WINDOWS-LINUX.md#install-progress) on each desktop.
- [Managing Android devices: Apps](ANDROID-MANAGEMENT.md#apps): the Android app store, silent
  installs, and apps from F-Droid and Google Play.

### winget and GitHub's request limits

GitHub limits how many requests one address may make. When it answers "too many requests", staging waits a few seconds and tries again; if GitHub asks for a longer wait, the version shows the error "the server is limiting requests" and staging tries again at a later check. To raise the limit, give the winget feed a GitHub token (a fine-grained token with read access to public repositories is enough): staging then reads the manifests through GitHub's API under the token's own limit.
