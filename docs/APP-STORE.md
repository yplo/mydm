# App store management

MyDM gives every managed device a company app store: you choose which apps are offered, and the
people using the device install them when they need them, without admin rights. This guide shows
where apps come from (Chocolatey, NuGet and winget for Windows, apt, yum/dnf (rpm) and Alpine
(apk) repositories for Linux, pkg repositories for FreeBSD, F-Droid and Google Play for Android), how to search for them and add them,
and what users see on each platform while an app installs.

<!-- toc:begin -->
**Contents**

- [How an app reaches the store](#how-an-app-reaches-the-store)
- [Adding feeds](#adding-feeds)
  - [Order of feeds](#order-of-feeds)
- [Finding apps](#finding-apps)
  - [Progress of a search](#progress-of-a-search)
  - [Portable versions](#portable-versions)
  - [Type ahead in the allow list](#type-ahead-in-the-allow-list)
  - [Filtering by category](#filtering-by-category)
  - [Searching a Chocolatey or NuGet feed](#searching-a-chocolatey-or-nuget-feed)
  - [Searching winget](#searching-winget)
  - [Searching an apt repository](#searching-an-apt-repository)
  - [Searching a yum or dnf repository](#searching-a-yum-or-dnf-repository)
  - [Searching an Alpine repository](#searching-an-alpine-repository)
  - [Searching a FreeBSD repository](#searching-a-freebsd-repository)
  - [Searching F-Droid](#searching-f-droid)
  - [Adding Google Play apps](#adding-google-play-apps)
  - [Pasting a list](#pasting-a-list)
  - [winget or Chocolatey](#winget-or-chocolatey)
  - [MSI or EXE](#msi-or-exe)
- [Tracking, approving and offering](#tracking-approving-and-offering)
  - [One app on several platforms](#one-app-on-several-platforms)
  - [What an app needs](#what-an-app-needs)
  - [Installed for everyone or for one person](#installed-for-everyone-or-for-one-person)
  - [Starting an app as administrator without asking](#starting-an-app-as-administrator-without-asking)
  - [Apps without an installer](#apps-without-an-installer)
  - [Windows app packages (MSIX)](#windows-app-packages-msix)
  - [Untracking an app](#untracking-an-app)
  - [Application templates](#application-templates)
  - [Container host and build tools templates](#container-host-and-build-tools-templates)
  - [Runtime templates (Visual C++ and .NET)](#runtime-templates-visual-c-and-net)
  - [Each version waits on its own](#each-version-waits-on-its-own)
  - [Urgent release](#urgent-release)
  - [Malware scan of new versions](#malware-scan-of-new-versions)
- [What users see](#what-users-see)
  - [Windows 10 and 11](#windows-10-and-11)
  - [Windows 7, 8 and 8.1](#windows-7-8-and-81)
  - [Linux desktops](#linux-desktops)
  - [Apps that need a restart](#apps-that-need-a-restart)
  - [Windows updates](#windows-updates)
  - [History](#history)
  - [Android](#android)
  - [App Store icons](#app-store-icons)
  - [Unapproved apps and requests](#unapproved-apps-and-requests)
- [More detail](#more-detail)
  - [winget and GitHub's request limits](#winget-and-githubs-request-limits)
<!-- toc:end -->

## How an app reaches the store

1. **Add a feed** under **Settings → App feeds** (once per source) and **Refresh** it: the list
   is read in the background, and the feed then shows how many apps it provides.
2. **Pick the apps you allow** under **Apps → Feeds**: type a name into the allow list and pick
   from the suggestions, or pick a feed (or **All feeds**) in the list and click **Track app** on a
   package, or tick several and **Track N apps**. Picks from several feeds collect in one allow list.
3. **Track** them. Staging fetches each package, checks it and converts it into the content store.
4. **Approve a version**. New versions wait out a quarantine first; approval is manual or automatic
   per app.
5. **Offer it in the app store** with **Add to policy** (on the catalog row or the app's page),
   and assign the policy to a group from the policy's **Device groups** section. Only devices in
   that group see the app. The policy's **Apps and settings** section pauses, resumes or urgently
   pushes an app's rollout and removes it again.

```mermaid
flowchart LR
  F["Feed<br/>(Chocolatey, winget, apt,<br/>rpm, F-Droid, Play)"] --> T["Tracked app<br/>(Package browser,<br/>template, store request)"]
  T --> Q["New version:<br/>quarantine,<br/>malware scan"]
  Q --> A{"Approved?<br/>by hand or<br/>automatically"}
  A -->|"pulled upstream,<br/>rejected"| X["Never offered"]
  A -->|"yes"| P["Add to a policy:<br/>signed version"]
  T -->|"added to a policy<br/>before approval"| W["Listed in the policy<br/>as pending"]
  W -->|"version approved"| P
  P --> R["Rollout per group:<br/>delay, stages, pins"]
  R --> S["Device store:<br/>user installs"]
  R --> U["Later versions<br/>replace it in the policy"]
```

Steps 4 and 5 are shown with screenshots in
[From a feed to the app store, step by step](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step).

<p>
<img src="images/console-settings-feeds.png" alt="The feeds under Settings" width="32%">
<img src="images/console-package-browser-allowlist-picks.png" alt="Package browser with three picks" width="32%">
<img src="images/console-store-10-offer.png" alt="Offering an approved app in the app store" width="32%">
</p>

The app reaches devices as a setting in a signed policy: **App store app** (`desktop.store_app@1`)
on Windows and Linux, an `AVAILABLE` app in `android.applications@1` for an APK (uploaded or from
F-Droid), or `android.play_app@1` for a Google Play app.

## Adding feeds

**Settings → App feeds → Add feed**. Pick the type; the community sources fill in their own name and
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
| FreeBSD repository (pkg) | FreeBSD | The repository's `url` as its configuration names it, without `pkg+` (`https://pkg.freebsd.org/${ABI}/quarterly`), the release and processor (`FreeBSD:14:amd64`, `FreeBSD:15:aarch64`) and the fingerprint of the signing key, or the key itself. **Start from a preset** fills in FreeBSD 14 or 15 with FreeBSD's fingerprint |
| F-Droid repository | Android | Nothing for f-droid.org (its key fingerprint is filled in); for another repository its address and the SHA-256 fingerprint of its signing key as the repository publishes it |

![Adding the Chocolatey community feed](images/console-store-01-feed-chocolatey.png)

![Adding Debian 12 as an apt repository](images/console-store-02-feed-apt.png)

**Start from a preset** fills the form for a ready-made feed with the publisher's signing key, whose
fingerprint is shown so you can compare it with the one the publisher documents: Chocolatey and
winget; Debian 11 to 13 and Ubuntu 22.04, 24.04 and 26.04 with their updates and security suites; Rocky
8 and 9, AlmaLinux 9, EPEL 9 and 10, and Fedora 44 and 45 with their updates; Microsoft's, Visual
Studio Code's, Docker's and Google Chrome's repositories; and F-Droid. Change the architecture if
your devices need another one, then **Add feed**.

![Starting from the EPEL 9 preset](images/console-package-browser-feed-rpm-preset.png)

Staging is the only part of MyDM that reaches the internet. For an apt, rpm or F-Droid repository
it reads the whole signed index (Debian 12 main: 63,436 packages; f-droid.org: about 5,000 apps)
and checks its signature before it lists anything; the tab then shows how many packages it holds and
when the index was read. For the Chocolatey community feed and the winget
community repository it copies the catalog once a day (names, versions, summaries and tags, a few
MB), so those can be searched offline too. Feeds can go through a proxy (per feed, or staging's
default).

Google Play needs no feed: Play apps are added by package name (see
[Adding Google Play apps](#adding-google-play-apps)).

### Order of feeds

winget and Chocolatey have many of the same apps. **Settings → App feeds → Order of feeds** says which
feed goes first; winget is first until you change it with the arrows. The order counts when two feeds
**surely** have the same app: MyDM knows the package, or the name and the maker are the same.

- **Installed apps** suggests the package of the feed that comes first.
- **Track app** on a package of a later feed ticks the package of the earlier one instead and says so. You
  can tick the other one before you confirm.
- **Add to policy** on a package of a later feed offers the package of the earlier one first; you can take
  the one you clicked instead. A package that is in the catalog already is added as it is.
- **All platforms** takes the feed that comes first for Windows and for Android.

The order never changes an app you track already: it stays with its feed, versions, approvals and
policies. Linux and FreeBSD feeds have no order, because each is for its own system release. Templates
and search results don't use the order either. On the command line: `mydmctl apps feed-order winget Chocolatey`, or `--reset` for MyDM's own order.

![The order of the Windows feeds](images/console-feed-order.png)

![Add to policy offers the package of the feed that comes first](images/console-feed-order-add-to-policy.png)

## Finding apps

Open **Apps → Feeds**. Pick a feed in the list (each shows how many apps it has, and **All feeds**
lists every one at once, plus **Google Play** and, once a Windows update catalog is imported,
**Windows Update products**) to see its apps. Each app has **Track app**, which tracks it (it joins the
catalog, and its new versions go through the quarantine and approval), and **Add to policy**, which
tracks it and opens the policy dialog. An app with no approved version yet goes into the policy as
soon as one is approved; the catalog lists the policy under the app as waiting until then. Below
the feeds, the **Find apps** allow list collects apps from every source at once.

### Progress of a search

Packages from the lists MyDM keeps (apt, rpm, Alpine, FreeBSD, F-Droid, and Chocolatey and winget once
copied) show at once. Feeds without a stored list, such as other NuGet feeds and private winget
sources, are asked at the same time, up to eight side by side. A line for each says whether it is
waiting, searching, done (and how many it found), failed (and why) or gave no answer in time, and its
packages join the page as soon as it answers, so a slow feed never holds up the others. Typing on
stops the search you no longer need. After one or two letters the type-ahead box waits a second, in case you are
still typing.

A feed has 20 seconds to answer. Change it on the Settings page with **Wait for a feed's search at most**
(`updates.search_timeout_secs`, 5 to 120 seconds).

### Portable versions

A portable version is a zip file or a single program, without an installer. When an app has an installer
version as well, the list and the suggestions leave the portable one out and say how many are hidden. Tick
**Show portable versions** to see them; each then names the installer version it stands beside.

![The package list without portable versions, and how many are hidden](images/console-package-browser-portable.png)

- An app that only comes as portable stays in the list, with the label **Portable**.
- A search with the word "portable", such as `7zip.portable`, always finds it.
- An app you already track as portable stays as it is and keeps getting updates. MyDM never switches it to
  the installer by itself, also when its winget package gets one later. To switch, choose **MSI** or **EXE**
  under **Rules** on the app's page ([MSI or EXE](#msi-or-exe)).
- Feeds don't say which packages are portable, so MyDM goes by the package's ID and name. Some portable
  packages, such as `jqlang.jq` on winget, say so in neither; they get the label once they are tracked.
- Where MyDM isn't sure that two packages are the same app, or that the other one is an installer, both stay
  in the list. An installer version on the blocklist hides nothing.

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

Typing `zip` first lists the apps you track already (7-Zip from three feeds), then the packages in
the feeds' lists, each with its package ID, version and feed:

![Typing zip: tracked apps first, then packages from the feeds](images/console-package-browser-autocomplete-zip.png)

Pick one with the mouse, or with the arrow keys and Enter; it joins the allow list and the box clears
for the next name. Here NanaZip and 7-Zip (Install) from Chocolatey, and `htop` from Debian 12 for Linux:

![Three picks from two feeds in the allow list](images/console-package-browser-allowlist-picks.png)

A suggestion that comes only from devices (an installed app with no known package) says **search the
feed for it**: picking it searches the current feed tab for that name. A suggestion the blocklist
covers is shown greyed out with the rule that blocks it.

The box never asks a feed itself. Packages of apt, rpm and F-Droid repositories and of the
Chocolatey and winget community catalogs are there as soon as staging has read or copied them;
packages of other NuGet feeds and private winget sources appear after a search of that feed (below)
or once devices report them installed.

### Filtering by category

On a feed whose index or catalog staging copied (apt, rpm, Alpine, FreeBSD, F-Droid, and Chocolatey and
winget once their catalog is copied), a **Category** list sits beside **Search**: Office,
Development, Graphics, Audio and video, Internet, Communication, Utilities, Games, Science and the
rest, each with the number of packages in it, and **Other** for packages that fit none. The server
works the category out from what the feed says about a package: the section of an apt or rpm
package (`devel`, `net`, `sound`, `graphics`…) and the tags of Chocolatey, winget and F-Droid
packages. It combines with the search, so `editor` in Development lists code editors only.

### Searching a Chocolatey or NuGet feed

On the feed's tab, type a word and press **Search** (or leave it empty to list everything, 40 at a
time). Once staging has copied the Chocolatey community catalog the tab searches that copy at once,
offline, matching any part of a name or tag. Until then, and for other NuGet feeds, staging asks the
feed, so the answer takes a few seconds and the feed's own search decides what matches: `zip` on the Chocolatey community feed lists Info-ZIP, NanaZip, PeaZip,
7-Zip, 7-Zip (Install), Bandizip and more. Tick the packages you allow; each tick joins the allow
list.

![Searching Chocolatey for zip](images/console-package-browser-search-chocolatey.png)

Chocolatey often has several packages for one app: `7zip` (a meta package that pulls in
`7zip.install`), `7zip.install` and `7zip.portable`. Pick the `.install` package: it wraps the MSI or
EXE installer that MyDM runs silently. Zip files and single programs work too
([Apps without an installer](#apps-without-an-installer)). Packages that need more than that, such as
scripts that change the registry, stay in review.

### Searching winget

Staging copies the winget community repository's index once a day (about 16,600 packages), so its
tab lists and searches every package by any part of its name or ID, offline. Before the first
copy, and for a private winget REST source, search by the full package ID (`Publisher.App`, as
`winget search` shows it), for example `M2Team.NanaZip` or `7zip.7zip`:

![Searching winget for M2Team.NanaZip](images/console-package-browser-search-winget.png)

### Searching an apt repository

The tab lists the repository's index straight from the server, so searches answer at once and match
anywhere in the package name: `zip` lists `zip`, `zipalign`, `zipcmp`, `zipmerge`, `zipper.app` and
more. The line above the list says how many packages the index holds, when staging read it and that
its signature was checked; **Read the index now** rereads it.

![Searching Debian 12 for zip](images/console-package-browser.png)

A tracked `.deb` reaches devices as an application setting; its dependencies come from the device's
own repositories.

### Searching a yum or dnf repository

An rpm repository (Rocky, Alma, RHEL, Fedora, EPEL, or a vendor's, such as Microsoft's or Google
Chrome's) works like an apt repository: staging reads its whole package list, so the tab lists and
searches it at once, with the packages for the feed's architecture plus `noarch` ones. `top` on
EPEL 9 lists `pg_top`, `gkrellm-top` and every other package with `top` in its name or summary; the
line above the list says how many packages EPEL holds (26,834 for x86_64) and that each package's
signature is checked on download:

![Searching EPEL 9 for top](images/console-package-browser-search-rpm.png)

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
<img src="images/console-app-updates-rpm-tracked.png" alt="htop from EPEL 9: version approved, rolled out to the group" width="49%">
<img src="images/console-device-rpm-app.png" alt="The Rocky device with the application setting applied" width="49%">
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
to install or remove (not offered in the app store). The agent installs it with `apk add`,
together with the packages it needs ([What an app needs](#what-an-app-needs), "Linux"); Linux devices without `apk`, and
agents older than this setting, report it as not supported rather than failed. `apk` pins a package installed this way to that exact file, so `apk upgrade` on the device leaves it where it is: new versions arrive through the feed, after approval.

Add the numbered release your devices run (`v3.23`), with both `main` and `community`: the packages
an app needs are worked out for one release. MyDM works none out from a `latest-stable` address,
since it is another release every half year.

### Searching a FreeBSD repository

Like apt, the whole signed package list is on the server (FreeBSD 14 quarterly: more than 30,000
packages), searched by name and description. A feed is one repository for one release and
processor (its ABI): add one for each your machines run. The presets hold FreeBSD's quarterly
branch for FreeBSD 14 and 15 on amd64; for arm64 change the ABI to `FreeBSD:14:aarch64`.

Staging reads the list (`packagesite.pkg`) only when it is signed by a key the feed trusts. A
repository made with `signature_type: fingerprints` is trusted by its key's SHA-256 (the
`fingerprint` line of its file under `trusted/`), one made with `pubkey` by the key file. A package
is kept only when it has the checksum the signed list gives.

It reaches devices as a **FreeBSD package** setting (`freebsd.pkg_package@1`), only to install or
remove, since FreeBSD has no App Store. The agent installs it with `pkg` and locks it, so
`pkg upgrade` on the machine leaves it alone: new versions arrive through the feed, after approval.
Its dependencies come from the machine's own repositories.

### Searching F-Droid

Like apt, F-Droid's whole signed index is on the server: `zip` lists Zipline, Arcanum
(`zip.arcanum`), ReSearch (which mentions DictZip) and more, with the author and latest version.
Staging downloads a tracked app's APK and accepts it only when its SHA-256, package name, version
code and signing certificate match the signed index. Devices install it from the MDM, without
Google Play.

![Searching F-Droid for zip](images/console-package-browser-search-fdroid.png)

### Adding Google Play apps

Google Play has no public catalog to search or download from, so on the **Google Play** tab you paste
package names or Play links, one per line (`org.mozilla.firefox`,
`https://play.google.com/store/apps/details?id=com.microsoft.teams`) and click **Add to the app
catalog**. Each app is listed with the policy value to use (`android.play_app@1`, `AVAILABLE` to
offer it in the device's app store) and a link to its Play page.

![Adding apps from Google Play by package name or link](images/console-package-browser-play.png)

The server never contacts Google and never stores Play APKs: the phone installs the app from the
Play Store itself, so it needs the Play Store and a Google account. Without managed Google Play a
required app can't install silently; the phone asks the user to install it.

### Pasting a list

**Import a list of packages** takes one package ID per line for one feed. The output of
`choco list`, `winget export`, `apt list` and `dnf list installed` works as it is, so you can copy
the apps of a reference PC.

### winget or Chocolatey

Stay on winget, the default, unless an app is only on Chocolatey or its winget package doesn't fit. MyDM
runs neither tool on your devices: staging reads the package, and the agent installs the file inside it.
So the limits below are MyDM's own, and can differ from those of `winget install` or `choco install`.

| | winget | Chocolatey |
| --- | --- | --- |
| What MyDM reads | A list of installers with their type, processor, scope and SHA-256 | An install script. MyDM reads it and never runs it, so only simple scripts convert |
| MSI and EXE | Yes. An EXE of no known installer kind needs its silent switches in the package, or it waits in review | Yes, if the script runs one installer. Other steps, such as registry changes, are left out and listed on the version |
| Zip file, single program | Yes | Yes, but any step MyDM can't copy sends the version to review |
| MSIX | Yes | No, waits in review |
| Installer inside a zip | Yes, if there is exactly one | No |
| Installs for one person only | Skipped, because the package says so | **Not noticed.** The package doesn't say so, and an EXE of this kind then fails on the device |
| Processor | 64-bit, then 32-bit. Arm only if the package has nothing else, or you choose it | 64-bit, or 32-bit if the package has nothing else |
| Start menu entry for a zip app | None | If the script makes one in a way MyDM can read |
| Commands for a zip app | Those the package names | Every program in the package, except those it hides |
| Checksum | SHA-256 | Some packages have only MD5 or SHA-1, or none; those wait in review |

A version in review can still be approved by a person who gives a reason, as long as MyDM could fetch a
file from it. Otherwise upload the maker's installer yourself.

**Which variant to pick**

| Variant | How to recognise it | In the App Store | By policy | Good to know |
| --- | --- | --- | --- | --- |
| Installer for everyone | winget: scope `machine` or none given. Chocolatey: `<name>.install` | Yes | Yes | The best choice. With no scope given, MyDM can't tell in advance whether it installs for one person |
| Installer for one person | winget: scope `user` | Not by default | Not by default | The agent runs as the system account, so an EXE would put the app in that account's profile, where nobody can open it. See below |
| Portable or zip | winget: type `portable`, or `zip` with a portable program. Chocolatey: `<name>.portable` and some without an ending | No | Yes | Goes to `C:\Program Files\MyDM Apps`. From winget it has a command but no Start menu entry. See [Apps without an installer](#apps-without-an-installer) |
| MSIX | winget: type `msix` or `appx` | No | Yes | Windows 10 version 1809 and later. See [Windows app packages (MSIX)](#windows-app-packages-msix) |
| Meta package | Chocolatey: `<name>` beside `<name>.install` | No | No | Holds nothing itself. Track the `.install` package |

Where a winget package has several variants, MyDM takes the processor first, then the installer, and the
portable one last. So an app whose only installers are for one person ends up as portable, if it has a
portable version, and otherwise waits in review.

**Installers for one person.** MyDM's API can allow them for a tracked app (`allow_user_scope` in its
`prefs`). What happens then depends on the type:

- **MSI:** the agent installs it for everyone instead.
- **EXE:** it works only if the installer can install for everyone although winget says otherwise. If it
  can't, the agent doesn't find the app among those installed for everyone and reports the setting as
  failed. Try it on one PC first.

**Two examples** (winget's Telegram 6.3.4, Chocolatey's telegram.install 7.3.2 and sysinternals
2026.10.15, read on 1 Jan 2027):

| App | From winget | From Chocolatey |
| --- | --- | --- |
| Telegram Desktop | Both an installer and a zip, but the installer is for one person. MyDM takes the zip: by policy only, no Start menu entry | Can't be approved: MyDM can't read which file the script installs. It is the same installer for one person, so it wouldn't help either |
| Sysinternals Suite | A zip: by policy only | The same zip, so also by policy only. It waits in review, because the script has steps of its own, such as accepting the licence |

Changing the feed doesn't make either app available in the App Store.

### MSI or EXE

Where a winget package has both an MSI and an EXE installer, MyDM takes the MSI. **Installer type,
where the package has both** under **Rules** on the app's page takes the EXE instead. Choose the type your
devices already have: Notepad++, for example, has both, and its MSI doesn't replace a copy the EXE
installed, so Windows then lists the app twice. A change fetches the versions that aren't approved
yet again, and they can't be approved until staging has done so. Approved versions keep the file they
were approved with.

A package that also has a portable version gets the installer, unless only the portable one is for the
processor (64-bit by default). **Portable (no installer)** in the same list takes the portable one.

## Tracking, approving and offering

With the allow list filled, choose how new versions are approved (**Manual**, **Automatic after the
quarantine**, **Automatic once enough earlier versions were approved by a person**, or the default
from Settings) and click **Track N packages**. Staging fetches each package at once, converts it into
the content store and checks it. Then approve a version and offer it in the app store, as shown in
[the web admin guide](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step). Later versions follow
the app's approval setting and each group's rollout rules (automatic or manual, extra days, pinned
versions), and replace the offered version in the policy.

### One app on several platforms

Firefox for Windows from winget, for Debian from its repository and for Android from F-Droid are the
same app. **Track app** on a package looks for it in your other feeds. When they have it, a dialog
lists every package by platform:

- **All platforms** ticks one package for Windows, one for Android and one from every Linux feed you have. It
  takes the package MyDM knows to be the app or that names the same maker, and otherwise one with the same name.
  Or tick only the packages you need.
- Packages marked **Probably the same app** have the same name and version, but the feed names another maker.
  Chocolatey often names whoever wrote the package instead of the app's maker (WordCraft, for example).
- Packages marked **Same name only** share the name but may be another app. Only **All platforms** ticks them
  for you, and the dialog then says how many to check. Untick the ones that are another app.

![Track Inkscape on all platforms or only some](images/console-apps-track-platforms.png)

The catalog then shows the app once, with its platforms and feeds; open the row for each of them.
Each platform keeps its own versions, approvals, policies and blocks. Apps you tracked before are
grouped by themselves.

The row of an app has **Add to policy** and a **…** menu with the rest (**Block**, **Untrack**). When the
app has several packages, **Add to policy** first asks which one goes into the policy, and **Block** and
**Untrack** cover all of them. Open the row to do any of it for one package, and to see its feed and
its approved version.

Windows apps with the same name are one entry, also when winget and Chocolatey name different makers
(Chocolatey often names who packs an app). The opened row then says so and shows each maker. If one of
them is another app, choose **Show separately** in its menu. The app's page lists such apps under **On
other platforms**, marked **Probably the same app** when the feeds have both in the same version;
**It is the same app** confirms it. **Group automatically** undoes either choice.

![Firefox as one app in the catalog, opened to show each platform](images/console-apps-catalog-platforms.png)

If the grouping is wrong, open the app and use **On other platforms**: **Show as one app with** joins it
to another app, **Show separately** takes it out, and **Group automatically** returns to MyDM's choice.
**Show as one app with** lists each group once (7zip tracked from five Debian and Ubuntu feeds is one
entry, with its packages and feeds under the name), puts apps with the same or a similar name first,
and finds apps by name, package, feed or platform as you type.

### What an app needs

Many apps need others: the Visual C++ or .NET runtimes on Windows, libraries on Linux. MyDM reads this from the feed for every version and brings it along, so there is nothing to add to a policy or to put in order. The app's page (**Apps**, then the app) shows it under **What it needs**.

**Windows (Chocolatey and winget).** Leave **Also track what it needs** ticked when you track an app. What it needs is then tracked too, with the same approval rule and quarantine. Once both are approved, devices install what they lack first, then the app. A runtime that is already there in a new enough version is left alone.

| You see | It means | Do |
| --- | --- | --- |
| Ready | An approved version fits | Nothing |
| In quarantine, waits for your approval, needs review | It is tracked, but no fitting version is approved yet | Wait, or approve it. **Approve with what it needs** does both in one go |
| Not tracked | MyDM only knows its name | **Track what's missing** |
| Not needed | You said devices have it another way | **Needed after all** takes it back |

**A new version needs something else.** The new need is marked **New in** that version. Automatic approval waits until it is approved, and devices keep the version they have. A version that no longer needs something stops bringing it; devices keep what they have, because other programs may use it.

**Several apps need the same thing.** It is tracked, approved and installed once. Every app states the oldest version that will do; devices get the newest approved one that fits, and what is there in a new enough version is left alone. Nothing is ever downgraded. When two apps can't share one version, for example because one needs it below 6 and the other 6 or later, the page of each app and the **Add to policy** dialog say so: avoid putting both on the same devices. Apps added to policies at different times are compared too: **Readiness** in the policy editor checks the policy's apps against those its groups already get from other policies, and a device's **Effective policy** tab against everything it gets. Each app keeps its own copy of what it needs, and every rollout gives it the newest approved version, so apps added months apart still end up with one version on the device. The warning never holds back a publish.

**Versions from before.** A version MyDM read before it kept this says that nothing was recorded. It works as it always did. Groups that have an app without what it needs are listed, with **Add it now**; otherwise they get it with the next version.

**Linux (apt, dnf and Alpine).** MyDM works out the full set of packages from the signed repositories you added as feeds, and devices install the app with the packages they lack in one step, without reaching any repository. Approving the version approves its packages. For this, add the distribution's own repositories as feeds (for example Ubuntu 24.04 with its updates), not only the vendor's: the libraries come from there. The page lists what no feed has; devices need their own repositories for those.

- **Work out again** takes today's packages, for example after a security fix in a library.
- **Add its packages** does the same for a version from before.
- **Alpine:** devices need the agent that came with this feature; older ones go on using their own repositories. Libraries MyDM installs with an app are not pinned: the device's own `apk upgrade` keeps them up to date, and they go with the last app that needs them.

MyDM is not a mirror: it keeps only the packages your apps need and doesn't change a device's repositories or update its system.

```mermaid
flowchart TD
  N[New version read from the feed] --> Q{Needs something new<br/>that isn't approved?}
  Q -- no --> A[Approved by the app's rule]
  Q -- yes --> T{Also track what it needs?}
  T -- yes --> W[Tracked by itself, own quarantine]
  T -- no --> M[You track or approve it]
  W --> A
  M --> A
  A --> D[Devices install what they lack, then the app]
```

### Installed for everyone or for one person

An app from a policy is installed for everyone on a Windows PC. Someone may already have the same app
for themselves, for example from the maker's own launcher, and then sees it twice in the Start menu.
A device's software list says so under **Installed for**, and the app's setting in the device's report
mentions the second copy.

To have MyDM remove such copies, turn on **Remove people's own copies** in the app's setting. It is on
for apps you add to a policy from the console, and off in policies published earlier. MyDM then
uninstalls copies of the same or an older version:

- only once the app is there for everyone,
- while that person is signed in, with their own rights,
- when business hours and activity allow it, as for updates.

A newer copy stays, and so does one whose uninstaller can't run without a window; the report says
why. Turn the setting off for an app that people may install for themselves as well.

### Starting an app as administrator without asking

Hardware tools such as CPU-Z and HWMonitor ask for administrator rights every time they start, because
they load a driver to read the sensors. For an app MyDM installs for everyone on Windows 10 and 11, a
policy can let them start with administrator rights for people who are standard users, without Windows'
prompt ([design](design/app-elevation.md)).

1. In the policy, open the app's row with **Change**.
2. Under **Administrator rights**, choose **Start without asking**. Only Owners and Admins can.
3. Tick the program files (devices that have the app report them, with their signature), read the
   warning, tick that you understand it, and write the reason. **Publish** the policy.

The row then carries a shield. People open the app as always. MyDM's agent checks, at every start, that
the program and every program in its folder are exactly those it installed, that the signature is the one
you saw, and that only administrators can change them; otherwise Windows' prompt appears as before. Each
start and each refusal is in the audit log. The person stays a standard user, and only that program gets
the rights: it can't start other programs.

**The risk:** anyone who can use the app's Save or Open windows can replace files anywhere, also Windows'
own, and so become administrator of that PC. Switch it on only for people you would trust with that.
Command prompts, installers, browsers, editors, file managers and remote control tools can't be chosen.

### Apps without an installer

Some Windows apps, above all command-line tools, come as a zip file or as a single program. MyDM
installs them without running anything from the package: the agent checks the zip, unpacks it into
`C:\Program Files\MyDM Apps` and makes its programs available. The setting type is
`windows.archive_app@1`, for Windows 7 and later.

- **From a feed:** track the package on Chocolatey or winget like any other. The version's row shows
  its commands, its Start menu entries and who signed each program. A new version that adds or drops a
  command or a Start menu entry, or whose programs are signed by someone else, waits in review.
- **Your own file:** **Apps → Add apps → Apps without an installer**. Upload a zip file or an `.exe`,
  choose the folder of the zip that holds the app, tick the programs people should start by name
  (**Command**) or from the **Start menu**, and add the value to a policy as a `windows.archive_app@1`
  setting. `.7z` and `.tar.gz` files don't work; pack them as a zip first.

  ![A zip file after its upload: name, version, folder and the programs in it](images/console-apps-without-installer.png)

- **On the PC:** people type the command in a terminal. A terminal that was open before knows it after
  the next sign-in. The app is listed under Installed apps, and people can run but not change it.
- **Updates** don't close a running program: it keeps its old version until it ends. Changed or missing
  files are put back.
- These apps can only be installed by policy. They aren't offered in the App Store yet.
- An agent older than this feature reports the setting as not supported, which counts as compliant.

### Windows app packages (MSIX)

MyDM installs MSIX and APPX packages and bundles (`.msix`, `.msixbundle`, `.appx`, `.appxbundle`) on
Windows 10 version 1809 and later. The setting type is `windows.msix_app@1`.

- **From winget:** track the app like any other. A new version that is signed by someone else, or
  that Windows would take for another app, waits in review.
- **Your own file:** upload it under **Apps → Add apps → Desktop applications**, and add the value to
  a policy as a `windows.msix_app@1` setting. Unsigned packages are refused.
- **The certificate:** Windows installs a package only when the PC trusts the certificate it is
  signed with. For your own certificate, send its root to the PCs first with a **CA certificates**
  setting. Until then the setting fails and says so.
- **Packages it needs:** some apps need framework packages from Microsoft. PCs often have them. If
  one is missing, the setting names it; track it too, and approve it, so that it comes with the app.
- **On the PC:** Windows installs the app for everyone. People get it when they next sign in. A newer
  version that is there already stays.
- **Removing:** dropping the setting removes the app only with **Uninstall when this setting is
  removed**, and only if MyDM installed it. Windows closes the app. Use **Remove apps** for others.
- These apps can only be installed by policy. They aren't offered in the App Store yet.
- With an enforced app control allow list, allow the app's publisher with a signer rule.
- An agent older than this feature reports the setting as not supported, which counts as compliant.

### Untracking an app

**Untrack** in the catalog or on the app's page stops following an app, on all its platforms or the
ones you tick.

![Untrack an app on all or some of its platforms](images/console-apps-untrack.png)

| What | After untracking |
| --- | --- |
| New versions | Not fetched, approved or rolled out any more; versions still waiting are dropped |
| Devices | Keep the app; nothing is uninstalled |
| Policies | Keep installing and offering the version they hold, also on new devices. To uninstall the app, remove it from the policy |
| Adding to a policy that waited for an approved version | Cancelled |
| App control | Blocks stay in force and allowed programs stay allowed; the app no longer counts as a catalog app for automatic approval |
| Catalog | Shown as **No longer tracked** while a policy uses it or a list blocks it, hidden otherwise |
| Stored installers | The nightly cleanup retires versions no policy uses |

To follow it again, track it from the same feed: its history, rejected versions and group rules are
still there, and its newest version goes through the quarantine like any other.

### Application templates

**Start from an application template** under **Apps → Catalog** offers ready-made sets of free
apps: development, office, graphics and design, audio and video, entertainment, games,
engineering and CAD, IT and administration, science, and local AI and machine learning. Each comes as an **Open source** set
and, where freeware adds something, a **Free of charge** set; the **Category** list above the
tiles shows one category at a time. Every app links to its official
page; apps still in alpha or beta (such as the ArtCraft apps) are listed but not ticked. Apps a
template offers are filed in the App Store under its category (Office, Development, AI and machine
learning and so on).

1. Add the feeds the templates draw on: winget for Windows, and an apt or dnf repository for
   Linux (see [Adding feeds](#adding-feeds)).
2. Pick a template, untick apps you don't want, choose the device group, and click **Preview**:
   it shows which feed supplies each app, which apps your feeds don't have (for example the
   ArtCraft apps on Linux) and how many installed copies would be linked. Nothing changes.
3. Click **Apply**. Each app is tracked with automatic approval, copies already on the group's
   devices are linked to it, and a policy `Apps: <template> (<group>)` is assigned to the group.
   As each app's first version passes the quarantine (and the malware scan, if on), it appears in
   the group's App Store; users install what they need.

Applying again is safe: apps already tracked are kept, and apps your feeds gained since are
added. From the command line: `mydmctl app-templates list`, `show <id>`,
`apply <id> --group <group> [--app <key>] [--with-preview] [--dry-run]`, and `status <group>`.

#### Your own templates

Templates you make are listed with the ready-made ones, marked **Your own**, and applied the same
way. Start one with a button above the tiles:

- **New template**: an empty one.
- **From tracked apps**: tick apps you already track.
- **From a group's App Store**: the apps that group's App Store offers now.
- **Import a template**: a file exported here or on another MyDM server.
- **Copy**, on a template you picked: a ready-made one can't be changed, but its copy can.

Look over the template before you save it. For each app, give its name and at least one package: a
winget or Chocolatey ID for Windows, and package names for Debian and Ubuntu or for Red Hat and
Fedora. **Only from these feeds** limits an app to the feeds you pick. Apps you uploaded, Android
apps, and single lines of a package can't be part of a template; MyDM names those it left out.

**Changing or deleting a template changes nothing on your devices.** Under **Applied to**, a
template of your own shows each group that got it, and what is new, changed or gone since. **Apply
again** picks the group and the apps for you; then **Preview** and **Apply** as usual. An app you
took out of the template stays in the group's App Store until you remove it from the policy
`Apps: <template> (<group>)`. Deleting can't be undone, so **Export** a template you may need again.

**Export** saves a template as a JSON file. It names feeds but holds no addresses or passwords. An
import is refused when it names a feed that is neither one of MyDM's feed presets nor a feed you
have; add the feed first. An imported template does nothing until you apply it.

From the command line:

```sh
mydmctl app-templates copy office-oss --name "Finance office"
mydmctl app-templates from-group "Finance PCs" --name "Finance office"
mydmctl app-templates export own-finance-office --out finance.json
mydmctl app-templates update own-finance-office finance.json
mydmctl app-templates import finance.json
mydmctl app-templates groups own-finance-office      # what has changed since it was applied
```

### Container host and build tools templates

**Container host tools** and **Build tools**, in the category **Containers and build hosts**, also
install their packages instead of offering them: see
[Container hosts and GitLab runners](CONTAINER-HOSTS.md#docker-podman-and-build-tools-on-the-machine).

### Runtime templates (Visual C++ and .NET)

Three templates in the category **Runtimes** keep shared runtimes installed and current. They are
applied like any other template, but their runtimes are **installed** on the group's devices
instead of being offered in the App Store.

| Template | What devices get |
| --- | --- |
| **Visual C++ runtime (latest)** | The newest Visual C++ redistributable, for 64-bit and 32-bit programs. Windows 7 SP1, 8, 8.1 and their servers get 14.44, the last one for them |
| **.NET runtimes (latest)** | .NET 10 and 11, with Windows Forms and WPF on Windows; .NET Framework 4.8.1 or 4.8 where Windows doesn't have it; .NET 6 on Windows 7 SP1 and 8.1 |
| **ASP.NET Core runtimes (latest)** | ASP.NET Core 10 and 11, and 6 on Windows 7 SP1 and 8.1. Only needed where web programs run |

On Linux, .NET 10 comes to Ubuntu 24.04 and 26.04, and .NET 10 and 11 to Rocky, AlmaLinux and RHEL
8 and 9 (x64). Debian, Fedora and version 10 of the RHEL family aren't covered yet.

1. Add the feeds: **winget community** for Windows, **Chocolatey community** as well for .NET
   Framework 4.8, and for Linux the **Ubuntu 24.04 updates**, **Ubuntu 26.04 updates**,
   **Rocky Linux 8 AppStream** and **Rocky Linux 9 AppStream** presets you need. The preview names
   a feed that is missing.
2. Choose the template and the device group, untick what you don't need, then **Preview** and
   **Apply**.

Good to know:

- One group can hold every release: each device takes only what is for it and reports the others as
  **unsupported**, which counts as compliant.
- A newer copy, from another program or from Windows, is left alone. Nothing is removed when the
  policy goes, because other programs may use the runtime.
- .NET Framework may need a restart. Until then the device shows **Pending**.
- .NET 6 on Windows 7 and 8.1 also needs the Visual C++ template and the Windows update KB3063858.
  Microsoft ended support for .NET 6 in November 2024; untick it if you have no such PCs.
- Agents from before this release report the setting as unsupported and install nothing.

### Each version waits on its own

Every version keeps the dates staging first saw it with and waits out its own quarantine. An app that
releases often never resets anything: if 1.1 comes out while 1.0 is still waiting, 1.0 is approved on
its own date, and 1.1 on its own date later. Meanwhile groups keep getting the newest version already
approved, so devices stay on (or are given) the older version until the newer one passes.

### Urgent release

For an urgent patch (a version that fixes a flaw being exploited), click **Urgent release** on the
version, or run `mydmctl apps urgent <source id> <version> --reason "…"`. You give a reason; the
version is approved at once, skipping the rest of its quarantine, and every group with the app moves
to it straight away, past its extra days and trial or gradual stages. Groups pinned to a version stay
where they are unless you name them (`--group`). It needs **Approve app updates** and **Publish
policies** (Owner and Admin roles), and it shows in the audit log with the reason. The malware scan
still applies: a version the scan detected must first be approved by an Owner.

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

**Scanning again with newer signatures:** under **Apps → Catalog → Waiting for approval**, tick the
versions to check (or click **Select older scans**: versions never scanned, scanned with older ClamAV
signatures than the newest on the page, or looked up on VirusTotal more than a day ago) and click
**Rescan**. Staging scans the stored packages again within a few minutes; every result is kept. A
version still waiting for approval is noted or rejected as on its first scan. An approved version
that is now detected halts its app's automatic rollout: roll it back, or resume once you're sure
(**App updates**, the app's page).

## What users see

The offered apps appear in each platform's store. **MyDM App Store** is in the app launcher for every
user: the Start menu on Windows, the applications menu on Linux desktops, and, as **MyDM Store**, the phone's launcher on
Android (with a work profile, among the work apps). It is also in the MyDM tray menu on Windows and
Linux and on the status screen of the MyDM app on Android. With **Show the app store** off
(`mdm.agent_ui@1`), the launcher entry goes away with the next sync. FreeBSD, and Linux devices with
the static agent (such as Bazzite), have no tray and no store. When a user picks an app,
the agent downloads it from the MDM, checks its SHA-256 and installs it silently. The device shows
how far it got with a progress bar in the system's own notifications: a progress toast on Windows,
the job view on KDE Plasma, and a notification updated in place on GNOME, Xfce and Android.

Apps the policy installs by itself (**Install it automatically**) are in the store too, marked **Installed by your
organization**, so people find every app they get from you in one place. They have no button: nobody
has to ask for them, and nobody can remove them there. The exception is an app whose updates you leave to people
([**People update it**](WEB-ADMIN.md#what-happens-with-an-app-on-devices)): while an update waits it has an **Update** button. Until such an app is on the device it says **Waiting
to be installed**. If the last try failed, it says so with the reason, also while the next try waits (for
your approval, the allowed hours or a download): then **Waiting to try again** stands behind the reason. Apps set to **Do nothing** where they are missing are listed on devices that have them. An app
whose new version still waits in quarantine or for approval stays listed with the version the policy
has. Each shows its own icon from the start, also while it waits or when the install failed; one that has
none in the catalog shows the icon for its kind. What the store says about an app the policy
installs (`appstore.rs` `list_required`):

```mermaid
stateDiagram-v2
  direction LR
  [*] --> available: policy with the app arrives
  available --> installing: agent downloads and installs it
  installing --> installed: done
  installing --> failed: did not work, the reason is shown
  failed --> installing: agent tries again by itself
  installed --> update_available: policy has another version
  update_available --> installing: agent updates it
  installed --> [*]: app leaves the policy
  note right of available: shown as Waiting to be installed
```

**Install all updates.** While updates of apps the policy installs wait for people (**People update it**), the store shows **Install all updates** with their number at the top of **All** and **Updates**. One press asks for every one of them, as if its own **Update** had been pressed: they install in the next rounds, under the same business hours, install plans and questions before updates and restarts, and the list shows them **Installing**. There is no question first. Apps people chose from the store themselves keep their own **Update** button and are left out, and so are drivers, firmware and Windows updates. Devices with an older agent show no such button.

Click or tap an app, or press Enter on its name, to see its details: the whole description, who makes it, its
category, version and website, with the same button as in the list. **Esc** (on Android, Back) goes back. MyDM fills in the publisher,
category and description from the app's page in the catalog, else from the same app in another feed, for apps you
offer and for those a policy installs. Change them on the app's page (a description may have 4,000 characters); devices
show the change the next time the store is opened, a few hours later at most. You needn't publish the policy again. Apps without a
category are under **No category**, the last entry of the categories.

Apps built for another processor are not shown. Each app in a policy carries the processor
architectures its package is built for, which the MDM reads from the package when the policy is
published (MSI, .deb, .rpm, APK) or takes from the feed for EXE installers. A PC or phone with
another processor leaves the app out of its store and never downloads it; a required app of that
kind is reported as "not for this device" rather than as a failure. Windows on Arm runs x64 and x86
packages too, and 64-bit Windows runs x86 ones; Linux runs packages of its own architecture only;
an Android app runs where the phone supports one of its native code ABIs, and an app without
native code runs everywhere.

Linux PCs see only packages in their own format: a Debian or Ubuntu PC is offered .deb packages,
a Red Hat, Rocky, Alma, Fedora or SUSE PC .rpm packages, and an Alpine device .apk packages. The
agent reads its distribution from `/etc/os-release` (and reports it in the `os` inventory section),
so an Ubuntu PC never lists an EL9 build of Firefox from a Rocky feed, and can't request one either.
Until a device has reported its distribution, it sees both .deb and .rpm packages.

### Windows 10 and 11

The WinUI 3 App Store, installed with the agent. Windows 10 before 1809 gets the store as a page in an app window of the browser.

| | Store | Install in progress |
| --- | --- | --- |
| Windows 11 | <img src="images/windows-11-store.png" alt="The App Store on Windows 11" width="380"> | <img src="images/windows-11-install-progress.png" alt="Windows install progress notification with a progress bar" width="380"> |

### Windows 7, 8 and 8.1

Windows 7, 8 and 8.1 can't run the WinUI 3 store (it needs Windows 10 1809), so there the tray
opens a native store window with the same lists, search, filters and requests: the Aero look on
Windows 7 with a list of apps (icon, name, version, status, publisher), the flat Windows 8 look on 8
and 8.1 with mainly icons (a grid of large icons with their names, details beside it), as each
version's own store showed apps. It works with the keyboard alone (arrow keys pick
an app, Tab moves on to Install or Request).

| | Store | Install in progress |
| --- | --- | --- |
| Windows 8.1 | <img src="images/windows-8-1-store.png" alt="The App Store on Windows 8.1" width="380"> | <img src="images/windows-8-1-store-installing.png" alt="An app installing in the Windows 8.1 App Store" width="380"> |
| Windows 7 | <img src="images/windows-7-store.png" alt="The App Store on Windows 7 with the Aero look" width="380"> | <img src="images/windows-7-store-requested.png" alt="An unapproved app requested from the Windows 7 App Store" width="380"> |

### Linux desktops

On GNOME, KDE Plasma and Xfce the store is an app of its own that looks like the desktop's other apps. On other desktops, and where that app can't be installed, it is a page the tray serves on the PC itself, in an app window of the browser. The icons follow the desktop, and so does the progress display. Setting it up is the same on every distribution: only the package format differs.

| | Store | Install in progress |
| --- | --- | --- |
| Ubuntu GNOME | <img src="images/linux-gnome-store-install.gif" alt="Installing an app from the App Store on Ubuntu GNOME, step by step" width="380"> | <img src="images/linux-gnome-install-progress-list.png" alt="GNOME install progress notification" width="380"> |
| Rocky Linux GNOME (web store) | <img src="images/linux-rocky-store-install.gif" alt="Installing Firefox from the App Store on Rocky Linux, step by step" width="380"> |  |
| KDE Plasma | <img src="images/linux-kde-store-install.gif" alt="Installing an app from the App Store on KDE Plasma, step by step" width="380"> | <img src="images/linux-kde-install-progress-details.png" alt="KDE Plasma job progress with sizes" width="380"> |
| Cinnamon (web store) | <img src="images/linux-cinnamon-store-install.gif" alt="Installing an app from the App Store on Cinnamon, step by step" width="380"> |  |
| Xfce | <img src="images/linux-xfce-store-install.gif" alt="Installing an app from the App Store on Xfce, step by step" width="380"> | <img src="images/linux-xfce-install-progress.png" alt="Xfce install progress notification" width="380"> |

### Apps that need a restart

Some installers need the computer to restart, before or after they do their work. The App Store then shows **Restart to finish** on the app, with a **Restart now** button. After the restart the installation goes on by itself, also when the MDM can't be reached. An app that still can't be installed after three restarts shows as failed; people can try it again.

To do this without anybody's help, add **App installs at startup and their restarts** (`desktop.startup_install@1`) to a policy for Windows or Linux:

| Field | What it does |
| --- | --- |
| **Restart** | *The person restarts when it suits them* (default), or *Restart by itself, after a warning* |
| **Warning before an automatic restart** | Minutes to save open work, 5 by default. Business hours and [Ask before updates and restarts](WINDOWS-LINUX.md#ask-before-updates-and-restarts) still come first |
| **Finish before the sign-in (Windows)** | After the restart a full-screen view covers the sign-in screen until the apps are installed. It shows two progress bars: the app being installed, and all apps |
| **Install at every start (Windows)** | At every start the computer syncs first and installs the required apps and approved Windows updates that are missing, behind the same view |
| **Time limit for the progress view** | 30 minutes by default. Then people can sign in, whatever the installation does; it goes on in the background |

- With automatic restarts the computer restarts again while the system still asks for it, at most three more times. Then it stops, and the setting on the device's page says so.
- The view also goes away when the agent stops answering for a minute, so a failed installation never keeps anyone out.
- **Install at every start** doesn't hold up a start with nothing to install or without a connection: the sign-in screen stays free. When there is something to install, it installs also during business hours, because nobody works on the computer yet. If someone signs in before the sync is done, nothing covers their desktop and installs go on in the background. What fails at three starts no longer holds up a start.
- On a computer that signs in by itself the view covers the desktop while it finishes an installation after a restart. Kiosks don't show it.
- Everything here also works on Windows 7, 8 and 8.1.
- On Linux the apps finish in the background after the restart. Android apps never need one.

### Windows updates

On Windows the App Store also lists the computer's Windows updates, below the apps and under the category **Windows updates**, so people see what is coming and what was done. The list is for information: an update has no button, and MyDM and Windows install updates as your policies say.

<img src="images/windows-11-store-updates.png" alt="Drivers and Windows updates in the App Store on Windows 11, each with its own icon" width="560">

| It says | Meaning |
| --- | --- |
| **Waiting to be installed** | You approved it for this computer (`windows.updates@1`) and it isn't installed yet, for example because its deferral or business hours still hold it |
| **Installing…** | MyDM downloads or installs it now |
| **Failed**, with Windows' error number | It didn't work, and wasn't installed since. Shown for 30 days |
| **Installed** | The 20 updates installed last, by MyDM, Windows Update, WSUS or a person |

- The icon says what an update is for: security, a new version of Windows, .NET, virus protection, a driver, or anything else.
- The filter **Updates** has the updates that wait or failed. The search finds updates by their name.
- An update nobody approved isn't listed. The console shows those on the device's page.
- The agent reads Windows' update history every six hours, and after it installed an update itself.

### History

**History** in the App Store lists what was installed, updated and removed on the device in the last year, newest first, and what didn't work, with the reason. The search box searches it too. Every platform's store has it.

| Windows 10 and 11 | Android |
| --- | --- |
| <img src="images/windows-11-store-history.png" alt="The History page of the App Store on Windows 11" width="560"> | <img src="images/android-store-history.png" alt="The History page of the App Store on Android" width="180"> |

The store window for Windows 7 and 8 has it as the last entry of the list beside the search box (seen here on Windows 11):

<img src="images/windows-older-store-history.png" alt="The history in the older App Store window" width="760">

- It has the apps people chose in the store and the apps, drivers and firmware your policies install. Those say **Managed by your organization**. On Windows it also has the Windows updates of the last year, except virus definitions, which come several times a day.
- It also shows apps that updated themselves or were removed by hand, as long as a policy offers or requires them.
- The common reasons for a failed install are in the user's language, in the list and in the history: for example no free disk space, another installation running, or the installer's error number. What the installer itself printed follows unchanged, and a rare reason stays in English. The console shows the full English text.
- It starts when the device gets the agent version that has it. What was installed before is not listed, except Windows updates, which come from Windows' own update history.
- It stays on the device: the console doesn't show it, and it never says who asked for an app.
- With **Show settings** off in the policy's **Agent app on the device** setting, it lists only what people chose in the store.

### Android

The app store screen of the MyDM app. It shows one page for phones and a grid on tablets.

| | Store | Install in progress |
| --- | --- | --- |
| Android | <img src="images/android-store.png" alt="Android app store" width="180"> <img src="images/android-store-installed.png" alt="Android app store after the install" width="180"> | <img src="images/android-install-progress.png" alt="Android install progress notification" width="180"> |

### App Store icons

Apps without an icon of their own show their category's icon: MyDM brings twenty-three (apps, office, development, graphics, media, internet, communication, security, utilities, education, games, science, AI and machine learning, business, health, travel, shopping, weather, sports, books, file transfer, cloud storage, remote control) and picks one from the words of the app's category, so "Developer tools" gets the development icon and an unknown category the general apps icon. They come in six sets, chosen per group under **App Store icon set** in the policy's **Agent app on the device** setting (`mdm.agent_ui@1` `store_icons`), where each set shows sample icons: **iOS** (flat rounded tiles with soft gradients), **iOS classic** (glossy rounded tiles), **Windows 7** (glossy shapes in several colours and gradients), **Metro** (flat square tiles), **Windows 11** (soft Fluent shapes), **Material** (tonal circles, as Android's themed icons), and one set per Linux desktop: **GNOME**, **KDE Plasma**, **Xfce**, **Cinnamon** and **MATE**, each in that desktop's own icon style, **Windows 3.1** (pixel icons in 16 colours) and **Comic** (hand-drawn marker outlines, in the spirit of Comic Sans) **Wacky** (a cartoon person acting the icons out) and **Blocks** (blocks with the symbol built from little cubes). Under **Own icons** in the same setting you can replace any icon with a picture of your own (a square PNG up to 512 KB), for example your company logo as the App Store icon or a category's icon; it applies to the groups the policy is assigned to. **Own icon package** takes a whole set of your own (a `.mdmicons` file): download a built-in set with **Download as a package** under it in the picker, change the pictures you want, and upload the result; publish an updated package to change the icons again. Every icon and its name: [overview](design/icon-styles.md#overview-of-every-icon). **Automatic**, the default, suits each device: the Windows 7 set on Windows 7, Metro on Windows 8 and 8.1, Windows 11 on Windows 10 and 11, on Linux the set of the desktop the person uses (GNOME for desktops without their own), and Material on Android. How each style is drawn: [Icon styles](design/icon-styles.md).

Drivers, firmware and Windows updates show what they are for, in the store and in its history: a graphics card, a network adapter, a loudspeaker, a hard disk, a printer and so on, by the driver's class. Firmware for the computer itself shows a chip. These icons come in every set and carry no maker's logo.

### Unapproved apps and requests

The store opens from **Open App Store** in the tray menu (the menu never lists apps) and shows every
app you offer, installed or not, with search, **All / Installed / Available / Updates** and
categories. Where a policy allows it, people can also list **unapproved apps** from your feeds and
request one; the requests wait under **Apps → Catalog → App Store requests**. Details:
[Windows and Linux: App store](WINDOWS-LINUX.md#app-store),
[Android: Apps](ANDROID-MANAGEMENT.md#apps).

Well-known apps among them show the icon that comes with MyDM, as they do once approved; the others
show the picture for their kind of app.

A request for an unapproved app (`store_requests.state`, `mdm-api/src/store_requests.rs`):

```mermaid
stateDiagram-v2
  direction LR
  [*] --> pending: user picks Request and says why
  pending --> approved: Approve tracks the package
  pending --> denied: Deny, with a note the store shows
  approved --> [*]: version passes quarantine and approval, then Add to a policy
  denied --> [*]
```

Every pending request for the same package is decided together.

**App store requests** have a **Category** list once the feed's offline catalogue gives any of the
requested packages a category (the Package browser's categories; others under **Other**).
`GET /api/v1/store-requests` carries it as `category` (`null` when there is none).


<p>
<img src="images/windows-7-store-requested.png" alt="Unapproved apps from the Chocolatey feed on Windows 7, one requested" width="49%">
<img src="images/console-store-requests.png" alt="App store requests in the console" width="49%">
</p>

## More detail

- [An installer from its address](WEB-ADMIN.md#from-an-address): for an app no feed offers. It is
  downloaded once; new versions are not followed.
- [The web admin console](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step): approving a
  version, offering it in a policy, uploading APKs and assigning the policy, step by step.
- [Windows and Linux devices: App store](WINDOWS-LINUX.md#app-store): the store app, how the agent
  installs a requested app, and [install progress](WINDOWS-LINUX.md#install-progress) on each desktop.
- [Managing Android devices: Apps](ANDROID-MANAGEMENT.md#apps): the Android app store, silent
  installs, and apps from F-Droid and Google Play.

### winget and GitHub's request limits

GitHub limits how many requests one address may make. When it answers "too many requests", staging waits a few seconds and tries again; if GitHub asks for a longer wait, the version shows the error "the server is limiting requests" and staging tries again at a later check. To raise the limit, give the winget feed a GitHub token (a fine-grained token with read access to public repositories is enough): staging then reads the manifests through GitHub's API under the token's own limit.
