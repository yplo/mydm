# App store management

MyDM gives every managed device a company app store: you choose which apps are offered, and the
people using the device install them when they need them, without admin rights. This guide shows
where apps come from (Chocolatey, NuGet and winget for Windows, apt repositories for Linux, F-Droid
and Google Play for Android), how to search for them and add them, and what users see on each
platform while an app installs.

## Contents

- [How an app reaches the store](#how-an-app-reaches-the-store)
- [Adding feeds](#adding-feeds)
- [Finding apps](#finding-apps)
  - [Type ahead in the allow list](#type-ahead-in-the-allow-list)
  - [Searching a Chocolatey or NuGet feed](#searching-a-chocolatey-or-nuget-feed)
  - [Searching winget](#searching-winget)
  - [Searching an apt repository](#searching-an-apt-repository)
  - [Searching F-Droid](#searching-f-droid)
  - [Adding Google Play apps](#adding-google-play-apps)
  - [Pasting a list](#pasting-a-list)
- [Tracking, approving and offering](#tracking-approving-and-offering)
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
| F-Droid repository | Android | Nothing for f-droid.org (its key fingerprint is filled in); for another repository its address and the SHA-256 fingerprint of its signing key as the repository publishes it |

![Adding the Chocolatey community feed](images/web-store-1-feed-chocolatey.png)

![Adding Debian 12 as an apt repository](images/web-store-2-feed-apt.png)

Staging is the only part of MyDM that reaches the internet. For an apt or F-Droid repository it
reads the whole signed index (Debian 12 main: 63,436 packages; f-droid.org: about 5,000 apps) and
checks its signature before it lists anything; the tab then shows how many packages it holds and
when the index was read. Feeds can go through a proxy (per feed, or staging's default).

Google Play needs no feed: Play apps are added by package name (see
[Adding Google Play apps](#adding-google-play-apps)).

## Finding apps

Open **Package browser**. The **Allow list** box at the top collects the apps you pick; under
**Packages** each feed has a tab, plus **Google Play** and (once a Windows update catalog is
imported) **Windows Update products**.

### Type ahead in the allow list

Type two or more letters into **Type an app name or package ID**: the box suggests apps as you type,
from what the server already knows:

- packages in the apt and F-Droid indexes it has read (names and package IDs that **start with** what
  you typed),
- packages a feed search found in the last day, apps you already track, and app names devices report
  as installed (names and IDs that **contain** what you typed, so `zip` finds NanaZip and 7-Zip).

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

The box never asks a feed itself. Chocolatey, NuGet and winget packages appear in it only after a
search of that feed (below) or once devices report them installed; apt and F-Droid packages are
there as soon as staging has read the index.

### Searching a Chocolatey or NuGet feed

On the feed's tab, type a word and press **Search** (or leave it empty to list everything, 40 at a
time). Staging asks the feed, so the answer takes a few seconds, and the feed's own search decides what
matches: `zip` on the Chocolatey community feed lists Info-ZIP, NanaZip, PeaZip,
7-Zip, 7-Zip (Install), Bandizip and more. Tick the packages you allow; each tick joins the allow
list.

![Searching Chocolatey for zip, NanaZip ticked](images/appstore-search-chocolatey.png)

Chocolatey often has several packages for one app: `7zip` (a meta package that pulls in
`7zip.install`), `7zip.install` and `7zip.portable`. Pick the `.install` package: it wraps the MSI or
EXE installer that MyDM runs silently. Packages that need more than one silent installer (unpacking
a zip, changing PATH, running scripts) stay in review.

### Searching winget

The winget community repository can't be listed or searched by part of a name: search by the full
package ID (`Publisher.App`, as `winget search` shows it), for example `M2Team.NanaZip` or
`7zip.7zip`:

![Searching winget for M2Team.NanaZip](images/appstore-search-winget.png)

### Searching an apt repository

The tab lists the repository's index straight from the server, so searches answer at once and match
anywhere in the package name: `zip` lists `zip`, `zipalign`, `zipcmp`, `zipmerge`, `zipper.app` and
more. The line above the list says how many packages the index holds, when staging read it and that
its signature was checked; **Read the index now** rereads it.

![Searching Debian 12 for zip](images/appstore-search-apt.png)

A tracked `.deb` reaches devices as an application setting; its dependencies come from the device's
own repositories.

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
`choco list`, `winget export` and `apt list` works as it is, so you can copy the apps of a reference
PC.

## Tracking, approving and offering

With the allow list filled, choose how new versions are approved (**Manual**, **Automatic after the
quarantine**, **Automatic once enough earlier versions were approved by a person**, or the default
from Settings) and click **Track N packages**. Staging fetches each package at once, converts it into
the content store and checks it. Then approve a version and offer it in the app store, as shown in
[the web admin guide](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step). Later versions follow
the app's approval setting and each group's rollout rules (automatic or manual, extra days, pinned
versions), and replace the offered version in the policy.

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
| Windows 11 | <img src="images/windows-app-store.png" alt="App store in the Windows tray menu" width="380"> | <img src="images/windows-install-progress.png" alt="Windows install progress notification with a progress bar" width="380"> |
| GNOME | <img src="images/gnome-tray-store.png" alt="App store in the GNOME top bar" width="380"> | <img src="images/gnome-install-progress-list.png" alt="GNOME install progress notification" width="380"> |
| KDE Plasma | <img src="images/kde-tray-menu.png" alt="The MyDM tray menu with App store on KDE Plasma" width="380"> | <img src="images/kde-install-progress-details.png" alt="KDE Plasma job progress with sizes" width="380"> |
| Xfce | <img src="images/linux-tray-store.png" alt="App store in the Xfce panel tray" width="380"> | <img src="images/xfce-install-progress.png" alt="Xfce install progress notification" width="380"> |
| Android | <img src="images/android-store.png" alt="Android app store" width="180"> <img src="images/android-store-installed.png" alt="Android app store after the install" width="180"> | <img src="images/android-install-progress.png" alt="Android install progress notification" width="180"> |

## More detail

- [The web admin console](WEB-ADMIN.md#from-a-feed-to-the-app-store-step-by-step): approving a
  version, offering it in a policy, uploading APKs and assigning the policy, step by step.
- [Windows and Linux devices: App store](WINDOWS-LINUX.md#app-store): the tray menu, how the agent
  installs a requested app, and [install progress](WINDOWS-LINUX.md#install-progress) on each desktop.
- [Managing Android devices: Apps](ANDROID-MANAGEMENT.md#apps): the Android app store, silent
  installs, and apps from F-Droid and Google Play.
