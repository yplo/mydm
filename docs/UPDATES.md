# Agent and server updates

How MyDM's own software is kept up to date from the console: the agents on your devices and the server container itself. Updates of the apps you deploy are in [APP-STORE.md](APP-STORE.md), Windows updates in [WINDOWS-LINUX.md](WINDOWS-LINUX.md), drivers in [DRIVER-UPDATES.md](DRIVER-UPDATES.md). Feature summary: [FEATURES.md](../FEATURES.md#updates-from-the-console); design: [agent and server updates from the console](design/agent-and-server-updates-from-the-console.md); upgrading an existing installation by hand: [UPGRADING.md](UPGRADING.md).

**Contents**

- [Two signatures](#two-signatures)
- [Where agent packages come from](#where-agent-packages-come-from)
- [Releasing an agent version to devices](#releasing-an-agent-version-to-devices)
- [Rollout of agent releases](#rollout-of-agent-releases)
  - [Rollout per group, Update now and Halt](#rollout-per-group-update-now-and-halt)
  - [Trial group, A/B test, Promote and stages](#trial-group-ab-test-promote-and-stages)
- [The same phases for apps and Windows updates](#the-same-phases-for-apps-and-windows-updates)
- [Server updates](#server-updates)
- [What a device does](#what-a-device-does)
<!-- toc:begin -->
**Contents**

- [Two signatures](#two-signatures)
- [Where agent packages come from](#where-agent-packages-come-from)
  - [Replaced packages are removed](#replaced-packages-are-removed)
  - [Switch to the image with the agents inside](#switch-to-the-image-with-the-agents-inside)
- [Releasing an agent version to devices](#releasing-an-agent-version-to-devices)
  - [Release new versions automatically](#release-new-versions-automatically)
- [Rollout of agent releases](#rollout-of-agent-releases)
  - [Rollout per group, Update now and Halt](#rollout-per-group-update-now-and-halt)
  - [Trial group, A/B test, Promote and stages](#trial-group-ab-test-promote-and-stages)
- [The same phases for apps and Windows updates](#the-same-phases-for-apps-and-windows-updates)
  - [Limit how many devices download at once](#limit-how-many-devices-download-at-once)
- [Server updates](#server-updates)
  - [After the upgrade](#after-the-upgrade)
- [What a device does](#what-a-device-does)
<!-- toc:end -->

## Two signatures

- The **publisher's agent index** (`agent-index.json` with its signature, published with every MyDM release) tells your server which agent packages exist and their hashes. Your server accepts a downloaded package only when its SHA-256 and size match the index, and the index is signed by a key pinned in **Settings → Agent packages → Publisher keys**. The index can carry a second, post-quantum signature (`agent-index.json.pq.sig`, ML-DSA-65). Once a key is pinned under **Publisher keys (ML-DSA)**, or the server image was built with one, your server refuses an index without it. If you mirror the release files or carry them to a site without internet access, copy that file too.
- Your devices don't trust the index unless you allow it ([below](#release-new-versions-automatically)). They install only an **agent release** (`agent_release@1`) signed offline with your own release key (`mydmctl keytool release-sign`, see [ADMIN-CLI.md](ADMIN-CLI.md)). The server never holds that key.

## Where agent packages come from

The [release page](https://github.com/yplo/mydm/releases/latest) has every agent: Windows 10 and later, Windows 7 to 8.1, Linux (.deb, .rpm, static), FreeBSD and Android. A file's name says its platform and processor, for example `mydm-agent-26.12.17-linux-x86_64.deb`, and the table under **Agents** lists the oldest and newest system each one is made for. The same list is in `agent-index.json` (`platform`, `arch`, `supports`), and the console shows it under **Apps → Agent packages**.

Open **Settings → MyDM updates**. **Agent packages from the publisher** lists the versions the index offers and where each package is: **Listed**, **Downloading**, **Stored**, **Download failed**, **Replaced** (hidden until you tick **Show replaced packages**), or **Bundled in the server image**.

![The Updates page](images/console-updates.png)

- With internet access, staging reads the index every 6 hours (**Check now** to read it at once) and downloads a package the first time something needs it: a device, an install script, a signed release, or **Fetch** on this page. **Download new versions at once** under Settings downloads every new version straight away.
- Without internet access, run the `-agents` image, which carries every package and its signed index, or **Upload offline bundle** (the `mydm-agents-<version>-<arch>.tar.gz` from the release page). Desktop machines get the agent and its desktop add-on together.

### Replaced packages are removed

Every release brings about 20 packages, so the nightly cleanup removes the ones newer versions replaced. It deletes the stored file and takes old versions that were never downloaded off the list. A package stays while one of these is true:

- it is the **current** version, the one install scripts, QR codes and network installs use, or a newer one;
- it is one of the **earlier versions kept** for going back (one by default);
- a device still runs that version, or an **Update now** to it isn't finished;
- a group is **pinned** to it, or it is the newest version at or below a group's pin;
- a signed release names it and no newer release for the same systems has reached every device;
- it is the last one for an older system that newer versions dropped;
- a policy or another record names its file.

Even then it goes only after a newer version has been stored for a week, so there is time to go back. Packages you uploaded yourself are never removed.

Three settings under **Settings → Agent packages** control this: **Remove replaced packages** (on), **Earlier versions kept** (1) and **Keep replaced packages for** (7 days). It doesn't depend on **Delete unused files**. **Preview** in the [cleanup report](WEB-ADMIN.md) lists what the next run would delete, and the audit log records each one as `agent_package.removed`.

To get a removed version back, tick **Show replaced packages** and press **Fetch**; it then stays for at least another week. This works while the publisher's index or the `-agents` image still offers it (the index lists the newest five versions). Without internet access and without that image, upload the release's offline bundle again.

The states of a package from the publisher (`agent_source_packages.state`, moved by staging, the download requests and `mdm_db::agent_retention`):

```mermaid
stateDiagram-v2
  direction LR
  [*] --> available: the signed index lists it
  available --> wanted: a device, script, release or Fetch needs it
  wanted --> cached: downloaded, hash and size match
  wanted --> failed: download failed
  failed --> wanted: asked for again
  available --> superseded: replaced before anyone needed it
  failed --> superseded: replaced
  cached --> superseded: replaced, file deleted
  superseded --> wanted: asked for again
  superseded --> available: needed again after a settings change
```

### Switch to the image with the agents inside

An installation on the plain image can move to the `-agents` image of the same or a newer release at any time. It is the same server with one more layer, so the database, settings, keys and devices stay as they are, and no variable, secret or port changes.

1. **Check that the tag exists** on [Docker Hub](https://hub.docker.com/r/yplo/mydm/tags): `<version>-agents` is published with the GitHub release, some time after the plain `<version>` image.
2. **Never pick an older release than the one you run** (the console's **About** page shows it). On a server that follows `main`, wait for an `-agents` image of that release or a later one. Look up which version `latest-agents` is before you use it; naming the version is safer.
3. **Back up** the database and the env file ([UPGRADING.md](UPGRADING.md) lists what each release changes).
4. **Change the tag.** Where the compose file reads `image: docker.io/yplo/mydm:${MDM_VERSION}`, that is one line in the env file, for example `MDM_VERSION=26.12.16-agents`. With `deploy/compose.yml`, which names a local image, set `image:` to `ghcr.io/yplo/mydm:${MDM_VERSION}` or `docker.io/yplo/mydm:${MDM_VERSION}` first.
5. **Pull and start:** `docker compose --env-file mdm.env pull`, then `docker compose --env-file mdm.env up -d`.
6. **Check** under **Settings → MyDM updates**: the packages of that version are listed. **Fetch** on one turns it to **Stored** within a minute, without internet access. The container's log says `bundled agent packages registered`, or `bundled agent index not used` with the reason.

What runs by itself: at its start the server checks the bundled index against the publisher's pinned key and registers the packages. A package that was still waiting for its download is taken from the image instead; one that is already stored stays as it is. Devices notice nothing, and agents update only as your rollout settings say. Staging may stay connected: it is still needed for app feeds, drivers and Windows updates, and it finds agent versions newer than the bundled ones.

**Later updates:** change the tag to the next `<version>-agents`. The host updater (`deploy/mdm-host-update.sh`) installs the plain image named in the signed index, so after such an update set the `-agents` tag again if you want the agents bundled.

**Going back:** set the plain tag of the same version and start again. Packages already stored stay; those known only from the image can't be fetched until you use the `-agents` image again or upload the offline bundle.

## Releasing an agent version to devices

1. Sign the release offline: `mydmctl keytool release-sign --from-index …` (or with explicit packages and `--os` limits for releases that drop an older OS).
2. Open **Apps → Agent packages** and choose **Add a signed release**. The server checks it as devices will and downloads the packages it names.
3. It rolls out by the rules below. To send it at once, pick the version and a group (or **Every group**) under **Update agents** on the same page and choose **Update now**. Its state is under **Agent releases** on the Updates page.

**Update agents** shows which agent versions are in use and how many Windows, Linux and FreeBSD devices are behind. While the newest listed version has no signed release, it shows the signing command with your tenant ID filled in. **Agent packages** below it lists what is on the server and what the publisher's index offers but nobody has needed yet (**Listed**, with **Fetch**), so a new server's list isn't empty.

![Agent packages and Update agents](images/console-agent-packages.png)

A demo server (`MDM_DEMO=1`) has made its release key already: sign on the server itself with `podman exec <container> mdm-keytool release-sign --key /var/lib/mdm/demo-offline-keys/release-1.json …`. A real server never holds this key.

The first time, you also need a release key: make it offline with `mydmctl keytool release-key-new --version 1 --out release-1.json`, paste the line it prints (the public half) under **Settings → Signing keys → Register release key**, then download the draft key manifest, sign it offline, upload it and **Activate** the key. The console refuses the key file itself, which holds the private half.

### Release new versions automatically

With **Settings → Agent updates → Release new versions automatically** (Owner only, off by default), new agent versions go out without a release signed by you. Devices then check the signature MyDM's release run on GitHub makes on the publisher's index, with MyDM's publisher key that every agent since 26.12.31 carries. Turning the setting on is the only step: no offline signing, and no private key is added anywhere. Your offline trust root is still needed for root CA and key manifest changes, and it can turn the built-in key off at any time (below).

**What you give up:** your signature on each version is the last check that no one else can pass. With this option, whoever takes over MyDM's GitHub repository and its index key could run software with full rights on all your devices. The wait gives you time to press **Halt**, and a trial group limits who gets a version first. The automatic halt notices agents that fail, not a harmful one that works.

**Turn it on**

1. Update the server and send your devices one more agent version signed by you, 26.12.31 or later: the first one that carries MyDM's publisher key. **Agent releases** on the Updates page says how many devices still need it.
2. Turn on the setting. It stays off with the reason while something is missing (the server hasn't read the publisher's index yet, or your releases need your own ML-DSA-65 signature).

   ![Release new versions automatically under Settings, Agent updates](images/console-auto-release-setting.png)

Agents older than 26.12.31 take automatic versions only when your key manifest lists the publisher's key: **Settings → Signing keys → Add the publisher's key**, download the draft, sign it offline with `mydmctl keytool manifest-sign --key root-1.json --in draft.json --allow-publisher index-1:qGbmCcsVCRl6n3nFc4AFNnZqDm1fhc3khoPTca6geGk --out signed.json` and upload it. That step is no longer needed once they run 26.12.31.

**What happens then:** the server queues the newest version of the index, downloads its packages and waits (**Wait before an automatic release**, 24 hours, counted from when the server found the version). Then it follows the rules below: groups, pins, trial, stages, **Update now** and **Halt**. If the publisher replaces the packages during the wait, the wait starts again; if they take the version back, it is halted. An index without all desktop add-ons is not released.

![An agent version released automatically, waiting to start, with Halt](images/console-auto-release.png)

**Turn it off:** switch the setting off, and automatic versions are offered to no one from then on. To make devices refuse them whatever the server says, add the publisher's key under **Signing keys** if it isn't there, revoke it, and sign and publish the new manifest offline: devices then refuse that key also where it is built into them.

**With a publisher key pinned under Publisher keys (ML-DSA)**, or built into the image, an automatic version needs both signatures of the index. An index the server read before that key was pinned counts only once **Check now** has read it again with its second signature; until then the versions taken from it stop. Your devices check the first signature, the server checks both.

**With two admins for key operations**, a second Owner approves adding the publisher's key and the manifest that lists it (only needed for agents older than 26.12.31).

**Not possible** while agent releases need your own ML-DSA-65 signature on this server: an automatic release doesn't have one. Android devices get their agent another way and aren't affected.

## Rollout of agent releases

**Settings → Agent updates** sets the default: **Automatic** (with **Wait before the first devices update** and **Spread the rollout over** a number of days, the same devices first every time), **Manual (Update now only)**, or **Paused**. A device is never offered a version older than the one it runs.

### Rollout per group, Update now and Halt

- **Rollout per group** overrides the default for one group: its own mode, an **Extra wait (hours)**, or **Stay at or below version** (a pin).
- **Update now** sends a version to a group at once with the `update_agent` command; the group's devices update in their next round.
- **Halt** stops a release everywhere (**Resume** starts it again). A release is also halted by itself when more than **Halt when failures exceed** of the devices that tried it rolled back.

From the command line: `mydmctl agent-updates` ([ADMIN-CLI.md](ADMIN-CLI.md#what-it-covers)).

### Trial group, A/B test, Promote and stages

Optional phases under **Settings → Agent updates**, shown per release in the **Rollout** column:

```mermaid
stateDiagram-v2
    [*] --> Waiting: published (wait before the first devices)
    Waiting --> Trial: trial group set
    Waiting --> Gradual: no trial
    Trial --> AB: trial passed (time and devices)
    AB --> Promote: Promote by hand
    AB --> Gradual: A/B time over
    Promote --> Gradual: an admin presses Promote
    Gradual --> Everyone: last stage or spread over
    Trial --> Halted: too many rollbacks
    AB --> Halted: too many rollbacks
    Gradual --> Halted: too many rollbacks or Halt
    Halted --> Gradual: Resume
```

- **Trial group**: a device group, picked from the list, that gets every release first, for **Trial lasts** hours on at least **Trial devices needed** devices.
- **A/B test**: a share of the fleet (B) gets the release while the rest (A) stays, for **A/B test lasts** hours.
- **Promote by hand**: after the trial and the A/B test, nothing moves until you press **Promote** (or **Roll out now** to skip the rest).
- **Gradual stages**: shares of the fleet in steps (e.g. `5,25,50,100`) over the spread days; empty means a share that grows every hour.

## The same phases for apps and Windows updates

**App and Windows update deployment** on the same page applies the trial, A/B test, Promote and stages to approved app versions (per device group, **Settings → App deployment**) and to approved Windows updates (per device, **Settings → Windows update deployment**). With no option set, an approval goes to everyone at once, as before. The automatic halt compares the compliant share of B with A, or (Windows updates) counts failed installs.

### Limit how many devices download at once

The phases above decide which devices get a version. They don't stop a whole group from fetching the same installer in the same minute. If that fills a site's line, limit it:

- For every group: **Settings**, setting **Package downloads at once per group**. **Package downloads at once** limits the whole server in the same way.
- For one group: open it under **Groups** and fill in **Downloads at once**, for example 3 for a site on a slow line. Empty means the server's setting, 0 means no limit.

Both are off until you set a number. With a limit, the other devices show the app as pending with "waiting for its turn to download", keep everything else up to date, and ask again after about two minutes (`devices.busy_retry_secs`). No device waits longer than 6 hours for a file.

Apps someone asks for in the App Store, critical apps and **Force now**, Windows updates and agent updates never wait. Downloads from a branch site's edge don't count. Devices with an older agent are always served, so the limit works fully once the agents are updated.

## Server updates

The server can't replace its own container. When the index lists a newer server image, **Server** on the Updates page shows it; an Owner approves it (or **Settings → Server updates** approves automatically at a set hour). A small updater on the container host, [`deploy/mdm-host-update.sh`](../deploy/mdm-host-update.sh), notices the approval within a few minutes, backs up the database (and stops there if that fails), pulls the approved image by its digest, restarts the server, and goes back to the previous image if the new one doesn't start. Install it on the host as its README section says; without it, update by hand as [UPGRADING.md](UPGRADING.md) describes.

If you update by hand while an approval is still waiting, the approval is closed as **superseded** when the new version starts: the updater never installs a version that isn't newer than the running one. An approval's status (`server_update_requests.status`, moved by `set_server_update_status`):

```mermaid
stateDiagram-v2
  [*] --> approved: Owner, or the set hour
  approved --> started: updater begins
  approved --> cancelled: Cancel, or a newer approval
  approved --> superseded: server already runs it or newer
  started --> done: new version runs
  started --> failed: backup or download failed
  started --> rolled_back: new version did not start
  started --> superseded: server runs a newer version
```

### After the upgrade

The first start of a new server version is recorded. Owners and Admins then see a banner on every console page until one of them has read the upgrade notes: **Settings → MyDM updates → After the upgrade** shows the version that ran before and this one, the notes of every release in between (from [UPGRADING.md](UPGRADING.md), built into the server), and checks of what an upgrade may leave for you to do, such as a missing signing key, a root CA hash in `MDM_CA_SHA256` that no longer matches, or a setting locked by a variable that is gone. **Fix it** beside a check opens the exact place in Settings: a section with that check's name, what is wrong, what its **Fix it** button changes, and the button. Where no button can do it, because the value is in the server's environment file or a key is made offline, the link reads **What to do** and the section gives the steps. Each section stays at the top of its Settings page until the check passes. **Done, I've read the notes** records it (audited as `upgrade.acknowledged`); **Later** hides the banner until the next sign-in. The banner comes back while a check needs attention. Going back to an older release shows the notes of the releases being undone.

![The Fix it section of the check "Certificate authorities name your organization", above the certificate authorities in Settings](images/console-fix-it.png)

## What a device does

At most once an hour the agent asks, during a sync, which release is offered to it (`/device/v1/agent-release`), checks the release's signature with your release key (or, for an automatic release, the index's signature with the publisher's key you allowed) and the package's hash, installs it, and keeps a rollback watchdog: if the new agent can't sync within its time, the previous one is put back and the device reports the rollback, which counts towards the automatic halt. Installs follow the group's [business hours](WINDOWS-LINUX.md) where a policy sets them. Agents built into a Yocto image never update themselves ([yocto/README.md](../yocto/README.md)).

After an update (or a rollback) the first sync does in one go what otherwise waits for its turn: the device reports its new version with the capabilities and setting types it supports, asks for its whole policy again and applies what the older agent couldn't, reads which API versions the server serves, and tests its compliance profiles. So the console shows the new version within a minute or two. Agents before this release send their version with the next inventory, up to 6 hours later.
