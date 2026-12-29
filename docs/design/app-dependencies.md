# App dependencies

Spec of 12 Dec 2026, asked for by the owner that day ("make the UI easy to use; also handle cases where the dependencies change, or past versions without such a capability"; Linux packages must install offline with their dependencies). Being built on branch `feature/app-dependencies`. It extends [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md) ("Upstream updates"). Open work is in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [How it works in one paragraph](#how-it-works-in-one-paragraph)
- [What a version needs](#what-a-version-needs)
- [When dependencies change](#when-dependencies-change)
- [Versions and apps from before](#versions-and-apps-from-before)
- [Tracking and approval](#tracking-and-approval)
- [The setting: `mdm.components`](#the-setting-mdmcomponents)
- [On the device](#on-the-device)
- [Linux packages](#linux-packages)
  - [Alpine](#alpine)
- [API and permissions](#api-and-permissions)
- [Console](#console)
- [Failure cases](#failure-cases)
- [Exit tests](#exit-tests)
<!-- toc:end -->

## Why

Many packages need others: Chocolatey and winget packages the Visual C++ or .NET runtimes, Linux packages a set of libraries. Until now a Chocolatey version with a dependency stopped in review ("track it as its own app first") every time, a winget dependency was recorded but shown nowhere, and a `.deb` or `.rpm` found its libraries only in the repositories the device itself could reach. MyDM has no mirror of a distribution's repositories, so on a device without the internet such an installation failed.

## How it works in one paragraph

Every version of a tracked app keeps the list of what it needs, as its feed states it. MyDM links each need to a tracked app, offers to track the missing ones in one click (or does so by itself), and puts the approved package of each into the app's own setting as **components** (`mdm.components`). The device installs the components it lacks first, then the app. There is nothing to add to a policy, to put in order or to clean up by hand: a version that needs something else brings a different list with it.

```mermaid
sequenceDiagram
  participant F as Feed
  participant S as mdm-staging
  participant A as mdm-api
  participant D as Device
  S->>F: new version of the app
  S->>A: version with its dependencies
  A->>A: track what is missing (if chosen)
  S->>F: the dependency's versions
  A->>A: quarantine, approve dependency, then the app
  A->>D: signed policy, app with its components
  D->>D: install missing components, then the app
```

## What a version needs

- Chocolatey and NuGet: the `.nuspec`'s dependencies with their version ranges (`1.0`, `[1.0]`, `[1.0,2.0)`).
- winget: the `PackageDependencies` of the installer MyDM picked (not of the installers for other processors), with `MinimumVersion`.
- apt, dnf and Alpine: `Depends` and `Pre-Depends`, `requires`, or `D:`, resolved to packages by staging ("Linux packages" below).

Each need of a Chocolatey or winget version has one state, worked out whenever it is looked at and never stored, so it is right as soon as something is tracked or approved:

| State | Meaning | What to do |
| --- | --- | --- |
| `ready` | Tracked, and an approved version fits the range | Nothing |
| `waiting` | Tracked, no approved version fits yet (quarantine, review, or only older versions) | Wait, or approve it |
| `untracked` | Known only by name | **Track** |
| `blocked` | On the blocklist | Unblock it, or choose **Not needed** |
| `not_needed` | An admin said devices have it another way | Nothing |
| `helper` | Only Chocolatey itself uses it (`*.extension`, `*.hook`, `chocolatey`, `KB…`): MyDM never runs Chocolatey's scripts | Nothing |

A need is met by the tracked app with the same package ID on the same feed; otherwise by a tracked app of the same family on another feed (`schema/app-families/known.json`: winget's `Microsoft.VCRedist.2015+.x64` and Chocolatey's `vcredist140` are the same runtime), as long as both are for the same platform. When nothing is tracked yet and the family is known on winget and a winget feed exists, **Track** takes winget's package: Chocolatey's runtime packages run scripts that MyDM can't convert.

## When dependencies change

- **Added, or a higher minimum**: the new version waits (status `ready`, "waiting for: …") until the need is met. Automatic approval goes on by itself then. With **Track dependencies automatically** on, the new one is tracked without anyone doing anything.
- **Removed**: the next rollout of the app no longer carries the component. Devices keep what is installed, because other programs may use it. The tracked app stays until an admin untracks it; its page says which apps need it.
- **A newer approved version of a dependency**: goes into the apps that carry it with the next rollout round, under the same group rules (automatic, extra days) as the app.
- **Two apps that exclude each other** (one needs the runtime below 6, the other 6 or later, and the two can't be installed side by side): the app's page, the **Add to policy** dialog and **Readiness** (in the policy editor, against the apps the policy's groups already get, and on a device's Effective policy tab, over everything it gets: `app_conflicts` in `POST /api/v1/readiness` and `GET /api/v1/devices/{id}/readiness`, from `Index::conflicts_among`) name both apps and what each needs. It is a warning only, never holding back a publish: devices keep the newer one, and many apps run with a newer version than they state. Versions that live side by side (.NET 6 and 8) are packages of their own and never conflict.
- The app's page shows per version what was added, removed or raised compared with the version before.

## Versions and apps from before

- **Versions without a record** (converted before dependencies were kept, uploaded by hand, or from a feed that has none) say "Not recorded", never "missing". They are approved and rolled out as always.
- **A gap that was already there** doesn't stop updates. When the version approved last needed the same thing, or has no record, a new version with the same unmet need goes on with a warning. Only a need that is new compared with the last approved version holds automatic approval.
- **Review notes** "depends on …: track it as its own app first" of stored versions are removed by the migration; a version that waited for nothing else goes back to quarantine, and from there the usual way.
- **Policies** that hold an app don't change on upgrade. An app gets its components at its next rollout; **Add it now** on the app's page does it at once, without changing the version. apt and dnf versions approved before get their packages with **Add its packages**.
- **Older agents** ignore `mdm.components` and install the app as before. Nothing becomes non-compliant by it.

## Tracking and approval

- `app_sources.track_dependencies`: the engine tracks what an app needs, on the same feed, with the app's approval mode and quarantine, and their dependencies in turn. On for apps tracked from now on (a tick box when tracking), off for existing ones. At most 30 new tracked apps come from one app.
- `app_sources.ignored_dependencies`: package IDs marked **Not needed**.
- Tracking never installs anything by itself, and a dependency goes through its own quarantine, malware scan and approval like any app.
- **Approve** of a version with unmet needs stays possible. **Approve with what it needs** also approves the newest fitting version of each tracked dependency that only waits for a decision; one that needs review for another reason is left alone and named in the answer.

## The setting: `mdm.components`

Additive, optional, in `desktop.applications@1`, `desktop.store_app@1` and `desktop.app_upgrade@1`:

```json
"mdm": {
  "sha256": "…", "app_id": "…",
  "components": [
    { "name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)",
      "format": "exe", "version": "14.44.35211.0", "at_least": "14.0",
      "install_args": ["/install", "/quiet", "/norestart"],
      "detect": { "display_names": ["Microsoft Visual C++ 2015-2022 Redistributable (x64)"], "match": "prefix" },
      "mdm": { "sha256": "…", "size": 1, "app_id": "…", "architectures": ["x86_64"] } }
  ]
}
```

The order is the order of installation: a component's own dependencies stand before it. The server fills the list whenever it adds an app to a policy or rolls a version out, and checks every hash at publishing as it does for the app. At most 64 components.

Components live inside the app's setting, not as settings of their own, because an app and what it needs must move between versions together, also in rollbacks, pinned groups and gradual rollouts, and an app store app should bring its runtime only when somebody installs it.

## On the device

1. A component counts as present when the program is installed in version `at_least` or later. Without `at_least` any version counts. A newer one is left alone and never replaced by an older one.
2. Only what is missing is downloaded.
3. Missing components are installed in order, through the same paths as apps: processor check, business hours, install trace, app origin. A component for another processor is left out.
4. If a component fails, the app isn't installed: the setting is `failed` with the component's name. While one is being downloaded or held, the app is `pending`.
5. An installer that reports success but can't be found afterwards counts as installed and isn't run again until the policy brings another package.
6. If an installed app's component disappears, it is put back at the next round.
7. Components are never removed with the app.

The signed install plan (contract §38) covers components through the app's item.

## Linux packages

MyDM is not a mirror of apt, dnf or Alpine repositories and doesn't change the devices' repository lists. For each new version of a tracked package:

1. Staging works the **set** out from the signed indexes it already checks: the package, what it needs, what those need, and so on, choosing among alternatives and virtual packages as apt and dnf do (first alternative that exists; the package of that name before one that provides it). It looks in the app's feed and in the other feeds of the same distribution release and processor, so a vendor's repository finds its libraries in the distribution's. Nothing comes from a repository that isn't signed, unless the app itself does. Packages every installation has (`Essential: yes`, priority `required`) are left out.
2. A set is for **one distribution release** (`noble`, `bookworm`, `el9`): a library of Ubuntu 24.04 must never reach Debian 12. A distribution's feed is for its own release; for a vendor's feed that serves every release, staging makes a set for each release the Linux devices of this installation run (at most 6).
3. The files are downloaded, checked against the signed index, scanned with ClamAV, and kept with the version, at most 300 packages and 2 GB per set. The set is fixed then, and **one approval covers the app and its set**; the app's page lists it with sizes. A package the scan finds malware in is left out, and the version is rejected where the scan setting is `block`.
4. Something nothing provides, or a set above the limits, is **shown on the app's page and doesn't hold the approval**: devices depend on their own repositories for it, as before.
5. The device picks the set of its own release, compares it with what is installed, and downloads only what it lacks or has too old. A set holds what an empty system would need, so each package says who needs it, from which version on, and what else would do (`needed_by`): the device starts at the app and takes a package only when something it is about to install needs it and nothing installed does the same job (another mail server, another language pack). It installs the app together with these in one `apt-get` or `dnf` transaction, with every repository switched off. If that can't work (for example because the device holds a library from another source), it installs the app alone with its own repositories, as agents did until now, and reports what the package manager said.

In the setting (additive, optional):

```json
"mdm": {
  "sha256": "…",
  "package_sets": [
    { "release": "noble",
      "packages": [ { "name": "libpcre2-16-0", "version": "10.42-4ubuntu2", "needed_by": { "app": { "at_least": "10.22" } },
                      "sha256": "…", "size": 205000 } ] }
  ]
}
```

A version's set has three states:

```mermaid
stateDiagram-v2
  [*] --> recorded: staging converts a new version
  [*] --> not_recorded: converted before MyDM kept sets
  not_recorded --> requested: Add its packages
  recorded --> requested: Work out again
  requested --> recorded: staging's next round
```

`requested` is `app_upstream_versions.packages_requested_at`. A set worked out again for a version groups already have reaches them in the next rollout round where the group's rule is automatic, and with **Roll out** where it is manual; a device that has the app installed isn't touched by it.

A full mirror (repositories served by MyDM, system updates from it) is a separate project: `TODO.md`, phase 7.

### Alpine

`linux.apk_package@1` carries `mdm.package_sets` like the desktop settings (contract §46.2). What differs (`mdm_core::apk_pkg`, `mdm_feeds::closure`, `mdm-staging/src/package_sets.rs`, agent `package_set.rs`):

- **Release and processor.** A set is for `alpine3.23` or `alpine-edge`, taken from the feed's address, and names its `architecture`, because an app for every processor (`noarch`) still needs packages for one. A `latest-stable` address changes its release every half year, so nothing is worked out from it and the app's page says so. Only `ID=alpine` counts: a derivative has packages of its own.
- **Choices follow apk.** Dependencies mostly name what packages provide (`so:libz.so.1`, `cmd:git`, `pc:x`). The newest version of what is asked for wins, then the highest `provider_priority`. What packages provide without a version or a priority (`mta`) is for a person to choose: it is listed as missing. Packages every Alpine system has (`musl`, `busybox`, `apk-tools`, …) are left out.
- **`install_if`.** Only a service's start scripts (`nginx-openrc`) are brought along, for devices that have OpenRC (`only_with`); documentation, translations and shell completions aren't.
- **Checks.** The index gives a checksum of a part of each file, so `alpine::verify_package` ties the whole file to the signed index before its SHA-256 goes into the set. The device then checks that SHA-256.
- **On the device** each dependency is compared as it is written (`asks`) with what is installed and what that provides, since a newer library may no longer provide what is asked for. A set that would replace a newer package, or one held at another version in `/etc/apk/world`, isn't used at all.
- **One command:** `apk add --no-network --repositories-file /dev/null` with the app's file and all others. apk puts every file it is given on the list of what the device wants, in exactly that build. The agent therefore notes the packages and their earlier entries first (`apk-members.json`), and afterwards takes them off the list again, or puts the earlier entry back; a round that was interrupted is finished by the next one. The device's own updates can then move the libraries, and apk removes them with the last app that needs them. Packages that aren't in the note are never named.

## API and permissions

| Route | Permission | What |
| --- | --- | --- |
| `GET /api/v1/app-updates/sources/{id}/dependencies` | `app.view` | Needs per version with state and changes, the tracked apps that need this one, the groups that have the app without its components; for apt, dnf and Alpine the sets per version |
| `POST /api/v1/app-updates/sources/{id}/dependencies/track` | `app.feed.manage` | Track the named needs, or all missing ones |
| `PATCH /api/v1/app-updates/sources/{id}` | as today | New optional fields `track_dependencies`, `ignored_dependencies` |
| `POST …/versions/{v}/approve` | as today | New optional field `with_dependencies` |
| `POST …/rollout` | as today | New optional field `components_only`: groups get the components and keep the version they have |
| `POST …/versions/{v}/packages` | `app.update.approve` | apt, dnf and Alpine: work the sets out again |

Blocked packages are never tracked this way. Everything is audited (`app_source.create` with `needed_by`, `app_source.update`, `app_update.approve`, `app_update.rollout`, `app_update.packages_requested`).

## Console

- **Tracking**: "Also track what it needs" is ticked; the dialog says nothing else.
- **The app's page** has a **What it needs** section: one line per need with a state in plain words and at most one button, and **Track what's missing** on top when something is. "Needed by" lists the other way round, and what changed since the version before stands next to each need.
- **Older versions** are under **Other versions** in the same section; one without a record says so.
- **apt, dnf and Alpine apps** show the packages per distribution release with their size, the list on opening it, and one button: **Work out again**, or **Add its packages** for a version from before.
- The tracked apps list marks apps that wait for a dependency.

## Failure cases

| Case | Result |
| --- | --- |
| The feed doesn't have the dependency | It is tracked and shows the feed's error; the app keeps waiting and names it |
| Two packages need each other | Each is taken once; the app comes last |
| Ranges that contradict each other | No version fits both: `waiting`, with the range shown |
| The dependency is untracked, rejected or withdrawn later | Policies keep the component they hold; the next version of the app waits |
| A newer dependency is on the device | Left alone |
| The device's version of a library is older than the set's, and the app needs something only the newer one has, without the package saying so as a version | dnf or apt refuses, the device's own repositories are tried, and the report names what is missing |
| The device has another package that does the same job | That one stays, and the set's isn't downloaded |

## Exit tests

- Staging and API: a Chocolatey app whose second version adds a dependency and whose third drops it; automatic approval holds and goes on; policies get and lose the component; an app with a known gap keeps updating.
- Agent: order, newer version present, failure, undetectable component, older server without the field.
- Linux: a set from two signed test repositories, and `server/deploy/lab-linux-appdeps-test.py`: Midnight Commander from the real Ubuntu 24.04 and Rocky 9 repositories on containers whose repository lists are deleted (32 of 32, 13 Dec 2026).
- Alpine: a set from two test repositories (`mdm-staging/tests/app_dependencies.rs`), with a file that isn't the one its index means and a second release beside it. No run on a real Alpine system yet.
- Windows: `server/deploy/lab-win-appdeps-test.py` on the Windows 11 VM without any Visual C++ runtime: KeePassXC from Chocolatey, its `vcredist140` tracked by itself from winget's `Microsoft.VCRedist.2015+.x64`, one approval with what it needs, **Add to policy**, the runtime installed before the app, `keepassxc-cli` runs, compliant at the next round, the app removed when dropped and the runtime kept (16 of 16, 14 Dec 2026). Microsoft's 14.52 runtime calls itself "Microsoft Visual C++ v14 Redistributable (x64)": detection by prefix of the names MyDM keeps for the family found it.
