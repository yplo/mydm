# mdm-feeds: feed clients and package checks for staging

Every client staging uses to read the outside world, each with its source's own integrity check: Chocolatey and NuGet v2/v3, winget (community repository, REST sources, the `source2.msix` index read with the pure-Rust SQLite reader), apt (signed `InRelease` / `Release.gpg`), yum/dnf (signed `repomd.xml`, package header signatures), Alpine (`APKINDEX` and apk-tools 3 `packages.adb`), F-Droid (signed `entry.jar`), the Microsoft Update Catalog for drivers, Authenticode for driver files against pinned Microsoft roots, ClamAV and VirusTotal for the malware scan, feed presets with pinned keys (`schema/feeds`), and the quarantine rules.

`net` and `fetch` enforce the network rules (HTTPS only, credentials only to the configured host, public addresses only for feed-supplied links); never fetch with another HTTP client. Fixtures and the scripts that make them are under `tests/fixtures/`; tests ending in `_live` reach the internet and are `--ignored`.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-staging` (and `mdm-api`, `mdm-device` for presets and parsing).

```sh
cd server
cargo test -p mdm-feeds
cargo test -p mdm-feeds --test fdroid -- --ignored   # real f-droid.org entry.jar
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `about.rs` | What a feed says about one app, as plain text for people (docs/design/ app-lifecycle-and-internal-app-store.md, "Descriptions on devices"): its summary first, since lists show only the start, then the long description. |
| `adb.rs` | apk-tools v3 "ADB" containers: the `packages.adb` index and v3 `.apk` packages (PLAN.md, "Upstream updates", Alpine sources). |
| `alpine.rs` | Alpine (apk) repositories as a feed (`FeedKind::Alpine`; PLAN.md, "Upstream updates", Alpine sources): Alpine's own `main` and `community` repositories, mirrors, and repositories made with `abuild` or `apk mkndx`, as an … |
| `apt.rs` | APT repositories as a feed (`FeedKind::Apt`; PLAN.md, "Upstream updates", apt sources). |
| `archive.rs` | Apps without an installer: zip files and single programs, for `windows.archive_app@1` (docs/design/archive-apps-and-script-packages.md, "Reading the feeds"). |
| `authenticode.rs` | Authenticode signatures of cabinet files, for driver packages from the Microsoft Update Catalog (PLAN.md, "Driver updates from Windows Update"; spec approved by the owner on 2 Dec 2026). |
| `boot_images.rs` | Linux installation media for network boot (`schema/boot-images/presets.json`; first-run design, "Boot images for network installs"): which ISO each bundled release is, where its signed checksum list is, and the distribution keys that sign … |
| `cache.rs` | On-disk cache of feed index files (owner, 5 Dec 2026: cache the feeds for the local lab container, so a new database or a rebuilt image doesn't fetch every index again). |
| `catalog.rs` | Whole-catalog reads of feeds that have no signed index of their own (Chocolatey and other NuGet v2 feeds, the winget community repository), so the console can search and suggest their packages offline and fast (PLAN.md, "Upstream updates", … |
| `choco.rs` | Chocolatey packages: read a `.nupkg`, and turn its `tools/chocolateyInstall.ps1` into one silent installer (PLAN.md, "Chocolatey stays invisible to devices and users"). |
| `closure.rs` | Everything a Linux package needs (docs/design/app-dependencies.md "Linux packages"): from the signed indexes of the app's repository and of the distribution release it is for, the packages it depends on, what those depend on, and so on, so … |
| `deps.rs` | What a package says it needs (docs/design/app-dependencies.md): the strings kept in `Resolved::dependencies` (`id`, `id@range`) read as a package ID and a version range, and how the needs of two versions differ. |
| `fdroid.rs` | F-Droid repositories as a feed (`FeedKind::Fdroid`; PLAN.md, "App catalog import from Google Play and F-Droid"): Android apps from f-droid.org or any repository made with `fdroidserver`, read from its index v2. |
| `fetch.rs` | Downloads for staging: size-capped, hashed while they stream, checked against the checksum the feed or manifest published. |
| `freebsd.rs` | FreeBSD pkg repositories as a feed (`FeedKind::Freebsd`; docs/design/freebsd-agent.md, "pkg repositories as app feeds"): FreeBSD's own `quarterly` and `latest` package sets, mirrors, and repositories made with `pkg repo` or poudriere, for … |
| `helm.rs` | Helm chart repositories as a feed (`FeedKind::Helm`; docs/design/helm-and-container-updates.md, "Finding updates"): the `index.yaml` of a chart repository, or charts kept in a container registry (`options.oci`), whose tags are the chart's … |
| `hold.rs` | Quarantine and rollout rules for upstream versions (PLAN.md, "Upstream updates: quarantine, then automatic or manual approval"). |
| `jar.rs` | Signed JAR files (JAR signing as `jarsigner` and `apksigner` write it, the "v1 scheme"), for F-Droid's `entry.jar` ([`crate::fdroid`]). |
| `lib.rs` | App feed clients for the staging role, and the rules that hold new upstream versions in quarantine before they may reach devices (PLAN.md, "Upstream updates: quarantine, then automatic or manual approval"). |
| `lvfs.rs` | The Linux Vendor Firmware Service, where makers publish firmware for fwupd (docs/design/linux-firmware-updates-fwupd.md). |
| `matching.rs` | Ranking feed packages against an app found on devices (PLAN.md, "Installed apps linked to feed packages"). |
| `modalias.rs` | The hardware a Linux package's kernel modules declare (docs/design/driver-updates-on-every-platform.md): Debian and Ubuntu write `Modaliases: module(pattern, pattern), module2(pattern)` in the `Packages` index, rpm repositories `Provides: … |
| `msucatalog.rs` | Microsoft Update Catalog (`catalog.update.microsoft.com`) reader for driver discovery on staging (PLAN.md, "Driver updates from Windows Update"). |
| `net.rs` | Network rules for staging's feed traffic (PLAN.md, "Upstream updates", Security). |
| `nuget_v2.rs` | NuGet v2 OData feeds: the Chocolatey community repository and company Chocolatey feeds (Nexus, ProGet, Artifactory). |
| `nuget_v3.rs` | NuGet v3 feeds (`index.json`): Azure Artifacts, GitHub Packages, BaGet, nuget.org. |
| `oci.rs` | Container registries as a feed (`FeedKind::Oci`; docs/design/helm-and-container-updates.md, "Finding updates"): Docker Hub, `ghcr.io`, `quay.io`, GitLab and private registries over the OCI distribution API. |
| `oci_archive.rs` | An approved container image as one file for the content store (docs/design/ helm-and-container-updates.md, "Containers"), so a device loads it with `docker load` or `podman load` and never asks a registry. |
| `presets.rs` | Ready-made feeds (`schema/feeds/presets.json`): Chocolatey, winget, Debian and Ubuntu releases with their updates and security suites, Rocky, Alma, EPEL and Fedora, Alpine, vendor repositories (Microsoft, Docker, Google) and F-Droid, each … |
| `progress.rs` | Download progress of a feed refresh (docs/design/app-lifecycle-and-internal-app-store.md, "Feed refresh"): staging runs an index or catalog read inside [`scope`] and reads the counter while it runs, so the console can show how far a … |
| `releases.rs` | What each version of a package changed (docs/design/app-lifecycle-and-internal-app-store.md, "Release notes"): Chocolatey and winget give notes per version, F-Droid its "what's new", Helm charts an annotation, and Debian and Ubuntu keep … |
| `resume.rs` | Downloads of one large file that is fetched again and again (the Windows update catalog, about 700 MB): skipped while the server says it hasn't changed, and resumed where they stopped after a broken connection or a restart (docs/design/ … |
| `rpm.rs` | RPM (yum/dnf) repositories as a feed (`FeedKind::Rpm`; PLAN.md, "Upstream updates", rpm sources): Rocky, Alma, RHEL, Fedora, EPEL and vendor repositories, as a `.repo` file's `baseurl` names them (the directory that holds `repodata/`), for … |
| `scan.rs` | Malware scan of staged packages (PLAN.md "Malware scan of staged packages before approval"): a clamd client (`INSTREAM`, the file streamed from disk, never read into memory) and a VirusTotal client (hash lookup; for public feeds also … |
| `site_icons.rs` | The icons a web site offers for itself (docs/contracts/v1.md §28.3): its web app manifest, its `apple-touch-icon` and `icon` links, and the well-known files browsers ask for. |
| `sqlite.rs` | A small read-only SQLite reader: walks the b-tree of one table and decodes its rows. |
| `version.rs` | Ordering of upstream version strings: NuGet/SemVer (`1.2.3-beta.1+build`), Chocolatey four-part dates (`2024.11.29`), winget free-form versions (`23.01`, `1.0.0.0`, `v2.1`). |
| `winget.rs` | winget sources: the community `winget-pkgs` repository on GitHub (or a fork) and private winget REST sources. |
<!-- modules:end -->
