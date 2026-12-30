# mdm-staging: the only internet client

The one process that reaches the internet. It polls the app feeds and catalogs of tracked apps (Chocolatey and NuGet, winget, apt, yum/dnf, Alpine, F-Droid), copies whole feed catalogs for offline search, looks the fleet's hardware up in the Microsoft Update Catalog for drivers, downloads agent packages listed in the publisher's signed index, and scans converted packages with ClamAV and VirusTotal when the malware scan is on. Everything it fetches is checked against its source's signature and hash, written to disk and adopted into the content store; `mdm-api` then quarantines, approves and rolls it out.

It runs in the `staging` role on its own, or inside the server with `MDM_STAGING=connected`. A machine away from the server has a database of its own and exchanges signed bundles (`mdm-staging setup`, [`docs/ADMIN-CLI.md`](../../../docs/ADMIN-CLI.md#remote-staging-regular-sync)). By default it waits for `mdm-api`'s migrations and connects as the restricted role `mdm_staging` (grants in `mdm_db::roles`; a new table staging uses needs a grant there).

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [Configuration](#configuration)
- [See also](#see-also)
- [Modules](#modules)
- [Routes](#routes)
<!-- toc:end -->

## Run and test

```sh
cd server
cargo run -p mdm-staging                       # polls every MDM_STAGING_TICK_SECS (default 300)
cargo run -p mdm-staging -- --new-feed-key k2  # a new feed-credential key pair
cargo run -p mdm-staging -- --db-grants mdm_staging   # print the restricted role's grants
DATABASE_URL=… cargo test -p mdm-staging
```

Tests run as the restricted role against mock feeds: `app_updates_flow`, `package_browser`, `catalog_cache`, `rpm_feed`, `alpine_feed`, `android_sources`, `drivers`, `malware_scan`. `staging_mirror` runs a remote machine end to end, with carried bundles and over HTTPS.

## Configuration

`MDM_DATABASE_URL` or `MDM_STAGING_DATABASE_URL`, `MDM_STAGING_MIGRATE`, `MDM_STAGING_TICK_SECS`, `MDM_STAGING_STATE_DIR`, `MDM_STAGING_SETUP_FILE`, `MDM_STAGING_SYNC_SECS`, `MDM_STAGING_TRANSFER_DIR`, `MDM_CONTENT_DIR`, `MDM_FEED_KEYS`, `MDM_PROXY`, `MDM_NO_PROXY`, `MDM_PROXY_USER`, `MDM_PROXY_PASSWORD`, `MDM_PROXY_CA`, `MDM_CLAMD`, `MDM_VIRUSTOTAL_URL`, `MDM_DRIVER_CATALOG_URL`, `MDM_FIRMWARE_LIST_URL`, `MDM_AGENT_INDEX_URL`, `MDM_AGENT_INDEX_KEYS`, `MDM_AGENT_INDEX_PQ_KEYS`. Every variable is described in [`AGENTS.md`](../../../AGENTS.md) §5 and [`server/README.md`](../../../server/README.md); numbers an admin may change are server settings (Settings page), not variables.

Rules: fetch only through `mdm-feeds` (network rules, signatures), never another HTTP client; installers go to disk, never into memory; an approved version's installer is never replaced.

## See also

[`docs/APP-STORE.md`](../../../docs/APP-STORE.md); `PLAN.md` "Upstream updates: quarantine, then automatic or manual approval", "Driver updates from Windows Update", "Malware scan of staged packages before approval". [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §9.2.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `agent_source.rs` | Agent packages from the publisher's signed index (PLAN.md, "Agent and server updates from the console"). |
| `app_downloads.rs` | Installers an admin fetches by their address (docs/design/app-lifecycle-and-internal-app-store.md, "Apps from an address"): staging downloads a queued one from a public https address, checks its hash, reads it (what it is, by its content), … |
| `boot_images.rs` | Boot image downloads (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md, "Demo mode"): staging takes a queued `boot_image_downloads` row, reads the preset's checksum list and checks its signature with the pinned … |
| `drivers.rs` | Driver updates on staging (PLAN.md, "Driver updates from Windows Update"): the only place that talks to the Microsoft Update Catalog. |
| `feed_search.rs` | Answers package searches (docs/design/app-lifecycle-and-internal-app-store.md, "Search speed and progress"). |
| `firmware.rs` | Firmware for Linux devices on staging (docs/design/linux-firmware-updates-fwupd.md): the only place that talks to the Linux Vendor Firmware Service. |
| `held.rs` | Package indexes held in memory between rounds, so tracked apps and searches don't download a repository's index again while it is unchanged. |
| `helm_program.rs` | The Helm program devices update Helm apps with (docs/design/helm-and-container-updates.md, "Helm apps"): once a chart is tracked, staging downloads the release pinned in `schema/helm/program.json`, checks the archive and the program in it … |
| `lib.rs` | Staging: the only process that talks to app feeds (PLAN.md, "Upstream updates: quarantine, then automatic or manual approval"; ARCHITECTURE.md §5.2). |
| `main.rs` | Binary entry point: reads the environment and starts the program. |
| `os_catalog.rs` | The Windows update catalog (`wsusscn2.cab`, about 700 MB) from Microsoft (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"): when an admin asks or the schedule is due, staging downloads it unless Microsoft … |
| `package_sets.rs` | What an apt, dnf or Alpine package needs, kept with each version of a tracked app, so devices install it without a repository (docs/design/app-dependencies.md "Linux packages"): the packages are worked out from the signed indexes … |
| `pass_through.rs` | Pass-through downloads on staging (PLAN.md, "Pass-through downloads (proxy instead of storing)"): whether pass-through is in effect (the setting `content.pass_through`, or low free space on the content volume, with hysteresis; each … |
| `remote.rs` | A staging machine of its own, away from the server's database (docs/design/network-edge-and- staging-sites.md, "Remote staging: design (phase 2)"): its state (keys, trust, how far each side has heard the other), `setup` from the server's … |
| `remote_https.rs` | How a remote staging machine talks to the server by itself (`/staging/v1`; docs/design/ network-edge-and-staging-sites.md, "Paired over HTTPS"): pairing with the setup file's token, its certificate, fetching work, and sending results in … |
| `removal_tools.rs` | Removal tools of antivirus makers (docs/design/remove-installed-apps.md, part 3): staging downloads a tool a policy asked for from its maker, looks at who signed it and stores it. |
| `scan.rs` | Malware scan of converted packages (PLAN.md "Malware scan of staged packages before approval"): which scanners run (settings `scan.*`), what a feed may send VirusTotal (public or private), and what the results do to the version (review … |
| `update_files.rs` | The files of approved Windows updates from Microsoft (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading update files"): with the setting `os_catalog.download_files` on, staging downloads each file an approved or offered … |
| `web_app_icons.rs` | Icons of web apps, read from their sites (docs/contracts/v1.md §28.3): staging takes a queued `web_app_icon_lookups` row, asks the site for its icons (`mdm_feeds::site_icons`: HTTPS and public addresses only) and stores the files. |
<!-- modules:end -->

## Routes

The pass-through fetch endpoint (loopback only, with the per-start key `MDM_STAGING_FETCH_KEY`; called by `mdm-device`).

<!-- routes:begin -->
| Path | Methods | Handler module |
| --- | --- | --- |
| `/fetch/v1/{tenant}/{sha256}` | GET | `pass_through` |
<!-- routes:end -->
