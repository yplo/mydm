# Windows updates from the WSUS catalog

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Downloading the catalog](#downloading-the-catalog)
- [Choosing the update server](#choosing-the-update-server)
- [Distribution through the WSUS channel](#distribution-through-the-wsus-channel)
- [Driver updates from Windows Update (planned 1 Dec 2026; built on branch `feature/driver-updates`, 2 Dec 2026, Windows 11 lab VM 10/10)](#driver-updates-from-windows-update-planned-1-dec-2026-built-on-branch-featuredriver-updates-2-dec-2026-windows-11-lab-vm-1010)
<!-- toc:end -->

The MDM reads Microsoft's update catalog on the staging side, and the Rust agent scans and installs approved updates on each device. No WSUS server and no .NET services are needed. Where possible, the same approved updates and Windows apps are also offered through the WSUS channel (below).

1. **Catalog (staging, online):** `mdm-staging` downloads Microsoft's signed `wsusscn2.cab` offline scan file every week and checks its signature ([Downloading the catalog](#downloading-the-catalog)); `mdm-api` parses it: update ID, KB number, title, products, classification, severity, supersedence and download links. Results go to `os_updates`.
2. **Approve:** admins approve updates per ring in the console; superseded updates are hidden by default.
3. **Download and bundle:** staging downloads only approved .msu and .cab files from Microsoft's download servers, hashes them into the content store and adds them to the signed bundle.
4. **Scan and install (device):** the agent runs a Windows Update Agent offline scan against the same cab to find which approved updates the device needs, sends that list to the server for verification (see Scalability), and once approved installs them from the local cache with `wusa` or DISM during the maintenance window.
5. **Report and force:** the agent reports installed, missing and pending-restart updates. Admins can trigger "scan and install now" by command, overriding the window.

**Limit:** the offline scan file covers security updates, including the monthly cumulative updates, but not optional, feature or driver updates. Those come through the full update metadata synced for the WSUS channel (MS-WSUSSS on staging, see below), and devices can then install them through the agent or the WSUS channel.

**Risk:** the phase 7 spike checks that the cab covers your Windows 10, 11 and Server builds before relying on it.

## Downloading the catalog

Built 12 Dec 2026 (owner's request: a button that downloads and loads the catalog, and a schedule, weekly by default, configurable or by hand only).

**Who does what.** `mdm-staging` is the only part that reaches Microsoft: it watches the schedule, downloads the file, checks it and puts it in the content store. `mdm-api` checks Microsoft's signature again (staging talks to the internet, so its word isn't enough) and imports the file as an upload by hand would be, with the automatic approval rules. They share one row per tenant in `os_catalog_sync` (migration `20261212000500`, `mdm_db::os_catalog`), which also carries the progress, the last result and what staging needs to skip an unchanged file.

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> queued: admin's button or the schedule (queue)
    queued --> downloading: staging takes it (claim)
    downloading --> idle: not changed at Microsoft (unchanged)
    downloading --> verifying: file complete
    downloading --> idle: download failed (failed)
    verifying --> downloaded: signature valid, stored
    verifying --> idle: refused (failed)
    downloading --> queued: staging restarted (requeue_interrupted)
    verifying --> queued: staging restarted (requeue_interrupted)
    downloaded --> importing: mdm-api takes it (claim_import)
    importing --> idle: imported or failed
```

- **Address:** `https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab`, the file Microsoft's published link (`go.microsoft.com/fwlink/?LinkId=76054`) leads to over plain HTTP, served over HTTPS. `MDM_WSUS_CATALOG_URL` on staging names another address, such as a mirror. The proxy settings apply.
- **Unchanged file:** staging sends the `ETag` (or date) of the imported file; on `304` nothing is downloaded and the run ends as `unchanged`. After an import by hand of another file it downloads again.
- **Broken downloads** go on where they stopped (`Range` with `If-Range`, `mdm_feeds::resume`), also after a restart of staging: the part stays beside the content store with a note of which file it belongs to. A file that changed in between starts over.
- **Size:** refused above `MDM_CONTENT_MAX_MB`, and when it would leave less than `storage.min_free_gb` free.
- **Signature:** Authenticode up to the pinned Microsoft roots (`mdm_feeds::authenticode`, the same check as for drivers). A file that fails it is deleted and never reaches the content store.
- **Schedule** (`mdm_db::os_catalog::next_run`): settings `os_catalog.mode` (`automatic` by default, or `manual`) and `os_catalog.interval_days` (7). Counted from the last success or import by hand. It starts once a Windows device is enrolled or a catalog was imported, so servers without Windows devices download nothing. After a failure it tries again after an hour, doubling up to a day.
- **Old files:** each catalog is about 700 MB. After an import `mdm-api` deletes the files staging downloaded except the newest `os_catalog.keep_files` (2) and those a policy names. Catalogs uploaded by hand are left to the nightly cleanup and the storage budget, which count only the kept ones as in use.
- **Not done:** a policy with `windows.updates@1` names its catalog file by hash and keeps the one it was published with; moving it to a newer catalog is the admin's step. Approved update files are not downloaded by this job.

API: `GET` and `POST /api/v1/os-updates/catalog-sync` (`app.view`, `app.update.approve`); `mydmctl updates download [--start]`; audited as `os_updates.catalog_download` (by whom), `content.upload` and `os_updates.import`. Tests: `mdm-staging/tests/os_catalog.rs` (both sides), `mdm-feeds/tests/resume.rs`, and `mdm-feeds/tests/wsus_catalog.rs` with the real file.

## Choosing the update server

Owner, 12 Dec 2026: the first-run wizard and the Settings page let an admin select "either actual wsus server, or mdm wsus function". `mdm-api/src/windows_update.rs`, settings `windows_update.*`:

- **`windows_update.source`**: `unmanaged` (default, so an upgrade changes nothing), `mydm` (the built-in endpoint, at `windows_update.mydm_url` or else `MDM_PUBLIC_URL`) or `wsus` (the organization's server, `windows_update.wsus_url`). A choice without an address is refused. `install`, `install_hour` and `block_microsoft` fill the other fields; `block_microsoft` is off by default, because on it can also stop Store and Defender updates.
- **Delivery:** each group's managed policy `Settings: <group>` (priority 0) carries a `windows.update_source@1` beside `mdm.agent_config@1`. No new setting type, contract or migration: agents write whatever server address the setting names, so agents that know the type work with both kinds of server, and others report it `unsupported`. An admin's own policy wins for its groups.
- **Before the signing keys exist** (the wizard runs first) and for groups made without the API, a round every minute publishes to groups that lack it. If an address goes missing later (for example `MDM_PUBLIC_URL`), groups keep what they have.
- **An own WSUS server** holds its own approvals, of updates and drivers (owner, 13 Dec 2026: with it "the options to download catalog and approve should be disabled", "same goes for driver updates"). `mdm_db::settings::own_wsus` decides: the catalog schedule answers `NextRun::OwnWsus` (`own_wsus` in `GET /os-updates/catalog-sync`), staging's driver round does nothing, and `windows_update::refuse_with_own_wsus` answers `409` to a catalog download or upload, a new update or driver approval, an enabled approval rule and a driver added by hand. Revoking and rolling back stay allowed; settings keep their values for a later change. Updates listed in a policy's `windows.updates@1` are still installed by the agent.
- **Driver updates** stay separate (`drivers.discovery`); the wizard asks for both.
- **Settings page** (owner, 15 Dec 2026: "For builtin wsus, there shouldn't be any config items?"): `console/src/updateSource.ts` `placement` shows only the chosen source's fields; `mydm_url` and `block_microsoft` sit under Advanced, which opens by itself when one has a saved value. A hidden field's unsaved draft is neither checked nor saved.

## Distribution through the WSUS channel

Where it is possible, Windows content also reaches devices through the WSUS channel: the Windows Update Agent built into every Windows device pulls approved items from an update server, exactly as it would from WSUS. The agent path above stays the fallback, so nothing depends on WSUS being available.

**No Windows server, no WSUS:** the WSUS channel is served by the MDM itself, from the `mdm` Linux container. Every step (catalog sync, metadata, signing of locally published updates, serving content, reporting) is Rust code on Linux. An existing WSUS server is only used if a site already has one and wants to keep it; the MDM never asks you to install WSUS or Windows Server.

**Every Windows content source, and how it reaches devices:**

| Source | Brought in by | Through WSUS where possible | Integrated with the Windows agent (always available) |
| --- | --- | --- | --- |
| Windows cumulative and security updates | Staging: `wsusscn2.cab` and full Microsoft Update metadata | Yes | Agent offline scan, `wusa` / DISM |
| Optional, feature and driver updates | Staging: full Microsoft Update metadata (MS-WSUSSS) | Yes | Agent installs the same packages; feature updates via the Windows setup media in the content store |
| Microsoft apps on Microsoft Update (Office MSI, Edge, .NET, Visual C++, SQL Server) | Staging: Microsoft Update metadata | Yes | Agent installs the same files |
| Microsoft 365 Apps (Click-to-Run) | Staging: Office Deployment Tool and channel files | No (Microsoft doesn't publish them to WSUS) | Agent runs the Office Deployment Tool from a local source |
| Defender definitions | Staging: offline definition packages | Yes | Agent |
| Third-party apps from Chocolatey and NuGet feeds | Staging: internalized and converted packages | Yes, when converted to a single MSI, MSP or EXE with silent switches and a detection rule | Agent; packages that keep an install script go through the agent only |
| Third-party apps from winget | Staging: manifest and installer, hash-checked | Yes for MSI, MSP and EXE installers | Agent; MSIX and user-scope installers through the agent only |
| Manually imported installers | Console upload or air-gap bundle | Yes for MSI, MSP and EXE | Agent; MSIX through the agent only |
| The MDM agent itself | Release bundle | Yes, so a broken agent is reinstalled by Windows Update | Agent self-update |

The rule: anything WSUS can carry (Microsoft Update content, and MSI, MSP or EXE installers that run silently with a detection rule) is offered through the WSUS channel for groups that use it. Anything it can't carry (MSIX, user-scoped installs, script-based packages, Click-to-Run, items with dependency steps or user prompts) is installed by the Windows agent, from the same approved catalog and the same content-store files. Admins see one catalog and one approval; the route is chosen per item and per device.

**Two ways to use the channel:**

| | Built-in WSUS endpoint (`mdm-updates`, default) | Existing WSUS server (`wsus-publisher` plugin, optional) |
| --- | --- | --- |
| What serves Windows Update Agent | The MDM itself: `mdm-updates` implements the client side of the WSUS protocol (MS-WUSP: `SimpleAuthWebService`, `ClientWebService`, reporting and content download) behind `mdm-gateway` | Your own WSUS server, unchanged |
| How MDM content gets there | Already in the content store | The MDM agent on the WSUS server runs a `wsus-publisher` plugin that publishes items locally through WSUS's own administration API (PowerShell `UpdateServices` module), and creates and approves them per computer group |
| Needs a Windows server | No: runs in the `mdm` Linux container | Only the WSUS server the site already has, enrolled as a managed device |
| Microsoft update metadata | Full update metadata, synced on staging with a Rust MS-WSUSSS client and carried in the signed bundle (needed for WUSP, and also covers optional, feature and driver updates) | WSUS syncs from Microsoft or an upstream WSUS as it does today; the MDM mirrors approvals |
| Best for | Every site; the default | Sites that already run WSUS and don't want to retire it yet |

**What goes through the channel and what doesn't:**

| Content | Through WSUS | Otherwise |
| --- | --- | --- |
| Microsoft security, cumulative, optional, feature and driver updates | Yes | Agent offline scan and `wusa` / DISM (above) |
| MSI and MSP apps, and EXE apps with silent switches and detection rules | Yes, as locally published updates signed with the MDM's WSUS publishing certificate | Agent installs from the content store |
| The MDM agent's own MSI | Yes, so a device whose agent is broken or removed still gets it back through Windows Update | Agent self-update |
| Defender definition packages | Yes | Agent |
| MSIX, Store apps, user-scoped installs, scripts, items with MDM dependency steps, anything requiring a user prompt the agent shows | No | Agent only |

**How it fits the MDM's rules:**

- **Approval stays in the MDM:** admins approve per ring in the console as before. The MDM maps rings and device groups to WSUS target groups (client-side targeting), sets deadlines from maintenance windows, and the WSUS side never holds approvals of its own.
- **Device setting:** a `windows_update_source` setting per device group chooses `wsus_preferred` (default: the built-in endpoint when reachable, otherwise the agent), `wsus_builtin`, `wsus_existing` or `agent`. The agent writes the Windows Update policy values (`WUServer`, `WUStatusServer`, `UpdateServiceUrlAlternate`, target group, `AcceptTrustedPublisherCerts`) itself, so devices don't need Active Directory or Group Policy.
- **Trust:** WSUS traffic uses HTTPS only, with a server certificate from the MDM's Server TLS CA (the agent installs the root). Locally published updates are signed with a certificate from the MDM's code-signing CA, installed in each device's Trusted Publishers store before it is used.
- **Integrity:** every file served over the channel is the same content-store blob, by SHA-256, as the agent path. Windows Update Agent checks the publisher signature; the MDM agent also checks the hashes of what Windows installed when it reports.
- **Reporting:** results come from WSUS reporting (built-in endpoint) or the WSUS database (existing server), plus the agent reading Windows Update history, merged into the device record and compliance state, so the console looks the same whichever channel delivered an update.
- **Bandwidth:** edge caches serve WSUS content downloads too (`UpdateServiceUrlAlternate` points at the nearest edge), and Delivery Optimization can share between peers on a site.
- **Fallback:** if the WSUS channel fails for an item (not offered within a set time, install error, endpoint unreachable), the agent installs it directly and reports which path succeeded.
- **Versioning:** the WUSP endpoints are versioned by Microsoft's protocol and stay compatible with Windows 10, 11 and Server releases the MDM supports; MDM-side paths follow Versioned APIs and backward compatibility.

**Limits and risks:**

- Microsoft has deprecated WSUS (no new features), but it still ships and Windows Update Agent still supports it. Treat the channel as optional and keep the agent path complete.
- The built-in endpoint means implementing MS-WUSP and MS-WSUSSS in Rust; a spike in phase 7 proves a Windows 10, 11 and Server VM can scan, download and install from it before the full build in phase 14.

**Windows-specific work done on Linux:**

| Task | How it runs in the Linux container |
| --- | --- |
| Verify Microsoft's signatures on `wsusscn2.cab`, .msu and .cab files | Authenticode verification in Rust against Microsoft's roots shipped with the MDM |
| Sync Microsoft Update metadata | Rust MS-WSUSSS client on staging (SOAP over HTTPS) |
| Serve Windows Update Agent | Rust MS-WUSP endpoints in `mdm-updates` |
| Sign locally published updates (apps, agent MSI) | `mdm-pki` signs the update package with the WSUS publishing certificate (Authenticode in Rust, as osslsigncode does) |
| Read MSI product codes, versions and detection data | MSI database parsing in Rust (`msi` crate); EXE version resources read from the PE file |
| Internalize Chocolatey packages | Install scripts are parsed, never run, on staging |
| winget manifests | YAML parsing and installer download in Rust |
| Microsoft 365 Apps files | Rust downloader for the Office content delivery layout of the approved channel and build (spike in phase 7). Fallback if that layout proves unworkable: one managed Windows PC with internet access runs the Office Deployment Tool download as an agent job and uploads the result to the content store; no server is involved |
| Windows feature updates | Setup media (ESD/ISO) downloaded on staging and stored by hash; the agent runs setup on the device |
| Defender definitions | Plain file downloads |

Only the devices themselves run Windows. The server, edge caches and staging are the same Linux image everywhere.
- WSUS accepts one publishing certificate at a time; rotating it means pushing the new certificate to Trusted Publishers first and re-signing published items (see Key inventory and rotation).
- Linux and Android have no WSUS equivalent; their mirrors and content store are unchanged.

## Driver updates from Windows Update (planned 1 Dec 2026; built on branch `feature/driver-updates`, 2 Dec 2026, Windows 11 lab VM 10/10)

Goal: drivers and firmware that Windows Update has for the fleet's hardware show up in the MDM's update catalog as kind **driver**, are approved and rolled out per group like other Windows updates, and can be rolled back.

**Owner's decisions (1 Dec 2026):** devices **never reach Microsoft or Windows Update directly** for drivers; they get approved drivers only from the MDM's content store. The server keeps a cache of approved drivers only, behind a size cap, and skips anything that would need excessive disk space.

**Options looked at**

| Option | Verdict |
| --- | --- |
| A. The agent searches Windows Update (`IUpdateSearcher`, `Type='Driver'`) and installs from Microsoft | **Not used**: needs devices to reach Microsoft (owner's decision) |
| B. Server cache of approved drivers, devices install from the MDM | **The plan**, below |
| C. Microsoft Update Catalog (`catalog.update.microsoft.com`) lookups by hardware ID, from staging | **Used for discovery**, from staging only (the one component allowed on the internet). No published API: HTML search pages, detail pages and a download dialog. Spike done 1 Dec 2026 (findings below): workable for search, details and download; paging and sorting are not. Manual upload of a catalog .cab stays available for air-gapped sites |
| D. Full driver metadata through MS-WSUSSS (Drivers classification) | **Not now**: very large; Microsoft has long advised against syncing all drivers into WSUS, announced the end of WSUS driver synchronization for April 2025, then postponed it indefinitely. It is deprecated and may still go. Later, at most filtered to hardware IDs seen in the fleet, as a second discovery source if the catalog pages prove unworkable |
| E. Windows Update for Business deployment service (Graph driver approvals) | Out of scope: cloud, needs Entra ID devices and Microsoft licences, devices talk to Microsoft |
| F. OEM catalogs (Dell Command Update, HP Image Assistant, Lenovo System Update) | Later, as app feeds in `mdm-feeds` (also BIOS and driver packs); same cache and cap |

**Built (branch `feature/driver-updates`, 2 Dec 2026):** `mdm_feeds::msucatalog` (search, details, download dialog; fixtures and a live test), inventory section `pnp_devices` (`mdm_core::drivers`, agent `drivers.rs`), migration `20261202000110` (`driver_lookups`, `driver_updates`, `driver_managed_policies`, approval item kind `driver`), settings `drivers.discovery`, `drivers.recheck_days`, `drivers.cache_max_gb`, `drivers.cache_max_file_mb`, `/api/v1/drivers` (list, detail, lookups, approve or roll back per group within the cap), managed policy `Drivers: <group>` at priority 0 (read-only elsewhere, synced after approvals and in the update engine's round), staging round (`mdm-staging/src/drivers.rs`: lookups this year then last year, 2 s apart; downloads of approved drivers checked against the catalog's SHA-256 and SHA-1), agent plugin `windows.driver_updates@1` (installs only where a device fits and runs an older driver, after checking the cabinet and `.cat` are signed by Microsoft; `pnputil /add-driver /install`; rollback removes the published `oemNN.inf` only while the previous driver is in the store; only fitting drivers are downloaded), console **Driver updates** page. Differences from the plan below: no per-group `defer_days` or classes setting yet (approvals are manual; the setting carries `exclude_from_windows_update` and the approved list); devices count only where the driver's architecture fits, OS product isn't matched (Windows refuses a driver for another build at install). Server-side signature check (spec approved by the owner 2 Dec 2026, branch `feature/driver-signature`): `mdm_feeds::authenticode` checks every driver `.cab` before staging keeps it, and every manual upload: signed-cabinet layout, the cabinet digest as Windows computes it, the PKCS#7 signer, the chain to pinned Microsoft Root Certificate Authority 2010 and 2011 (`schema/drivers/roots/`, SHA-256 pinned), code signing or WHQL purpose, validity at an RFC 3161 timestamp's time; SHA-1-only refused; files kept before the check are checked once and failures marked (`driver.signature_failed`), not removed; migration `20261202000112`. Real drivers pass (Intel network driver, Broadcom display driver). Not yet: the WSUS channel for drivers. Since 2 Dec 2026 (branch `feature/driver-updates-2`) the agent streams packages to disk with the hash checked on the way (up to 16 GB), so large graphics drivers work. **Adding by hand** (branch `feature/driver-manual-ui`, 7 Dec 2026): `POST /api/v1/drivers/inspect` checks an uploaded `.cab`'s signature, then reads its INF files (`mdm_pkginfo::inf`; `mdm_wsus::cabx::extract_any` for MSZIP and LZX cabinets) to fill in the form, capped at 2000 hardware IDs with the fleet's own first; `DELETE /api/v1/drivers/{update_id}` removes a hand-added driver no group has approved (`driver.remove`); the nightly cleanup keeps the files of hand-added drivers, which can't be downloaded again.

**Optional drivers for users to choose** (owner, 1 Dec 2026: "deliver it as optional updates shown to the user over app store or wsus"). Built through the App store: an admin can **Offer** a driver instead of approving it as required (approval action `optional`, setting item action `optional`). Staging keeps its file like an approved one, and the agent lists it in the tray's App store (`agent_local@1` store entry with id `driver:<update id>` and the new optional field `kind: "driver"`; older trays show it like an app and install it the same way) only on PCs where it fits a device and is newer than the driver in use, shown as an update of that driver's version. It is downloaded and installed (same checks as a required driver) only when a user picks it. Through WSUS: not yet. Windows Update shows drivers under Optional updates only from update metadata (`WindowsDriver` applicability: hardware ID, driver date and version, class), which the catalog pages don't give; the MDM would have to publish each driver as a locally published update signed with the WSUS publishing certificate, which waits for that certificate work in phase 14 ("Locally published MDM apps ... signed with the WSUS publishing certificate"). Then an `optional` driver approval would also be offered there (AutoSelect 0), with the App store as the fallback.

**Lab run on the Windows 11 VM (2 Dec 2026, `server/deploy/lab-win-drivers-run.sh up` then `lab-win-drivers-test.py <vm ip>`, second agent copy against a branch test server, staging on the real catalog):** 10/10. The VM's display adapter (VMware SVGA, running Microsoft Basic Display) was found in the catalog, Broadcom's display driver 9.17.11.4 (28 MB) downloaded by staging, offered to users without installing, installed from the MDM when required (Windows then used VMware SVGA 3D 9.17.11.4) and rolled back to Basic Display. Found and fixed on the way: a COMPUTER\{GUID} ID got an odd catalog answer that stopped every lookup (such IDs aren't looked up any more, and a suspected page change is confirmed with a known-good search first); a one-off `mdm-agent sync` didn't read the hardware before downloading; `Win32_PnPSignedDriver` still listed the old driver after `pnputil` replaced it (the agent now reads live device properties); the catalog now pages with a `p` query parameter (searches without a year read up to 4 pages).

**How it works**

1. **Inventory (device):** a new optional inventory section `pnp_devices` lists each present device: instance ID, class, hardware IDs and compatible IDs, the driver in use (published `oem*.inf` name, provider, version, date, signer) and its problem code. Read through SetupAPI / `Win32_PnPSignedDriver`; nothing is sent to Microsoft. Older agents don't send it, so their devices count as "not reported" (rule 5), never as missing drivers; a new agent leaves the section out of enrollment and drops it on an older server's `400` (`inventory::NEWER_SECTIONS`).
2. **Discovery (staging):** staging collects the distinct hardware IDs the fleet reports (a few hundred for 5 to 10 PC models; only IDs, never device names or users) and looks each up in the Microsoft Update Catalog on a schedule (default weekly, and when a new hardware ID first appears). Each hardware ID is searched with the current and previous year added to the query (keeps results to one page; see the spike findings), then the detail page of each new update ID is read. It stores candidate metadata only: update ID, title, class, provider, company (the submitter), driver version and date, size, architecture, supported products (Windows 10/11/Server builds), the full list of supported hardware IDs, restart behaviour. The catalog shows no supersedence for drivers, so a higher `DriverVer` for the same hardware ID, provider and product replaces the older candidate. **No files are downloaded at this step.** Candidates become `os_updates` rows of kind `driver`, with the count of devices whose hardware ID matches and whose current driver is older. Admins can turn discovery off per class (e.g. `Firmware`) or provider, and can upload a .cab by hand instead (air-gapped sites; same checks as below).
3. **Approval:** per group, like other Windows updates, never automatic by default (drivers and feature updates are never approved automatically), with optional rules such as "auto-approve class X from provider Y after N days". An approval is refused, with the reason in the console, when the driver's size would take the cache over `drivers.cache_max_gb` or over `drivers.cache_max_file_mb`.
4. **Fetch (staging, only on approval):** staging downloads the approved driver's .cab from the catalog's download links, accepting only HTTPS on Microsoft's download hosts, checks the .cab's Authenticode signature chains to Microsoft (Rust, as for .msu files), opens it and checks that the INF lists the approved hardware IDs and `DriverVer` and that the `.cat` signs every file, then stores it by SHA-256 in the content store (and the air-gap bundle). A failed check leaves the approval pending with the reason.
5. **Policy:** a new setting type `windows.driver_updates@1` (older agents report it `unsupported`) carries `approved`: per driver its update ID, hardware IDs, `driver_ver`, class, SHA-256 and size, written by the server at publish (like `approved_at` for Windows updates), plus `defer_days` (default 7), `classes_excluded` and the maintenance window. With the setting present the agent also sets `ExcludeWUDriversInQualityUpdate`, so Windows never fetches drivers on its own (and puts the old value back when the setting is dropped).
6. **Install (device decides):** in the maintenance window the agent installs an approved driver only where a present device matches one of its hardware or compatible IDs and the new driver ranks above the one in use (Windows' own ranking: better ID match, then signer, then date and version). It fetches `/device/v1/content/{sha256}`, checks the hash, extracts the .cab, checks the `.cat` signature (Windows checks kernel-mode drivers again at install), records the device's current driver package, and runs `pnputil /add-driver <inf> /install`. It reports installed (with the version the device now uses), failed, reboot needed or `not_applicable` (no matching device, or the device already has an equal or better driver), never failed for the last.
7. **Rollback:** an `uninstall` approval makes the agent put back the recorded package (`pnputil /add-driver … /install` on the kept `oem*.inf` in the driver store) and then remove the new one with `pnputil /delete-driver`. Works offline. The agent never removes a package a device still uses without one to replace it.
8. **Cleanup:** cached drivers count as referenced content while approved; the nightly cleanup retires superseded approvals and drops their files after `cleanup.content_grace_days`, keeping `updates.keep_previous_approved` versions for rollback, as for app versions. When the WSUS endpoint later carries driver metadata (option D), the same blobs can be offered there.

**Blocking driver updates, and drivers numbered differently** (owner, 18 Dec 2026: "Add option to block driver updates or suppress select graphics driver updates due to different version numbers"; built on branch `feature/driver-blocks`, migration `20261218000100`):

- *Dates.* `mdm_core::drivers::is_update_for` takes the package's driver date. At the same hardware match, a package dated before the driver in use is not an update, however high its version; with either date missing only the version counts, as before. Windows ranks by date before version too, so `pnputil` kept the driver in use in that case anyway: the agent unpacked and added the package every round for nothing, and the console counted the PC as needing it. The setting's items carry the optional `version_date`; older agents ignore it and behave as before. The version must still be newer: a later date alone is not an update.
- *Blocks.* A row of `driver_blocks` covers one catalog entry (`update_id`), a class and/or provider, or every driver, for one group or for all. `group_value` leaves blocked `install` and `optional` items out of the group's Drivers policy, so every agent version obeys; `uninstall` items stay. Approving a driver that is blocked for the same target is refused (`409`); an approval for all groups stays possible while only some groups block the driver. Class names are compared through `same_class`, since the catalog says `Networking` or `Video` where Windows says `Net` or `Display`.
- *Windows Update.* Windows has no policy to leave out one driver or class (its device installation restrictions would also stop the maker's own installer), so a block gives the group a Drivers policy with `exclude_from_windows_update` on, even with no approved driver. `driver_managed_policies.for_block` marks a policy that never delivered a driver: without a block left it says `false`, and the agent puts Windows Update's old value back. Policies that delivered drivers keep it on, as before.
- *API.* `GET`/`POST /api/v1/drivers/blocks`, `DELETE /api/v1/drivers/blocks/{id}`; permissions as for approvals. Blocking every driver needs `all_drivers: true`, so an empty request never blocks everything. `GET /api/v1/drivers` adds `blocks`, and `blocked` and `devices_blocked` per driver.
- *Lab run* on the Windows 11 VM (19 Dec 2026, `lab-win-drivers-test.py`, real catalog): 17/17. With Broadcom's display drivers blocked for the group, the driver wasn't counted or approvable and Windows Update's drivers were off on the VM; lifted, Windows Update's value was back as before; the driver was then installed from MyDM, stayed in use when blocked afterwards, and rolled back. Not run on real hardware with a maker's own graphics driver dated later than the catalog's: unit tests cover that rule. In the first attempt the catalog answered "no results" to all 33 searches for a few minutes, and the same search gave six drivers half an hour later. Since then an empty answer counts only once a search known to return results has worked (`settle_empty` in `mdm-staging/src/drivers.rs`); otherwise the lookups stay due and the round stops.

**Storage estimates** (rough, to check in the lab): candidate metadata is a few KB per driver, well under 100 MB even for a varied fleet; the `pnp_devices` section is about 20 to 100 KB per device. Files exist only for approved drivers of hardware the fleet has: most driver .cab files are 1 to 100 MB, firmware capsules 10 to 50 MB, graphics drivers 0.5 to 1.5 GB each. A fleet of 5 to 10 PC models needs roughly 50 to 150 packages, about 5 to 25 GB, up to twice that while one previous version is kept. A full driver catalog would be terabytes and is never fetched. Server settings: `drivers.cache_max_gb` (default 20; 0 turns driver delivery off), `drivers.cache_max_file_mb` (default 2048), `drivers.discovery` (on/off, schedule), all in `mdm_db::settings::REGISTRY`. The console shows cache use against the cap on the update catalog page.

**Licensing:** drivers on Windows Update are hardware makers' packages that Microsoft distributes to licensed Windows devices. Caching approved packages for an organization's own devices is what WSUS and the catalog import have always done; the MDM never offers them outside the tenant's own devices or publishes them. The owner should read the Microsoft Update Catalog terms before relying on automated lookups. This is not legal advice.

**Risks to check before building:**

- **Catalog lookups, spike results (1 Dec 2026, by hand with curl from the dev PC; about 15 requests, one 280 KB driver downloaded and deleted):**
  - **Search** `GET https://www.catalog.update.microsoft.com/Search.aspx?q=<hardware ID>` returns HTML, 25 rows per page, about 135 KB: update ID, title, products, classification (`Drivers (Networking)`), last-updated date, driver version, size. Matching is full-text, not exact: `PCI\VEN_8086&DEV_15BB&SUBSYS_00008086` (Intel I219) gave 748 results, without `SUBSYS` 1000 (the catalog's cap), `PCI\VEN_15AD&DEV_07B0` (VMware VMXNET3) 42. Rows are not sorted by date or version, and **paging and sorting are ASP.NET postbacks that sent every attempt to the error page**, so only page 1 is usable. Adding words narrows the search (all words must match): the hardware ID plus `2026` gave the 2 newest entries (12.19.2.68), plus `"version 24H2"` gave 94. So staging searches hardware ID + this year, then + last year, and only goes wider when both are empty.
  - **Details** `GET ScopedViewInline.aspx?updateid=<id>` (about 75 KB) has architecture, supported products, company, driver manufacturer, class, model names, provider, version, version date, restart behaviour, "may request user input" and the full **Supported Hardware IDs** list (lower case). No supersedence.
  - **Download** `POST DownloadDialog.aspx` with `updateIDs=[{"size":0,"languages":"","uidInfo":"<id>","updateID":"<id>"}]` returns the file URL on `catalog.s.download.windowsupdate.com` (HTTPS) and its SHA-1 digest (base64; the file name also ends in the hex SHA-1). The test .cab matched the SHA-1, its Authenticode signature was valid from *Microsoft Windows Hardware Compatibility Publisher*, and it held the INF (`DriverVer` matching the catalog), `.sys`, `.dll` and a `.cat` signed by the same publisher. So staging checks SHA-1 against the dialog, then Authenticode, then the INF, then stores by SHA-256.
  - **Many entries per driver version:** the same Intel 12.19.2.66 appears 20+ times, one per OEM submission (company e.g. a board maker) and per product. Windows Update targets these to the OEM's own computer models (CHIDs), which the catalog does not show. Staging picks, per hardware ID, product and version, the entry whose company matches the device's manufacturer from inventory, else the one submitted by the driver's provider, else the newest; the console shows the others on request. Because the CHID targeting is lost, drivers that Windows Update offers only to certain models (above all firmware and OEM-customised audio and graphics drivers) need the admin's judgement: those classes are never auto-approved.
  - **Load:** about 0.3 to 0.5 MB of HTML per hardware ID per run (one or two searches, a few detail pages); 300 hardware IDs weekly is roughly 150 MB of traffic and nothing stored but metadata. No throttling seen at this low rate; staging spaces requests (default one per 2 s), backs off on errors and caches detail pages by update ID forever (they don't change).
  - **Fragility:** it is screen-scraping. The parser lives in one module of `mdm-feeds` (`msucatalog.rs`) with hand-written pages shaped like the catalog's as fixtures. Built (owner, 1 Dec 2026: "handle failure in case the webpage changes"): every parser returns a parse error, never "no drivers", when a page doesn't look as expected (a search page with neither result rows nor the no-results text, a detail page without its update ID, a dialog without files). Staging tells three kinds apart (`mdm-staging/src/drivers.rs` `Failure`): a changed page stops the round, keeps the lookup due and records it in `driver_catalog_status` (migration `20261202000111`); an unreachable catalog (network, proxy, error status) stops the round and retries at the next; a missing page or file affects only that item. The console's Driver updates page then shows a warning with the error. Drivers already kept keep reaching devices (nothing on the device path reads the catalog), and an admin can add a driver by hand from a `.cab` uploaded to the content store (`POST /api/v1/drivers/manual`, form on the same page), approved like any other. Since the lookups themselves are the check, a change is noticed at the latest when the next lookup is due (`drivers.recheck_days`). If the pages change for good, the fallback beyond manual upload is option D filtered by fleet hardware IDs.
- The ranking on the device must match what Windows would pick, so the agent doesn't report a driver applicable that PnP then ignores; `pnputil /install` only installs where it ranks better, so the agent's report follows its result.
- Firmware (UEFI capsule) drivers are excluded by default and need BitLocker suspended for one restart (the agent already manages BitLocker).
- Drivers whose INF needs a co-installer or a vendor setup program (some graphics and audio packages) may not install through `pnputil` alone; they are reported `failed` with the reason and can be delivered as apps instead.
