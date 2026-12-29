# Offline content

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


All binaries live in one content-addressed store: each file is saved under its SHA-256 hash, and policies point to hashes, not URLs. Agents check the hash and the bundle signature before installing anything. That makes the source irrelevant: server, edge cache or USB stick.

| Content | Windows | Android | Linux |
| --- | --- | --- | --- |
| Apps | MSI, MSIX, EXE with silent switches; optional private winget REST source; MSI/MSP/EXE also through the WSUS channel where possible | APK files, installed silently by the device-owner agent | Local apt (aptly) or dnf (reposync + createrepo) mirror, plus .deb/.rpm uploads |
| OS updates and patches | Cumulative .msu files from the Microsoft Update Catalog, installed by the agent or through the WSUS channel (built-in endpoint or your existing WSUS) | Only what the phone maker publishes; the agent can defer or schedule, not supply | Same local mirror; agent runs the upgrade in the maintenance window |
| Security definitions | Defender offline definition packages | n/a | ClamAV database mirror, if used |
| Agent itself | Signed MSI | Signed APK | Signed .deb / .rpm |

**Getting content in without internet** works in one of two modes:

1. **Connected mirror:** one staging machine with internet downloads approved items on a schedule and syncs them to the server.
2. **Fully air-gapped:** the staging machine exports a signed bundle (files + manifest + signature) to removable media. The server imports it only if the signature verifies.

**Limits to plan around:**

- Android OS updates come from the phone maker. Fully offline Android devices stay on their current OS unless you use AOSP builds you control, or carry the OTA file in by hand.
- WSUS is deprecated by Microsoft but still ships. Plan on serving .msu files yourself.
- Android enrollment by QR code downloads the agent from a URL you choose, so it can point at the local server. Some Google-certified phones also want an internet check during setup; test your models early.

## Pass-through downloads (proxy instead of storing)

Asked for by the owner (3 Dec 2026; approved by the owner 3 Dec 2026, "Approve all": as planned and recommended; built on branch `feature/pass-through` 4 Dec 2026 for feed packages and driver files; Windows update files, which staging downloads since 25 Dec 2026, are always stored for now: see [Downloading update files](windows-updates-from-the-wsus-catalog.md#downloading-update-files); the console list of changed items with Store, under Settings → Storage and cleanup → Content storage, and `mydmctl pass-through` followed on `feature/pass-through-list`, 16 Dec 2026, on the existing routes `GET /api/v1/content/pass-through` and `POST /api/v1/content/{sha256}/store`). For **online** installs (connected staging), the MDM can stream a package to a device straight from where it came from instead of keeping a copy in the content store. It saves disk; installs then depend on the internet link while they run.

- **Setting** (category `content`): `content.pass_through` `off` (default) | `on`, Admin, and `content.pass_through_auto_below_gb` (default 50, 0 = never): while the content volume has less than this many GB free, pass-through is on whatever the first setting says, and it goes off again once free space is back above the threshold plus 10 % (so it doesn't flap). Each switch is audited (`content.pass_through_auto`, with the free space) and shown as a banner on the Settings page and in the sizing panel. The supervisor's `/system/v1/resources` already reports the free space (`disk.free_gb`).
- **What it covers:** only content that has an upstream address staging can fetch again and check: feed packages (Chocolatey, NuGet, winget, apt, rpm, Alpine, FreeBSD, F-Droid), Windows update files (Microsoft's download links in the catalog) and drivers (Microsoft Update Catalog). Uploads by an admin, agent releases, branding images, web app icons, boot images and anything from an air-gapped bundle are always stored: they have nowhere else to come from.
- **How it works:** devices change nothing. They still ask `GET /device/v1/content/{sha256}` and check the hash. When the blob isn't stored and the item is marked `pass_through` (`content_blobs.location = 'upstream'`, with the upstream address and the expected size; additive column), `mdm-device` asks `mdm-staging` over its local socket for the file (only staging reaches the internet). Staging downloads it through `mdm_feeds::net` (same network rules, proxy and feed credential), streams it on while hashing, and ends the stream with an error if the SHA-256 or size doesn't match. The device then throws it away, because it checks the hash itself. Byte ranges are passed through where the upstream server supports them (Delivery Optimization and resumed downloads).
- **Small cache:** a bounded cache on disk (`content.pass_through_cache_gb`, default 5) keeps the most recently requested items, so a group installing the same package at once downloads it from the internet once. Concurrent requests for the same hash share one upstream download.
- **What still needs the file:** conversion (reading MSI or .deb metadata), signature checks (Authenticode, rpm, apk, F-Droid) and the malware scan (also a rescan before automatic approval) still download the whole file once into a temporary file on staging. After the checks only the hash, size, scan results and upstream address are kept and the file is deleted. A version is approved on those results like any other.
- **When the upstream file changes or disappears:** the hash no longer matches, or the download fails. The device reports the setting `pending` (download failed, retried) and the console shows the item as *upstream changed*. The admin can then fetch and store it (one click turns that item back into a stored blob) or roll back. An item is stored automatically again when free space recovers and pass-through goes off (stored in the background, approved items first).
- **Offline and edge sites:** no internet, no pass-through: the option is hidden on air-gapped installs, and edge servers (`MDM_ROLE=edge`) always store what they serve.
- **Sizing:** the sizing panel lists it as a feature (about 64 MB for buffers, no disk, internet ≥ 20 Mbit/s) and flags it once free space is below the threshold (`console/src/sizing.ts`, `autoBelowFreeGb`).
- **Older agents:** nothing changes for them (same endpoint, same hash check). Slower first downloads only.
- **Tests (when built):** a mock upstream serving a package, a changed file (hash mismatch ends the stream), the switch at 50 GB with hysteresis, concurrent requests sharing one download, range requests, and items that must always be stored.
