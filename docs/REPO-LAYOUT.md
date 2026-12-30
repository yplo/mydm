# Repository layout

Which folder and file holds what. Update it in the same change that adds, moves or removes a folder or a main file. The rules for some of these places are in [`AGENTS.md`](../AGENTS.md) §4. The tables of each module's files are in its own `README.md`.


## Folders and files


```
mydm/
  AGENTS.md  ARCHITECTURE.md  CHANGELOG.md  PLAN.md  README.md  TODO.md  MEMORY.md  LICENSE  LICENSE.GPL-3.0  NOTICE
  scripts/check-copyright.py   checks (or with --fix adds) the copyright header on every source file
  scripts/with-build-lock.ps1  runs a build behind the PC-wide build lock ("Build limits" in §5)
  scripts/registry_cleanup.py  cleans and deletes published images (registry-cleanup.yml, by hand)
  scripts/server-version.sh    the version a server build reports (MDM_AGENT_VERSION): the release's or the commit's
                               date and hash. Used by both CIs, the lab and packaging scripts; programs and packages for
                               devices leave the hash out. A plain `cargo build` of the agent, the desktop apps or
                               mydmctl gets the date from ui/assets/version.rs, Android from its build.gradle; `0.1.0` only without git (mdm-http: whenever the variable isn't set)
  scripts/doc-tables.py        writes the generated tables (routes with permissions, setting type -> agent code,
                               files per module) into ARCHITECTURE.md and the module READMEs; --check in CI
  scripts/openapi_schemas.py   schema/openapi: request, query and answer schemas from the Rust types (used by doc-tables.py)
  scripts/os-support.py        writes OPERATING-SYSTEMS.md, SETTING-TYPES.md and the OS blocks of FEATURES.md from
                               docs/os-support.json (a row per setting type, an entry per FEATURES.md section with
                               its guides and images); --check also compares it with the agents' plugins
  docs/*.md, docs/images/      user guides and their screenshots (console/scripts/screenshots.mjs, adb screencap)
  docs/contracts/v1.md         wire contracts, approved and frozen 25 Nov 2026 (changes follow rule 1)
  schema/user-sync/            app.schema.json (user_sync_app@1) and apps/<id>.json: built-in settings sync app
                               definitions, embedded by mdm-api and checked by mdm_core::user_sync::app_def
  schema/app-templates/        application templates (<id>.json, app_template_format 1): free apps by category, open-source
                               and free-of-charge variants, winget IDs and apt/dnf names (spec awaiting approval, PLAN.md
                               "Application templates"); embedded by mdm-api, served at /api/v1/app-templates
  schema/settings/             setting JSON Schemas, <type>@<major>.schema.json, each with x-amapi
  schema/templates/            policy templates (<id>.json, template_format 1): name, description, category,
                               platforms and settings; embedded by mdm-api, served at /api/v1/policy-templates
  schema/templates/frameworks/ generator of the NIST SP 800-53, PCI DSS and DISA STIG templates from the CIS control
                               lists: map.mjs (which controls each rule serves), stig.mjs (STIG mapping, values and own
                               rules), stig-rules.mjs (rule IDs per STIG release), build.mjs (values, files; --check in CI)
  schema/templates/cis/        generator of the CIS hardening templates (cis-*.json): build.mjs, lib.mjs and one
                               control list per platform (windows.mjs, linux.mjs, android.mjs); linux-numbers.mjs: where
                               each Linux control sits in the Ubuntu 26.04, Rocky 9 and Rocky 10 benchmarks
  schema/test-vectors/         shared vectors (canonical JSON, envelopes, unlock codes) every agent's tests check
  schema/drivers/roots/        Microsoft Root Certificate Authority 2010 and 2011 (DER), the only roots driver
                               files are trusted under (SHA-256 pinned in mdm_feeds::authenticode)
  schema/firmware/roots/       root certificates of the Linux Vendor Firmware Service, the only signer firmware is
                               taken from (sources and hashes in its README.md; mdm_feeds::lvfs)
  schema/demo/                 app-traces.json: real installs recorded on the lab VM for demo mode's sample devices;
                               regions.json: demo mode's made-up people, company names and helpdesk (name, phone from
                               ranges reserved for fiction or an internal extension, hours) per region of
                               `locale.region`; embedded by mdm-api (setup.rs `demo_region`); never real names
  schema/app-icons/            well-known apps by name -> icon kind, for apps without an icon: app-icons.json by hand,
                               app-icons-feeds.json from the winget, Chocolatey and Linux package lists, both packed
                               into app-icons.bin (build.py, --pack after a change by hand); embedded by mdm-core, packaged in android/core; names only, never a maker's logo (those are in app-logos)
  schema/app-logos/            icons for well-known apps with a small icon, none, or one on a solid background (owner, 26 Dec
                               2026: the project's own logo, else redrawn after the original by redraw.py; where the maker's
                               rules allow neither, `generic`: only the platform's icon for its kind): app-logos.json,
                               matched by package ID on a public feed, never by name; sources and rules in THIRD-PARTY.md;
                               read by mdm-app-logos from MDM_APP_LOGOS_DIR, never built into a program
  schema/app-families/         known.json: packages of different feeds that are the same app (embedded by mdm-api app_family.rs)
  schema/agents/               variants.json: every agent file of a release (name, package key, platform,
                               architectures, supported systems with oldest and newest release); read by the
                               packaging names' test, `keytool index-make` and the release notes
  schema/feeds/                presets.json: ready-made feeds (Debian, Ubuntu, Rocky, Alma, EPEL, vendors,
                               Chocolatey, winget, F-Droid) and keys/ with the publishers' signing keys
                               (trust anchors, fingerprints pinned in mdm_feeds::presets; README.md lists
                               sources); embedded by mdm-feeds, served at /api/v1/app-feeds/presets;
                               a new installation gets every preset as a feed at its first start
                               (mdm-api setup.rs), so add only public repositories here
  schema/inventory/            security-tools.json: catalog of anti-malware, EDR, SIEM, vulnerability and NAC
                               products the agents detect (Windows services, systemd units, packages, Android
                               packages, Security Center names); embedded by mdm-core, packaged in android/core
  server/                      Rust workspace
    README.md                  how to run it; endpoints; env vars; versioning and key mechanics
    Cargo.toml                 workspace; shared dependency versions live here
    crates/mdm-core/           agent-safe shared types (no HTTP/DB deps): api (/device/v1 wire contract),
                               versions (negotiation, fallback_order), keys (KeyRole, statuses, kid),
                               arch (which processors an app package runs on: mdm.architectures / mdm.abis),
                               device_address (device address without a DNS record: `mydm-device.<console name>`;
                               Java twin core/DeviceAddress, app net/DeviceRoute),
                               canonical (RFC 8785), envelope (envelope@1, KeyManifest, TrustStore),
                               policy (PolicyVersion, GroupManifest, merge, Command), unlock (unlock@1),
                               secrets (scheme-prefixed hashes), install (+ scripts/install.sh, install.ps1),
                               vault (vault_seal@1, password generation, /device/v1/credentials wire types),
                               admin_access (temporary admin rights: setting, report and decision types),
                               inventory, platform, security_tools (inventory section `security_tools`:
                               products, signature freshness, Coverage with NotReported for older agents),
                               drivers (inventory section `pnp_devices`: present devices, hardware IDs, driver
                               in use; match rank and the "is an update for" rule shared by agent and server),
                               app_control (desktop.app_control@1 / android.app_control@1: rules, the
                               merge, built-ins, suggestions, auto-approve rules, wire types of
                               /device/v1/app-control/* and the local socket's blocked list; contract §24);
                               services (windows.service@1, mdm.agent_protection@1, inventory sections
                               `services`/`agent_protection`, catalogue schema/inventory/windows-services.json,
                               publish checks and SDDL rules shared with the agent; contract §26);
                               signin_factor (desktop.signin_factor@1: who is asked, TOTP/HOTP and recovery
                               code checks, lockout, /device/v1/factors wire types; contract §35); otp (HOTP,
                               TOTP, base32, shared with the console's factors); fido (security keys, §35.9:
                               CTAPHID framing, CTAP2 with both PIN protocols, U2F, assertion checks;
                               soft.rs: a software key for tests behind feature `soft-fido`);
                               storage (storage budget and prune plan shared by server and agents,
                               RotatingLog: size-limited log files; docs/design/storage-limits-and-logging-controls.md);
                               android_privacy (Android management modes, which token mode enrolls
                               which device, BYOD inventory stripping; contract §31);
                               user_sync (contract §36: vault header, Argon2id + HKDF key, XChaCha20-Poly1305
                               items, keyed item IDs, three-way merge, app definition guard rails, wire types
                               of /device/v1/user-sync/*; Java twin android/core UserSync);
                               installed_name (which name in Apps and features is an app: the one rule for agent, server
                               and the agent's PowerShell, and the narrower `is_to_remove` for whatever takes an app
                               away; never compare `display_name` another way);
                               downloads (inventory section `downloads` and the pause events of
                               mdm.download_rules@1, contract §45; decisions in Java core/DownloadRules);
                               games (inventory section `games`, contract §63: launchers and games, what the
                               change log keeps, `off` when reporting ends);
                               containers (inventory section `containers`: container engines,
                               containers, images, Kubernetes; parse/normalise, per-item change-log keys);
                               tests/vectors.rs writes and checks schema/test-vectors
                               compliance (phase 6 engine core: Profile/Rule/Check for registry, file,
                               service, sysctl, package, security_policy, audit_policy, mount,
                               kernel_module; framework references; tailoring, exceptions, evaluate() over a Probe
                               the agent implements, score/state, remediation_plan(); feature `scap`:
                               XCCDF/OVAL import stub, server only, enabled through mdm-api)
    crates/mdm-content/        ContentStore: files by SHA-256 (interim library until the mdm-content service)
    crates/mdm-pki/            CA library (rcgen; ECDSA P-384, RSA 4096, P-256 legacy): offline root, intermediates from CSRs, device and server certs
    crates/mdm-codesign/       Authenticode signing of EXE and MSI (PE and compound-file digests, PKCS#7) and RFC 3161 time
                               stamps (request, check, and the local time-stamping authority); pure Rust, no signtool
    crates/mdm-ceremony/       offline keys made in the browser (WebAssembly for the console's Key setup page, and a library
                               for tests and `keytool kit-open`): trust roots, root CA, intermediates signed from the server's
                               requests, manifest signature, recovery kit `recovery_kit@1` (age passphrase); pure Rust, no
                               `ring` (rcgen without default features, `p256`): never add mdm-pki or mdm-keytool to it;
                               formats.rs: CA files as PEM, DER and P12 (its certificate list never returns a key)
    crates/mdm-apk/            APK reader: package, versionCode, SDK levels, label (resources.arsc), v2/v3 signing certificates
    crates/mdm-app-logos/      the icons that come with MyDM for well-known apps (schema/app-logos): which package each is for, drawing them
    crates/mdm-pkgicon/        an app's icon from its package (APK with adaptive icons drawn, EXE, MSI, .deb, .rpm) as PNGs in every size to 512;
                               raster.rs: every picture from outside decoded with limits; `--example icon <out> <file>...`
    crates/mdm-pkginfo/        desktop package reader (pure Rust): MSI Property table (incl. ALLUSERS scope), .deb
                               control, .rpm header, EXE version resource and installer kind (NSIS, Inno Setup,
                               WiX bundle) with silent_args(); `--example inspect <file>`; MSI architecture from the
                               summary Template; inf: driver INF files (name, version, class, processors, hardware IDs); build: minimal valid .deb, .rpm and MSI for tests (agent releases are
                               checked against their file, so tests need real packages)
    crates/mdm-netboot/        network boot: TFTP server, ISO 9660 and UDF readers (`media::Media`), iPXE menus,
                               arch.rs (image and machine processor architectures, what fits),
                               Ubuntu autoinstall, Rocky kickstart, Windows unattend/first-boot rendering
                               (served by mdm-device under /boot/v1; admin API /api/v1/boot)
    crates/mdm-exchange/       server side of the bundle exchange with a remote staging machine (work bundles, results
                               import, upload parts), shared by mdm-api and mdm-device's /staging/v1
    crates/mdm-feeds/          app feed clients for staging (also fdroid.rs: F-Droid index v2 with ABI splits, and jar.rs:
                               signed-JAR check of entry.jar against the repository key's fingerprint; fixture and its
                               generator in tests/fixtures/fdroid): NuGet v2 (Chocolatey), NuGet v3, winget (GitHub
                               community repo, REST sources), apt (signed InRelease/Release.gpg checked with the
                               `pgp` crate, Packages index and .deb by SHA-256; fixture repo and its generator in
                               tests/fixtures/apt); authenticode.rs: Authenticode check of driver .cab files
                               against pinned Microsoft roots (fixtures and their generator in
                               tests/fixtures/authenticode); rpm.rs: yum/dnf repositories (repomd.xml checked against
                               repomd.xml.asc, primary metadata streamed with quick-xml; fixture and its
                               generator in tests/fixtures/rpm); alpine.rs: Alpine (apk) repositories (signed
                               APKINDEX.tar.gz v2 or packages.adb v3, PEM RSA keys, every .apk checked against
                               the index by verify_package) and adb.rs: apk-tools 3's ADB container (blocks,
                               values, signatures, v3 packages streamed); fixtures made with abuild-sign and
                               apk-tools 3 in tests/fixtures/alpine (make_fixture.sh runs in an alpine container);
                               catalog.rs: whole catalogs of Chocolatey/NuGet
                               v2 feeds and of the winget community source index (source2.msix) for the
                               offline search cache; sqlite.rs: read-only pure-Rust SQLite table reader
                               (winget's index.db; fixture generator in tests/fixtures/winget); msucatalog.rs: Microsoft Update
                               Catalog pages for driver lookups (search pages, details, download dialog;
                               hand-written fixture pages in tests/fixtures/msucatalog); resume.rs: large downloads that go on
                               where they stopped (Range, If-Range, ETag); choco: .nupkg +
                               install-script conversion (parsed, never run); hold: quarantine and per-group
                               rollout rules; `--example check`
    crates/mdm-saml/           SAML 2.0 service provider (pure Rust, no libxml2/xmlsec): strict XML DOM (no DTD,
                               size and depth limits), exclusive c14n, enveloped XML-DSig (RSA-SHA256/512, ECDSA P-256)
                               with keys only from configured certificates, Response/Assertion checks (one assertion,
                               InResponseTo, Audience, Recipient, Destination, 2-minute skew), IdP metadata, signed
                               Redirect AuthnRequests; feature `test-idp`: a signing identity provider for tests
    crates/mdm-wsus/           offline update catalog (wsusscn2.cab) reader: sequential cabinet/LZX reader (cabx),
                               package.xml (updates, classification, products, supersedence, bundles, URLs),
                               per-revision KB, title, severity, payload files with digest checks, raw metadata fragments;
                               wusp: MS-WUSP server side (OfferSet, SOAP requests and answers); import: catalog
                               rows (top-level updates with titles, KB, severity, products, supersedence, files); `--example summary`
                               (whole catalog in ~30 s), `--example payload` (an update's files; verify a download)
    crates/mdm-admx/           Administrative Templates (pure Rust): ADMX/ADML reader, Catalog (search,
                               categories, detail), resolve(): Enabled/Disabled + options -> Registry.pol
                               values as the Group Policy editor writes them; decode_text (UTF-8/UTF-16)
                               gpo.rs: import of Microsoft security baselines (SCT zips, GPO backups:
                               registry.pol, GptTmpl.inf, audit.csv) into a policy template + audit profile
    crates/mdm-signer/         Kek (rollable key-encryption keys, seal/open), Signer (online policy/command
                               keys), draft_manifest / publish_manifest. Interim in-process library
    crates/mdm-db/             PostgreSQL access, sqlx migrations in migrations/; keys.rs for signing_keys/key_manifests;
                               settings.rs: global server settings registry (REGISTRY), validation, storage, 10 s cache;
                               os_updates.rs: Windows update catalog (os_updates, os_update_files, os_update_catalogs);
                               os_catalog.rs: its download by staging (status, schedule, progress; os_catalog_sync);
                               cleanup.rs: what the nightly cleanup revokes, retires and deletes; cleanup_runs
                               roles.rs: restricted DB roles (staging grants, schema_ready);
                               groups.rs: device groups; `archive` deletes one (deleted_at, renamed; history kept);
                               drivers.rs: driver lookups, catalog candidates, cached files, Drivers policies;
                               replacements.rs: device replacements (contract §43; status pending, enrolled, done);
                               locations.rs: device location reports and location sites (contract §42);
                               end_users.rs: device users (people assigned to devices after enrollment;
                               not console accounts, which are users.rs / admin_users);
                               user_sync.rs: settings sync links, vaults, ciphertext items, limits, link codes
    crates/mdm-http/           ApiError, bearer(), check_len(), page_limit(), version/deprecation headers, tracing, shutdown
    services/mdm-api/          /api/v1 admin API (+ /api/versions); setup.rs: first start of a new installation
                               key_setup.rs: GET /api/v1/key-setup (what keys and CAs are missing, where the CA pin comes
                               from); upgrade.rs: the upgrade wizard (server_versions, CHECKS, docs/UPGRADING.md built in)
                               signin_page.rs: the sign-in broker's public page /s/<code> (identity provider
                               sign-in through oidc.rs, Approve or Deny, cookie-bound to one browser);
                               signin_factors.rs: a device user's sign-in factors and their reset (step-up, reason,
                               signed reset_signin_factors per device; also per device for local accounts);
                               signin_tokens.rs + token_import.rs: hardware OTP tokens (PSKC/CSV import, sealed
                               seeds, assign by serial; contract §35.8);
                               (default feeds, MDM_DEMO demo data); boot.rs: /api/v1/boot (images, profiles,
                               hardware, pairings, codes, sessions) and devices/{id}/reinstall; end_users.rs: device
                               users and CSV import; app_control.rs: app lists, training,
                               suggestions, replay, events, requests, publish-time entries (contract
                               §24); policy.rs: policies, group manifests (`check_settings` and `publish_in`
                               are the one publish path; policy_drafts.rs: unpublished drafts, docs/design/
                               policy-drafts-and-install-plans.md), app_bulk.rs: several apps at once,
                               commands, unlock codes, keys; effective.rs: effective policy of a device
                               or group (the agents' merge per platform, each setting traced to its
                               policy and version with what it overrode, MergedPolicy::trace; read-only,
                               docs/design/policy-model.md "Effective policy"; also setting_history: one
                               setting across every version of a policy); vault.rs: credential vault (list, view with
                               step-up, rotate); admin_access.rs: temporary admin rights
                               queue, approve/deny/revoke/grant; admx.rs: template import/search, resolves
                               windows.admin_templates@1 at publish; updates.rs: approved_at stamping; os_updates.rs: Windows
                               update catalog import (wsusscn2.cab -> os_updates, then the approval rules) and list;
                               windows_update.rs: which server Windows Update asks (settings windows_update.*: MyDM or an own
                               WSUS server), carried by each group's Settings policy;
                               os_catalog.rs: imports the catalog staging downloaded, catalog-sync route, old files;
                               settings.rs: /api/v1/settings, KEK-sealed secret settings, public /auth/branding;
                               web_apps.rs + web_app_icons.rs: web app catalogue, icon sets (resvg), fields
                               of desktop.web_app@1 / android.web_app@1 filled at publish (contract §28);
                               package_icons.rs, package_jobs.rs, server_load.rs, app_icon_publish.rs: the queue of
                               packages to read for icons, its routes, how busy the server is, new icons into policies;
                               web_app_detect.rs: the icon staging found on the site (mdm_feeds::site_icons, mdm-staging
                               web_app_icons.rs) made into an icon set and signed into the policies that use it;
                               app_templates.rs: application templates (schema/app-templates) applied to a group: track
                               with automatic approval, link installed copies, offer through a per-template policy;
                               replace.rs: replace device (contract §43: start, preview, list, cancel, and the 5-minute step
                               that sends the old hardware's wipe; enrollment links the new record in mdm-device);
                               erase.rs: erasing Windows and Linux computers (contract §53: who may, the checks, the
                               boot profile; `mdm-device` erase.rs takes the agent's answers; `mdm_db::erases`);
                               locations.rs: device locations, location sites, lost-mode and locate commands (contract §42);
                               cleanup.rs: nightly cleanup (replaced update approvals, old app versions, unused files);
                               storage.rs: hourly storage budget check of the content store (storage.*; report or prune
                               unused files through cleanup::in_use / delete_blob; GET /api/v1/storage);
                               build.rs embeds schema/settings and schema/templates
    services/mdm-device/       /device/v1 device API, /device/discovery, /mdm/install.*; sync.rs: sync,
                               acks, reports, key-manifests (+ tests/flow.rs, tests/policy_flow.rs);
                               vault.rs: credentials escrow/applied/status and rollback detection;
                               admin_access.rs: /device/v1/admin-access/report;
                               user_sync.rs: /device/v1/user-sync/* (link, vault header, pull, push with
                               compare-and-set and limits; ciphertext only);
                               wsus.rs: built-in WSUS endpoint (Windows Update's MS-WUSP, at the root and /wsus/v1)
                               signin.rs: sign-in broker requests, polls and one-time tickets (contract §34);
                               enrollment by ticket sets the person as device user
                               ingest.rs: ingest queue (reports taken while busy, applied by its worker)
                               factors.rs: sign-in factors (registration, confirm, the device's list with
                               secrets, usage; contract §35)
    services/mdm-broker/       MQTT 3.1.1 push (own server, rumqttc codec): mTLS identity, per-device topic ACLs,
                               NOTIFY mdm_push from mdm-api -> nudges; acks over MQTT
    services/mdm-supervisor/   PID 1 of the container: starts the services of MDM_ROLE, restarts them, /healthz;
                               owns the console port: status page and /system/v1/status|events while the API
                               is down (status.rs, front.rs, status.html), proxy to mdm-api once it answers;
                               services report progress as `MDM-PROGRESS {json}` lines (mdm_db::report_progress);
                               resources.rs: /system/v1/resources (cgroup memory, memory per service, content
                               volume free space and write speed, link speed) for the sizing panel
    services/mdm-staging/      remote.rs, remote_https.rs: a staging machine away from the server (own database,
                               state file with its keys, signed bundles over HTTPS or a carried folder); package_sets.rs: what an
                               apt or dnf app needs, per distribution release;
                               the only process that calls app feeds: polls tracked apps, converts new versions
                               into the content store (tests/app_updates_flow.rs: mock feed end to end);
                               drivers.rs: catalog lookups for the fleet's hardware, downloads of approved drivers;
                               os_catalog.rs: downloads the Windows update catalog (wsusscn2.cab)
    tools/mdmctl/              admin command line over the public /api/v1 (docs/ADMIN-CLI.md): login (local
                               account + TOTP, or API token), profiles in the user's config file, table/wide/json
                               output, devices, groups, policies and templates, enrollment, apps and feeds, Windows
                               updates, network boot, device users, admins, API tokens, settings, audit, `api` for
                               any endpoint; tests/cli.rs runs the binary against mdm-api and mdm-device
    tools/mdm-keytool/         offline keys as a library, run as `mydmctl keytool <command>` (the
                               `mdm-keytool` binary stays as an alias for scripts): Ed25519 trust root
                               (root-new, manifest-show, manifest-sign), release key (release-key-new,
                               release-sign: agent_release@1 with --os limits, or --from-index), agent
                               index (index-key-new, index-make, index-sign) and X.509 root CA
                               (ca-root-new, ca-sign-intermediate)
    deploy/compose.dev.yml     dev PostgreSQL only; deploy/dev-db.sh creates or starts it as the persistent container mdm-db;
                               deploy/lab-setup.sh bootstraps lab signing (trust root, keys, manifest v1)
  agent/mdm-ebpf/              the Linux agent's BPF LSM programs (Aya, own workspace, nightly + bpf-linker through
                               its build.sh into agent/dist/mdm-ebpf.o; the agent embeds it with feature `ebpf`);
                               agent/mdm-ebpf-common: map names and layout both sides share (server workspace member)
  agent/spikes/bpf-lsm/        BPF LSM spike (docs/design/linux-bpf-lsm-spike.md): own workspace, Aya program on
                               bprm_check_security and a static probe; build.sh builds both in a container
  agent/packaging/             build.sh (podman): static binaries (agent, tray), .deb, .rpm (build-linux.sh), MSI with
                               (all for x86_64, aarch64 and i686: ARCHES limits them; build-windows-cross.sh cross-builds
                               the Windows exes with MinGW and llvm-mingw for CI; agent/README.md "Architectures")
                               wixl and osslsigncode (build-msi.sh, mdm-agent.wxs, tray and mydm-sync included when mdm-tray.exe
                               and mdm-sync.exe sit next to the agent exe); lab-codesign.sh; systemd test image
                               build-freebsd-cross.sh (`build.sh freebsd`): mydm-agent-<v>-freebsd-<arch>.pkg for x86_64,
                               aarch64 and i686 (FreeBSD 14 only) on Linux (clang, lld, FreeBSD 14.0's base system by SHA-256; make-freebsd-pkg.py
                               writes the package); build-freebsd.sh is the part shared with a build on FreeBSD itself
  agent/mdm-agent/             Rust agent for Windows and Linux (member of the server workspace: build and test
                               with `cargo … -p mdm-agent` from server/); Sys trait + FakeSys for plugin tests,
                               tests/e2e.rs and tests/vault.rs against the real server code;
                               credentials.rs: rotating local admin passwords (credential vault);
                               app_control/: allow and block lists (mod.rs: book, runtime, sync,
                               commands, tray list; linux.rs: fanotify watcher, dpkg/rpm identity,
                               package pins; windows.rs: process watch, App Control for Business policy);
                               admin_access.rs: temporary admin rights (desktop.temporary_admin@1:
                               Administrators group by SID, Linux sudoers rule; tests/admin_access.rs);
                               bitlocker.rs: BitLocker recovery keys as vault items (windows.bitlocker@1,
                               WMI Win32_EncryptableVolume through PowerShell; tests/bitlocker.rs);
                               disk_encryption.rs: mdm.disk_encryption@1 (Windows: BitLocker on after the
                               recovery key is escrowed, TPM / TPM + PIN, FVE policy values with undo;
                               Linux: LUKS2 unlocks reported; tests/disk_encryption.rs);
                               content.rs: package cache for settings that reference content by SHA-256;
                               removal.rs: removal requests and the notice before an approved unenroll (contract §51);
                               ports/: listening ports (contract §79): linux.rs (nftables table inet mydm_ports), windows.rs
                               (local group policy firewall store, the firewall's log); plugins/port_exceptions.rs;
                               tests/ports_netns.rs runs the rules in a network namespace, in a VM
                               server/deploy/lab-win-ports-test.py (rules) and lab-win-ports-agent-test.py (agent), lab-linux-ports-agent-test.py;
                               erase.rs: erasing the computer (contract §53: its own checks, Windows' Reset this PC,
                               a one-time GRUB entry into the boot profile's installer on Linux); overwrite.rs: the
                               second pass that overwrites what Windows' reset left (free space, file slack)
                               clock.rs: wrong clocks and signed server time (contract §33: impossible-clock floor
                               for TLS and policy checks, `/device/v1/time`, `Sys::set_clock`, `os.clock`);
                               cpu.rs: the machine's own processor (registry PROCESSOR_ARCHITECTURE, uname -m);
                               packages for another one are never fetched, installed or offered in the store;
                               containers.rs: container engines, containers, images and Kubernetes clusters, read-only
                               (Docker and Podman there; containers/runtimes.rs: containerd, CRI-O, LXC, LXD, Incus,
                               nspawn, Apptainer; containers/kubernetes.rs: clusters, nodes, workloads, pods, Helm);
                               `mdm-agent inventory [section]` prints the inventory without sending it;
                               plugins/services.rs: windows.service@1 (undo, registry fallback for
                               protected services, safe apply); winsvc.rs: SCM calls; protection.rs:
                               the agent's own service (recovery, SID, folder ACL, mdm.agent_protection@1);
                               schedule.rs: business hours and activity holds (mdm.update_schedule@1): Gate
                               entered for a round, `schedule::check(kind, item, security)` from any plugin
                               that installs an update, held-since records in update-holds.json, Linux
                               logind idle/inhibitors, tray activity reports, restarts when allowed;
                               selfremove.rs: removing the agent after unenroll; kept.rs: unenroll that
                               keeps the hardening (KEEP_ON_UNENROLL, kept-settings.json, restore-settings); security_tools.rs:
                               anti-malware/EDR/SIEM/NAC detection (Security Center, Get-MpComputerStatus,
                               services; systemd units, packages, mdatp, ClamAV database date); update.rs: signed
                               self-update (agent_release@1) with a rollback watchdog script;
                               local.rs: the local socket for the user's apps (agent_local@1);
                               usersync.rs: relay of the settings sync client's `usersync_*` requests to the
                               server for the connection's own OS account, MQTT nudges (never sees plaintext);
                               account_picture.rs: the one synced value the service sees plain, the caller's
                               own Windows account picture (`usersync_set_account_picture`; security path);
                               appstore.rs: app store requests (desktop.store_app@1);
                               store_history.rs: what was installed, updated and removed, one year (§72);
                               store_updates.rs: Windows updates in the store, from Windows' history (§72);
                               plugins/applications.rs also has desktop.app_upgrade@1 (upgrade only
                               where an older version is installed; never fresh, never down, never removes);
                               compliance.rs: the compliance engine's Probe (registry, file, service,
                               sysctl, package; read-only through Sys) and `mdm-agent compliance <file>`;
                               compliance_profile.rs: desktop.compliance_profile@1 (§20);
                               drivers.rs: inventory section `pnp_devices` (live device properties);
                               plugins/driver_updates.rs: windows.driver_updates@1 (pnputil install and
                               rollback, signatures checked)
                               plugins/web_apps.rs: desktop.web_app@1 (Start menu shortcut through
                               shortcut.rs and IShellLinkW, Installed apps entry; Linux .desktop file and icons)
                               plugins/runtimes.rs + runtimes.rs: desktop.runtime@1 (Visual C++, .NET, .NET Framework: registry
                               detection, newer copies kept, never removed; rules in mdm_core::runtimes)
                               plugins/k3s.rs: linux.k3s@1 (single-node k3s from the content store) and linux.k3s_app@1
                               (Helm charts through k3s' manifests folder); rules in mdm_core::k3s
                               plugins/helm_release.rs: linux.helm_release@1 (updates Helm apps installed by hand and keeps
                               their settings; contract §61); rules in mdm_core::helm_release
                               plugins/branding.rs: desktop.branding@1 (wallpaper, lock screen, screensaver, About
                               logo, Plymouth boot logo; images copied to C:\Windows\Web\MyDM or /usr/share/mydm/branding)
                               signin.rs: user sign-in (agent_signin@1 socket, root/SYSTEM only; full round before the
                               account is made; signin-accounts.json); plugins/user_signin.rs (PAM wiring, tile
                               registration), plugins/kiosk.rs (windows.kiosk@1 Assigned Access, linux.kiosk@1 cage)
                               plugins/directory_signin.rs: linux.directory_signin@1 (Himmelblau, authd, SSSD idp:
                               install, config, NSS/PAM through the distro's tool, sudo rule, undo; contract §39)
                               password_reset.rs: remote password reset (contract §40): the device's seal key, local
                               accounts inventory, temporary passwords and their end; winaccounts.rs: NetUser* calls
                               signin_factors.rs: second factors at the OS sign-in (contract §35): factors sealed
                               under the offline secret in signin-factors.json, synced from /device/v1/factors,
                               TOTP/HOTP/recovery checked offline with lockout on the monotonic clock, bypass code
                               tray_start.rs: the tray by default on every desktop: which Linux machines have one (same
                               rule as install.sh `has_desktop`), started once per agent version for people signed in
                               tray_watch.rs: a tray that stopped, started again as the person; anything that closes
                               the tray on purpose calls `tray_watch::hold` first, or it comes back meanwhile
                               fido_hid.rs: FIDO HID devices for security keys (Windows HID API as SYSTEM,
                               Linux /dev/hidraw*; tests swap in software keys with set_test_devices);
                               device_sso.rs: the OS session starts and ends the SSO session (contract §41);
                               plugins/device_sso.rs: browsers' AutoSelectCertificateForUrls;
                               plugins/signin_factor.rs: desktop.signin_factor@1 on Linux (pam_mydm.so factor line
                               after the password check of each listed surface's PAM file)
  ui/mdm-ui-core/              client core for the user apps (workspace member): agent_local@1 client with
                               version fallback and server identity check, shared wording (text.rs),
                               translations (i18n.rs; catalogs in locales/<tag>.json, embedded),
                               factors.rs: the Sign-in security flow (contract §35.7) behind a FactorUi trait,
                               QR modules with the quiet zone and half-block text
  ui/mdm-tray/                 tray icon: Win32 notification icon (win.rs) and Linux StatusNotifierItem
                               (linux.rs, ksni, no GTK); runs as the user, autostarted by the packages;
                               store.rs + store/: "Open App Store" (the WinUI 3 app where it runs, else
                               the web store it serves on loopback with a one-time launch token);
                               `--store`, `--store-strings` (the store's words as JSON);
                               open_page.rs: on Linux the browser, else a WebKitGTK window (store/window.py):
                               never take a started xdg-open for an open page;
                               native.rs: the desktop's own app first (ui/mdm-linux), the page when there is none;
                               activity.rs: what the user is doing (idle time, full screen, microphone or
                               camera), sent as agent_local@1 `activity` while Status.activity_wanted;
                               screensaver.rs: copied as MyDM.scr it is the branding screensaver (WIC decoding);
                               sso.rs: signed in to work apps (contract §41): the browser certificate in the
                               person's key store (sso_win.rs: NCrypt with the TPM; sso_nss.rs: certutil),
                               `--sso-once`;
                               factors.rs: "Sign-in security…" dialogs (Windows: QR and codes kept out of
                               screen capture; Linux: zenity/kdialog), `--signin-security`
  ui/mdm-store/                WinUI 3 App Store for Windows 10 1809+ (C++/WinRT, no .NET; unpackaged,
                               self-contained; App.xaml only for resources.pri, window built in code): talks to the
                               agent pipe only, words from `mdm-tray --store-strings`; MSBuild of VS 2022 C++ tools
                               (MyDM.Store.vcxproj, packages.config); build-msi.sh adds the output folder as store\
  agent/pam-mydm/              pam_mydm.so: Linux sign-in screens and `login` hand MyDM credentials to the agent's
                               sign-in socket (agent_signin@1); wired in by desktop.user_signin@1, never into sshd
  ui/mdm-user-sync/            mydm-sync (cargo bin mdm-sync): the person's settings sync client, run as the person;
                               engine.rs (rounds, three-way merge, conflicts), store.rs (local state, bases kept as
                               ciphertext), keystore.rs (kept key: Credential Manager, Secret Service), transport.rs
                               (agent relay, in-memory server for tests), providers/ (git credential helper, env tokens)
  ui/mdm-credprov/             Ask IT tile: credential provider DLL for the Windows administrator prompt
                               (Rust COM with the `windows` crate; text.rs is platform-neutral and tested;
                               cargo builds mdm_credprov.dll, the MSI installs it as mydm-credprov.dll, the
                               agent registers it only while `uac_tile` is on); signin_tile.rs: the sign-in screen's
                               work-account tile (CPUS_LOGON, second COM class), registered by desktop.user_signin@1;
                               factor_tile.rs: wrapper of Windows' password provider + filter asking for the second
                               factor (desktop.signin_factor@1, contract §35.4; words and decisions in factor_text.rs)
  android/                     Gradle project (wrapper 8.14.4, AGP 8.5, Java 17, no Kotlin)
    core/                      pure-Java verification, merge, unlock, SyncEngine, VaultSeal, SecurityTools
                               (JVM tests vs schema/test-vectors; schema/inventory is a resource directory)
    app/                       the agent, flavours offline (default, no Google libs) and gms;
                               backend/PolicyBackend + DpcBackend; sync/SyncJobService; provisioning/;
                               location/LocationReporter (contract §42 reports) and backend/LostModeManager
                               + ui/LostModeActivity (lost mode; decisions in core Location and LostMode)
    launcher3/, launcher3-icons/  the kiosk launcher: AOSP Launcher3 from android-13.0.0_r1 and its icon loader
                               (Apache-2.0, kept as published under upstream/; our own manifest, build file,
                               NOTICE.txt with the changed files), library modules the agent app includes;
                               keep upstream changes small and marked (launcher3/README.md); our kiosk code in
                               launcher3/src/net/yplo/mydm/launcher; the agent makes it home for multi-app kiosks
                               (backend/KioskManager) and falls back to ui/KioskActivity after three crashes
                               (backend/KioskHomeGuard); shared rules in core/KioskHome
    scripts/emulator-e2e.sh    scripted emulator run against a local server
  console/                     web console: TypeScript + React + Vite, only /api/v1; forms from schema/settings;
                               sizing.ts + sizingPanel.tsx: server sizing (feature catalogue with memory, disk and
                               network needs, recommendations; stacked memory bar on the Settings page);
                               imageField.tsx + brandImage.ts: image fields (x-editor "image"): upload, or a
                               generated rolling-hills wallpaper or text logo drawn on a canvas, BMP encoder;
                               apps.tsx: the Apps page (tabs: catalog, feeds, updates, installed, web apps,
                               app control, agent packages; `appsRedirect` keeps old routes), the app's page and
                               Add to policy; policyApps.tsx: a policy's apps and device groups;
                               driverAdd.tsx: adding a driver by hand (fields filled in by `POST /drivers/inspect`);
                               webApps.tsx: web app catalogue page and WebAppPicker (x-editor "web_app");
                               access.tsx Sso + ssoForm.ts: the single sign-on form (PUT /api/v1/oidc body, defaults);
                               policyCompare.tsx: compare and merge two policy versions or templates (logic in
                               policyMerge.ts; "stricter wins" in policyStrict.ts, from the schemas' x-merge,
                               x-key and x-stricter); effectivePolicyView.tsx: the Effective policy tab of a
                               device (route #/device/<id>/effective opens it) and of a group (logic and
                               export in effectivePolicy.ts); sheet.ts: CSV and .xlsx writer for "export for review"
                               (rows from settingsExport.ts; never add a spreadsheet library);
                               navTree.ts + sidebar.tsx: the navigation tree (owner, 7 Dec 2026: six areas; a new page
                               gets a node in the area it belongs to, never an area of its own, and a page's parts
                               are nodes with addresses, not tabs); sideTree.tsx: TreeLayout, the tree beside a page
                               with many sections (Settings, a device at #/device/<id>/<section>, Groups): a new
                               device section is an entry in DeviceDetail's groups and sections;
                               settingPicker.tsx: "Add a setting" by category;
                               picker.tsx: Picker and MultiPicker, the searchable list; knownPicker.tsx: the same
                               filled from the server (PickSource: device groups, devices, accounts, apps, time zones):
                               a field that names something the server knows uses these, never a typed name;
                               processes.ts (types, logic) + processesApps/Devices/People/Security.ts (the steps)
                               + processView.tsx + processDraw.ts (Mermaid, loaded on demand): the diagram behind
                               the info icon beside a page's title (docs/design/process-diagrams.md). A new page
                               gets a process or joins the routes of one; a step names its API calls and
                               permissions, and processes.test.ts checks them against schema/openapi/api-v1.json,
                               so change the step together with a permission or a route;
                               osCatalog.tsx: the Windows update catalog on the Apps page (download, schedule, upload);
                               updateSource.ts: which Windows Update settings the chosen source shows, hides or puts
                               under Advanced (a hidden draft is never checked or saved);
                               settingsTree.ts: the Settings tree (every configuration item is a part of a section
                               there: a new configuration page or settings category joins the section it belongs to
                               in TREE, never a navigation entry of its own; part ids stay addresses, moved pages
                               keep their old address in settingsRedirect);
                               downloads.ts: the device page's Downloads line (contract §45);
                               dashboard.tsx: the home page (#/dashboard, the console's start page; one
                               read-only call GET /api/v1/dashboard; a new home tile joins that answer);
                               translations in src/i18n.ts and src/locales/<tag>.json (scripts/i18n-*.mjs)
                               apiDocs.ts + apiDocsView.tsx: the API documentation page (#/api-docs) from /api/v1/openapi.json
  deploy/Containerfile         the one mdm image (supervisor, services, console); deploy/compose.yml: mdm + PostgreSQL
  yocto/meta-mydm/             Yocto Project layer: mydm-agent recipe (the static Linux agent, hash-checked), systemd
                               units and SysV script, mydm-provision (enrollment from a file at boot), marker
                               /usr/lib/mydm/built-in, mydm-image-minimal; yocto/kas/ reference build (poky scarthgap)
```

Not built yet: agent plugins as cargo features, a GNOME Shell extension, and the services marked planned in `ARCHITECTURE.md` §6.
