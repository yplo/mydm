# MyDM server (phase 1 scaffold)

Rust workspace for the MDM server: device enrollment, the device registry and
device inventory, built to the rules in `../PLAN.md` and `../AGENTS.md`
(versioned, fall-back compatible APIs; every key and secret rollable).

| Crate | What it is |
| --- | --- |
| `crates/mdm-core` | Shared, agent-safe types: platforms, `/device/v1` wire contract, inventory hashing and diffing, API versions and discovery, key roles and statuses, one-line install commands and the bootstrap scripts |
| `crates/mdm-http` | `ApiError`, bearer parsing, version/deprecation headers, tracing, shutdown |
| `crates/mdm-db` | PostgreSQL schema (`migrations/`) and queries: tokens, devices, inventory, audit chain, signing keys and key manifests, policies and group manifests, commands and reports |
| `crates/mdm-signer` | Online signing (policy and command keys, wrapped under a rollable KEK), key manifest drafting and checking, sealing of secrets at rest. Interim in-process library until it becomes its own service |
| `tools/mdmctl` | Admin command line over `/api/v1` (sign-in, devices, groups, policies, enrollment, apps, updates, network boot, users, tokens, settings, audit); guide in [`docs/ADMIN-CLI.md`](../docs/ADMIN-CLI.md) |
| `tools/mdm-keytool` | Offline trust-root tool: create a root, review and sign key manifests away from the server |
| `services/mdm-api` | Admin REST API, `/api/v1` |
| `services/mdm-device` | Device API, `/device/v1`, discovery, and the `/mdm/install.*` bootstrap scripts |

<!-- toc:begin -->
**Contents**

- [Run it](#run-it)
- [Endpoints](#endpoints)
- [Versioning and fallback](#versioning-and-fallback)
- [Keys and secrets](#keys-and-secrets)
  - [Setting up signing (lab)](#setting-up-signing-lab)
- [Agent self-update](#agent-self-update)
  - [Rollout, packages on demand and server updates](#rollout-packages-on-demand-and-server-updates)
- [One-line enrollment](#one-line-enrollment)
- [App feeds and staging](#app-feeds-and-staging)
- [Compliance engine (phase 6, core only)](#compliance-engine-phase-6-core-only)
- [Quiet answers, rate limits and bans](#quiet-answers-rate-limits-and-bans)
- [Not done yet](#not-done-yet)
- [Nightly cleanup](#nightly-cleanup)
- [Built-in WSUS endpoint](#built-in-wsus-endpoint)
<!-- toc:end -->

## Run it

```sh
docker compose -f deploy/compose.dev.yml up -d          # or: podman compose …, or deploy/dev-db.sh
export MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm
export MDM_KEK=kek-1:<base64url of 32 random bytes>     # same value for both services
MDM_ADMIN_TOKENS=<32+ chars> MDM_PUBLIC_URL=https://mdm.lan cargo run -p mdm-api   # 127.0.0.1:8080
cargo run -p mdm-device                                                           # 127.0.0.1:8081
DATABASE_URL=$MDM_DATABASE_URL cargo test --workspace
```

| Variable | Service | Meaning |
| --- | --- | --- |
| `MDM_DATABASE_URL` | both | PostgreSQL URL; migrations run on start |
| `MDM_API_LISTEN` / `MDM_DEVICE_LISTEN` | api / device | Listen address (defaults `127.0.0.1:8080` / `:8081`) |
| `MDM_ADMIN_TOKENS` | api | Optional bootstrap admin tokens, comma-separated (≥ 32 chars each), several at once so the token can be rolled. `MDM_ADMIN_TOKEN` also works. Empty: `mdm-api` starts only while an enabled local Owner, the emergency account or the first-run wizard gives a way in (`mdm-api/src/way_in.rs`) |
| `MDM_TRUSTED_PROXIES` | api, device | Addresses or CIDR ranges of reverse proxies in front of the services, comma-separated, whose `X-Forwarded-For` names the client for rate limits and bans (loopback, i.e. the supervisor, is always trusted). A bad list is ignored as a whole |
| `MDM_DIAGNOSTIC_KEYS` | api, device | Admins' diagnostics keys (comma-separated, at least 32 characters each, several at once so a key rolls). Sent as `Mdm-Diagnostics: <key>` from loopback or the `protection.allowlist`, they turn the quiet bare 404s back into normal answers and exempt the address from limits and bans. They grant no access; use is audited (`diagnostics.used`) |
| `MDM_INTERNAL_KEY` | api | Set by the supervisor (a fresh random key per start) when it owns the console port: `mdm-api` then answers only requests carrying it (`Mdm-Internal-Key`), every other caller gets a bare 404. Don't set it by hand |
| `MDM_PUBLIC_URL` | api | HTTPS address devices enroll with. Enables one-line enrollment |
| `MDM_PKI_URL` | api, device | Base of the issuer (`/pki/ca/<id>`) and CRL (`/pki/crl/<id>`) addresses in the certificates the intermediates issue (default `MDM_PUBLIC_URL`; neither set: no addresses) |
| `MDM_CONSOLE_URL` | api, device | The console's address as browsers use it: WebAuthn origin; on `mdm-device` the base of the sign-in broker page `/s/<code>` (falls back to `MDM_PUBLIC_URL`) |
| `MDM_SSO_DEVICE_URL` / `MDM_SSO_DEVICE_LISTEN` / `MDM_SSO_DEVICE_CERT` / `MDM_SSO_DEVICE_KEY` | api | Silent sign-in to web apps on managed devices (contract §41): the address browsers show their certificate to (`https://`, its own host name under the console's domain), the listener that serves it (e.g. `0.0.0.0:8444`; needs the URL), and optionally its certificate chain and PKCS#8 key (PEM; both or neither). Without files a 90-day certificate for the URL's host comes from the active server TLS CA. TLS must end at this listener. Unset: people on managed devices get the normal sign-in page |
| `MDM_BOOTSTRAP_URL` | api | Where devices fetch `/mdm/install.*` (default `MDM_PUBLIC_URL`, or the console's address when that is `mydm-device.<console name>`; `http://` on the LAN is fine) |
| `MDM_CA_SHA256` | api | Root CA hash the agent pins, passed in the one-liners |
| `MDM_WSUS_URL` | device | Base address of file links in the built-in WSUS endpoint's answers (e.g. `https://mdm.example:8443`); default: the `Host` the Windows Update client used, with `https://` when a trusted reverse proxy says so (`X-Forwarded-Proto`), else `http://` |
| `MDM_BACKUP_WAL_DIR` | api | WAL archive folder (PostgreSQL's `archive_command` target): archived files move into each backup, plus a `pg_basebackup` every `backup.base_every_days`; enables `mdm-supervisor restore --at <time>` |
| `MDM_BACKUP_DIR` / `MDM_BACKUP_RECIPIENTS` / `MDM_BACKUP_WORK_DIR` | api | Encrypted backups: target folder, age public keys `kid:age1…` (comma-separated; `mydmctl keytool backup-key-new` makes a key offline), folder for the dump before encryption. Unset: no backups. `GET /api/v1/backups`, `POST /api/v1/backups/run` (Owner); restore with `mdm-supervisor restore --from <folder> --identity <key file>` into an empty database |
| `MDM_CONTENT_DIR` / `MDM_CONTENT_MAX_MB` | both / api | Content store directory, blobs by SHA-256 (default `./content`), and the largest upload (default 4096 MB) |
| `MDM_NETBOOT_URL` | device, api | Plain-HTTP address of `mdm-device` as PXE clients reach it (e.g. `http://192.168.1.5:8081`); turns on `/boot/v1`, and on `mdm-api` erasing Linux computers (the address goes into the installer's kernel options). Needs `MDM_PUBLIC_URL` (and uses `MDM_BOOTSTRAP_URL`, `MDM_CA_SHA256`) on `mdm-device` too |
| `MDM_NETBOOT_URL6` | device | Optional: the same service as IPv6 clients reach it (e.g. `http://[fd00::5]:8081`). Clients that come over IPv6 get this address in every script and URL, IPv4 clients `MDM_NETBOOT_URL` |
| `MDM_NETBOOT_TFTP_LISTEN` | device | TFTP listeners for netboot.xyz loaders and the generated `menu.ipxe` / `local-vars.ipxe`, comma-separated (e.g. `0.0.0.0:69,[::]:69` for IPv4 and IPv6; IPv6 sockets are IPv6-only so both bind); interim inside `mdm-device` until `mdm-netboot` is its own service |
| `MDM_NTP_LISTEN` | device | MyDM's time service (NTP server mode, RFC 5905): listeners, comma-separated, e.g. `0.0.0.0:1123` published as `123:1123/udp`. It serves the server's own clock, which the host keeps in sync; devices get MyDM as their time server through `desktop.time@1` ([design](../docs/design/time-synchronization-optional.md)). Unset: off |
| `MDM_NETBOOT_TFTP_SINGLE_PORT` | device | `1`: TFTP answers come from the listening port instead of a new port per file. Needed where the container host forwards UDP through a relay program (Docker with `--iptables=false`, as on some NAS systems) |
| `MDM_NETBOOT_PROXYDHCP_LISTEN` | device | Optional, off when unset: the proxyDHCP server, one IPv4 `address:port` (`0.0.0.0:67`; it also opens UDP 4011 on that address). It tells machines that boot from the network which loader in `MDM_NETBOOT_DIR` fits their firmware, beside the site's DHCP server, and never hands out addresses. Needs `MDM_NETBOOT_URL` (its IPv4 address is what machines are sent to) and `MDM_NETBOOT_DIR`; in a container, the host's network or a DHCP relay ([guide](../docs/NETBOOT.md#letting-mydm-answer-proxydhcp)) |
| `MDM_BOOT_IMAGE_DIR` | api | Folder with installation ISOs mounted into the container, read-only (e.g. a NAS share): **Network boot → Boot images** lists them and adds one by copying it into the content store. Unset: upload only |
| `MDM_NETBOOT_DIR` | device | Directory with the netboot.xyz loaders served over TFTP (`netboot.xyz.efi`, `netboot.xyz.kpxe`, `netboot.xyz-snp.efi`, and `netboot.xyz-arm64.efi` for Arm64 UEFI), checked against netboot.xyz's SHA-256 list when fetched |
| `MDM_NETBOOT_TENANT` / `MDM_NETBOOT_UPSTREAM` | device | Tenant the boot address belongs to (default the default tenant); `1` offers netboot.xyz's own internet menu under "tools" |
| `MDM_CONSOLE_DIR` | api | Built web console (`console/dist`), served at `/` with SPA fallback; unset = no console |
| `MDM_APP_LOGOS_DIR` | api, device | Folder with the substitute icons for well-known apps, and for unapproved ones in the App Stores (`schema/app-logos`; the image sets `/usr/share/mdm/app-logos`); unset = none |
| `MDM_DEVICE_TLS_LISTEN` | device | HTTPS listener for the device API with optional client certificates (interim until `mdm-gateway`) |
| `MDM_TLS_CERT` / `MDM_TLS_KEY` | device | Server certificate chain and PKCS#8 key (PEM) for that listener |
| `MDM_TLS_NAMES` | device | Instead of files: names to issue a 90-day certificate for from the active server TLS CA at start |
| `MDM_DEVICE_PROXY_KEYS` | device | Devices through your own reverse proxy on 443 ([design](../docs/design/device-api-behind-a-reverse-proxy.md), [guide](../docs/REVERSE-PROXY.md)): shared keys (comma-separated, at least 32 characters each, several at once so the key rolls) the proxy sends with a device's certificate (`Mdm-Proxy-Key`, `Mdm-Client-Cert`). Believed only from `MDM_TRUSTED_PROXIES`. Unset: never |
| `MDM_DEVICE_PROXY_CERT_DIR` | device | Folder the reverse proxy reads: `<name>.crt` and `<name>.key` per name in `MDM_TLS_NAMES`, from the server TLS CA, renewed by themselves 30 days before they end |
| `MDM_BROKER_LISTEN` | broker | MQTT over TLS (default `127.0.0.1:8883`); needs `MDM_TLS_NAMES` and a server TLS CA, otherwise the broker waits and devices keep polling |
| `MDM_ROLE` / `MDM_BIN_DIR` / `MDM_SUPERVISOR_LISTEN` | supervisor | Services to run (`server`: api + device; `edge`: `mdm-edge`), binary directory (default: next to the supervisor), health endpoint (`GET /healthz`, `GET /status`; default `127.0.0.1:8090`) |
| (settings) | api, device | Server-side numbers and defaults (session length, password length, lockout, vault, enrollment, signing, poll interval, branding, helpdesk, language, proxy, app update defaults) are global settings changed on the console **Settings** page (`/api/v1/settings`, `mdm_db::settings`); `MDM_VAULT_APPROVAL`, `MDM_VAULT_RETENTION_DAYS`, `MDM_VAULT_KEEP_MIN` and `MDM_CONTENT_MAX_MB`, when set, lock their setting to the environment's value. |
| `MDM_PUBLIC_LISTEN` / `MDM_API_INTERNAL_LISTEN` | supervisor | The console port the supervisor owns (the image sets `0.0.0.0:8080`; unset = the old behaviour, `mdm-api` listens itself) and where it then starts `mdm-api` (default `127.0.0.1:8079`; give each container on a shared host network its own). It forwards to the API while it answers; otherwise it serves the status page, `503 {"error":{"code":"starting"|"unavailable"}}` for `/api/…`, and always `GET /system/v1/status`, `/system/v1/events` and `/system/v1/resources` (memory limit and use, memory per service, content volume size, free space and write speed, link speed, for the sizing panel; PLAN.md "Server sizing and feature recommendations") (PLAN.md "First-run setup, recovery and system status in the web admin") |
| `MDM_FEED_CACHE_DIR` | staging | Folder where staging keeps feed index files (apt `InRelease`/`Packages`, rpm `repomd.xml`/primary, Alpine and F-Droid indexes, the winget source) with their `ETag`/`Last-Modified`, and asks feeds with `If-None-Match`/`If-Modified-Since`, so an unchanged index isn't downloaded again; cached copies are checked like fresh ones. Unset: no cache. The lab container mounts the main checkout's `.lab/feed-cache` (git-ignored) |
| `MDM_DB_CONNECTIONS` / `MDM_DB_POOL` | supervisor / api, device, broker, staging | How many PostgreSQL connections this container may open at most; the supervisor divides them among its services and hands each its part as `MDM_DB_POOL` (at least 17 with staging, 11 without; the supervisor stops with the reason when it is less). Unset: 10 for `mdm-api`, 20 for `mdm-device`, 10 for `mdm-broker`, 9 for `mdm-staging`. Lower it for a managed database with few connections, raise it together with PostgreSQL's `max_connections` for a large fleet |
| `MDM_SERVICE_LOGINS` | api | Set by `mdm-supervisor`, never by hand: the limited database logins (`<service>=<role>:<password>`, comma-separated) `mdm-api` makes for the other services after migrating ([design](../docs/design/database-roles-per-service.md)) |
| `MDM_STAGING_DB_PASSWORD` | api, staging | Password of the restricted login role `mdm_staging` (16+ characters). `mdm-api` creates the role (or sets the new password) and grants it what staging needs after migrating; `mdm-staging` then connects as `mdm_staging` to the database of `MDM_DATABASE_URL`, retrying until the role exists. Set it in the container's env file with `MDM_STAGING=connected` |
| `MDM_STAGING_DATABASE_URL` | staging | A complete database URL for staging instead (a separate staging host, or a role you made with `--db-grants`) |
| `MDM_STAGING_MIGRATE` | staging | `1`: staging runs the migrations itself (one-host lab setups whose database URL is the schema owner). Default: staging never migrates; it waits until `mdm-api` has applied every migration it knows, and runs as a restricted role: `mdm-staging --db-grants <role>` prints the grants (its feed and version tables, new content and audit rows, read access to a few others; nothing on keys, devices or policies) |
| `MDM_STAGING` | supervisor | `connected`: the `server` role also runs `mdm-staging` (interim one-host connected mode: polls app feeds from this host). Default `off`; `MDM_ROLE=staging` runs only `mdm-staging` |
| `MDM_DEFAULT_FEEDS` | api | First start of a new installation (no console account, device, group or policy): `all` (default) adds every public feed preset (`schema/feeds/presets.json`) as a feed, `none` adds none. Runs once (`setup_steps`); deleted feeds don't come back, upgraded installations get none |
| `MDM_REGION` | api | Two-letter region code (`SG`, `GB`, `US`…) that fixes the setting `locale.region`; unset, the console fills an empty region in from the first admin's browser. Demo mode picks its people, company and helpdesk number for it |
| `MDM_SETUP_CODE` | api | Presets the first-run wizard's setup code (12 to 64 letters or digits). Unset, a new installation writes a new code to the log at each start until setup is done ([first start](../docs/FIRST-RUN.md#the-first-run-wizard)) |
| `MDM_DEMO` | api, supervisor | `1`: on a new installation, once, a demo server in two stages (README "Trying it out: demo mode"): the supervisor's key ceremony with DEMO offline keys in `MDM_DEMO_KEYS_DIR` and a restart with the CA pin and TLS names, staging's internet check, console account `demo` / `demo` (Owner; `auth.require_second_factor` turned off), the publisher's agent index and enrollment commands; then device users, groups, sample apps, kiosk, clean-up and security policies, scripts, web apps, a branch site, app lists, the bundled Linux boot images (downloaded and checked by staging) and install profiles. `GET /api/v1/setup` lists the steps. For trying MyDM out only; ignored on an existing installation, and every start logs a warning while the account is enabled |
| `MDM_DEMO_KEYS_DIR` | supervisor | Demo mode: folder for the demo's offline keys, CA pin and enrollment commands (default `/var/lib/mdm/demo-offline-keys`) |
| `MDM_DEMO_TLS_NAMES` | supervisor | Demo mode: names for the device TLS certificate (default `localhost,127.0.0.1`); `MDM_TLS_NAMES` wins |
| `MDM_DEMO_BOOT_IMAGES` | api | Demo mode: extra boot images (`family\|https ISO URL\|SHA-256 or signed checksum list URL`, comma-separated; never Windows), or `none` for no boot image downloads |
| `MDM_FEED_SEAL_KEY` | api | Public half of the feed-credential key (`kid:<base64url>`): feed credentials are sealed to it; without it feeds can't have credentials |
| `MDM_FEED_KEYS` | staging | Private halves of the feed-credential keys, newest first (`kid:<base64url>,…`); `mdm-staging --new-feed-key <kid>` makes a pair. Staging never reads `MDM_KEK` |
| `MDM_PROXY` / `MDM_NO_PROXY` | staging | Override the global settings `network.proxy_url` / `network.no_proxy` (Settings page, Internet access; locked while set). Forward proxy for feed traffic (`http://host:port` or `https://host:port`, no credentials in it) and the hosts, `.domains` and CIDRs reached directly; a feed's `options.proxy` overrides it (`none` = direct, or another proxy URL, which gets no credentials). `HTTP_PROXY` and friends are never used implicitly |
| `MDM_PROXY_USER` / `MDM_PROXY_PASSWORD` | staging | Override `network.proxy_username`, and stand in for `network.proxy_password` (set on the Settings page, sealed under the KEK and, for staging, again to the feed-credential key in `staging_secrets`; setting it needs `MDM_FEED_SEAL_KEY` on `mdm-api`). Sent only to the default proxy |
| `MDM_PROXY_CA` | staging | PEM file of extra trusted roots for a proxy that inspects TLS; certificate checks are never turned off |
| `MDM_SERVER_URL` / `MDM_EDGE_TOKEN` / `MDM_EDGE_TOKEN_FILE` / `MDM_EDGE_DIR` / `MDM_EDGE_LISTEN` / `MDM_EDGE_CACHE_GB` / `MDM_EDGE_SYNC_SECS` | supervisor / edge | Branch-site edge (`MDM_ROLE=edge`, docs/design/network-edge-and-staging-sites.md): the server's device address (required: without it an edge stops at its start), the one-time join token from the console (first start only, never on a command line), state and cache directory (default `/var/lib/mdm/edge`), LAN listen address (default `0.0.0.0:8081`), cache limit (default 50 GB), how often it asks the server what its site needs (default 600 s). `MDM_CA_SHA256` pins the server's root as for the agents |
| `MDM_STAGING_TICK_SECS` | staging | How often `mdm-staging` looks for feeds due for a check (default 300; each feed has its own interval) |
| `MDM_CLAMD` | staging | clamd address for the malware scan (`unix:/run/clamav/clamd.sock` or `tcp://host:3310`); locks the setting `scan.clamd` |
| `MDM_VIRUSTOTAL_URL` | staging | VirusTotal's address (default `https://www.virustotal.com/`); a loopback `http://` mock in lab runs and tests |
| `MDM_FIRMWARE_LIST_URL` | staging | Address of the Linux Vendor Firmware Service's list (default `https://cdn.fwupd.org/downloads/firmware.xml.zst`, its signature beside it with `.jcat`), e.g. a mirror; a loopback `http://` address for lab runs and tests. The list must carry the LVFS' signature wherever it comes from |
| `MDM_DRIVER_CATALOG_URL` | staging | Microsoft Update Catalog address for driver lookups (default `https://www.catalog.update.microsoft.com`); a loopback `http://` catalog in lab runs and tests |
| `MDM_WSUS_CATALOG_URL` | staging | Where staging downloads the Windows update catalog (default Microsoft's `https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab`), e.g. a mirror; a loopback `http://` address for lab runs and tests. The file must carry Microsoft's signature wherever it comes from |
| `MDM_STAGING_STATE_DIR` / `MDM_STAGING_SETUP_FILE` / `MDM_STAGING_SYNC_SECS` / `MDM_STAGING_TRANSFER_DIR` | staging | Remote staging machine with its own database (docs/ADMIN-CLI.md "Remote staging: regular sync"): the folder of its state file with its private keys (default `/var/lib/mdm/staging`; without a state file there staging shares the server's database as before), the server's setup file used once at the first start, how often it exchanges bundles (default 600 s, at least 30), and a folder through which an air-gapped machine exchanges them on that timer |
| `MDM_STAGING_FETCH_LISTEN` / `MDM_STAGING_FETCH_URL` / `MDM_STAGING_FETCH_KEY` | staging / device / both | Pass-through downloads: where staging's fetch endpoint listens (loopback; default `127.0.0.1:8078` under the supervisor), where `mdm-device` reaches it, and the shared key (at least 32 characters). The supervisor sets all three with a fresh key per start when staging runs beside `mdm-device`; without them nothing is passed through (PLAN.md "Pass-through downloads") |
| `MDM_APP_UPDATES_TICK_SECS` | api | How often the app-update engine runs (quarantine, approval, rollout; default 300, `0` = off, e.g. on all but one `mdm-api` process) |
| `MDM_KEK` | both | Key-encryption keys `kid:<base64url 32 bytes>`, newest first, comma-separated so the KEK rolls (old ones stay listed until everything is re-wrapped, which `mdm-api` does in the background; `GET /api/v1/key-encryption` says when one can go). Wraps online signing keys and device offline secrets. Without it, publishing, commands and offline unlock are off. Interim until `mdm-supervisor` unlocks the KEK from a TPM or passphrase |
| `MDM_LANG` | tray | Language tag for the user apps when the user hasn't picked one (tests, lab); otherwise the system language |

TLS, mTLS and routing belong to `mdm-gateway`, which doesn't exist yet: both
services listen on localhost only.

## Endpoints

Global settings (`src/settings.rs`, registry in `mdm-db/src/settings.rs`; PLAN.md "Global server settings page"): `GET /settings` (categories, every setting with its type, default, effective value, source `default|database|environment`, version, `can_edit`, `status` `live|planned`; secrets only `set`; for callers with `setting.edit` also the read-only environment configuration with secrets hidden), `PATCH /settings` (`values` {key: value or `null` to reset}, `versions` {key: version seen}; one transaction, `409` on a stale version or an environment-locked key; `setting.edit` (Owner, Admin), and `setting.edit_security` (Owner) for sign-in, vault, signing and proxy settings; each changed key audited as `setting.changed`/`setting.reset` without secret values), `GET /settings/history?key=&limit=`, `GET /settings/export` (`settings_format` 1, changed non-secret values, names of set secrets; audited `settings.exported`), device-side settings (`agent.*`, the fields of `mdm.agent_config@1`; changing them needs `MDM_KEK`): tenant values through `PATCH /settings`, per-group overrides through `GET|PATCH /settings/groups/{id}` (`values` {key: value or `null` to use the tenant value}; audited `setting.override_changed`; group scope checked), and `GET /settings/devices/{id}` (each value with its `level`: `default`, `tenant`, `environment`, `group` or `policy`); the server keeps one managed policy per group (`Settings: <group>`, migration `20261130000083`), publishes a new signed version when the resolved value changes and keeps it assigned at priority 0, so an admin's own `mdm.agent_config@1` at a higher priority wins; the managed policy refuses edits (`409`) and stays assigned when a group's assignments are replaced; two-admin approval (`settings.two_admin`: a `PATCH` or import touching an Owner-only setting answers `202` with `request` instead of applying; `GET /settings/requests?open=`, `POST /settings/requests/{id}/approve` by a different Owner (applies with the versions the requester saw, otherwise the request turns `stale`), `POST /settings/requests/{id}/deny` (the requester withdraws); secrets stay sealed in the request; migration `20261130000081`), `POST /settings/import` (`settings_format`, `values`, `dry_run`; returns `changes`, `skipped` (unknown keys, secrets, environment-locked, not allowed for the role) and `applied`; an invalid value refuses the file; applied through `PATCH`; both need `setting.edit`), public `GET /auth/branding` (branding, helpdesk and language only). Values are cached 10 s per process. Secret settings are sealed under the KEK and re-wrapped under the newest KEK when `mdm-api` starts.

**Admin, `/api/v1`** (bearer admin token): `GET|POST /device-groups`, `DELETE /device-groups/{id}` (archives the group: refused with 409 while devices that aren't retired are in it; revokes its enrollment tokens and group approvals, removes its assignments, app rollout rules, approval rules and setting overrides, frees its name; history stays),
`GET|POST /enrollment-tokens`, `DELETE /enrollment-tokens/{id}`,
`POST /enrollment/one-liners`, `GET /devices` (filters `platform`, `status`,
`device_group_id`, `q`, `hide_retired`, `primary_user_id`, `unassigned`, cursor paging; `counts=true` adds `counts` for the whole filter), `GET /devices/{id}`,
`GET /devices/{id}/inventory`, `GET /devices/{id}/apps`,
`GET /devices/{id}/inventory/changes` (`section`, cursor paging).
Device users (`src/end_users.rs`; PLAN.md "Device users"): `GET|POST /end-users` (`q`, `hide_disabled`, cursor paging),
`GET|PATCH|DELETE /end-users/{id}`, `POST /end-users/import` (`users`: up to 5000 rows); assign with
`PATCH /devices/{id}` `{"primary_user_id": <id>|null}` (needs `user.manage`), filter with
`GET /devices?primary_user_id=` or `?unassigned=true`.
`GET /security-tools?platform=&stale_days=` (coverage per platform, products found, the catalog),
`GET /security-tools/devices?product_key=`, `GET /security-tools/gaps?category=` (devices that
report security tools but run no active product of that category; agents that don't report the
section are never listed). Inventory reports skip sections the server doesn't know and name them in
`ignored`.
Policies: `GET|POST /policies`, `GET /policies/{id}`, `DELETE /policies/{id}` (archives a policy no group has assigned: 409 naming the groups otherwise, refused for managed policies; versions stay readable, name freed; audited `policy.delete`), `POST /policies/{id}/versions`
(validated against `schema/settings`, signed once), `GET /policies/{id}/versions/{v}`,
`GET|PUT /device-groups/{id}/policies` (assign, unassign, roll back; signs the next
group manifest), `GET /device-groups/{id}/effective-policy?platform=` and
`GET /devices/{id}/effective-policy` (the merged policy, each setting traced to its policy and
version with the values it overrode), `GET /policies/{id}/setting-history` (one setting across every version). Devices: `GET|POST /devices/{id}/commands`, `GET /devices/{id}/reports`,
`POST /devices/{id}/unlock-codes`. Keys: `GET|POST /keys` (online policy/command keys),
`POST /keys/{kid}/activate|retire|revoke`, `POST /key-manifests/trust-roots`,
`GET /key-manifests/draft`, `GET|POST /key-manifests`.
Content and apps: `GET|POST /content` (raw body; `X-Content-SHA256`, `X-Filename`), `GET /apps`, `POST /apps/android` (raw APK; returns a ready `android.applications@1` value), `POST /apps/desktop?scope=machine|package&remove_desktop_shortcuts=true|false` (raw MSI, EXE, MSIX, .deb or .rpm; read by `mdm-pkginfo`: MSI install scope, EXE version resource and installer kind (NSIS, Inno Setup, WiX bundle) with its silent switches; returns `info`, `setting_type` and a ready value of that type (`desktop.applications@1`, or `windows.msix_app@1`), all users by default), `GET /apps/{id}`, `GET /agent-releases`, `POST /agent-releases/android?flavour=offline|gms`, `POST /enrollment/android-qr` (token + provisioning JSON + QR SVG; needs `MDM_PUBLIC_URL` and an agent release), `GET /setting-types` (every setting JSON Schema as written, for the console's forms), `GET /policy-templates` (ready-made policies from `schema/templates`, permission `setting.view`; the console creates and publishes a normal policy from one; `?summary=true` leaves out the settings and adds `setting_count`, `rule_count` and the compliance profile's `benchmark`), `GET /policy-templates/{id}` (one template as written). Publishing a policy version fills an empty `platforms` on each setting from its schema's `x-platforms` (types for every platform stay empty = all). `GET|POST /app-downloads` and `/app-downloads/{id}[/cancel|/add]` (an installer staging downloads from a public https address, then added like an upload), `GET /apps/{id}`, `GET /agent-releases`, `POST /agent-releases/android?flavour=offline|gms`, `POST /enrollment/android-qr` (token + provisioning JSON + QR SVG; needs `MDM_PUBLIC_URL` and an agent release), `GET /setting-types` (every setting JSON Schema as written, for the console's forms), `GET /policy-templates` (ready-made policies from `schema/templates`, permission `setting.view`; the console creates and publishes a normal policy from one; `?summary=true` leaves out the settings and adds `setting_count`, `rule_count` and the compliance profile's `benchmark`), `GET /policy-templates/{id}` (one template as written). Publishing a policy version fills an empty `platforms` on each setting from its schema's `x-platforms` (types for every platform stay empty = all).
Web apps (`src/web_apps.rs`, `src/web_app_icons.rs`; docs/contracts/v1.md §28): `GET|POST /web-apps` (`app.view` / `app.upload`; `q`, cursor paging; fields checked by `mdm_core::web_apps::validate`, plain `http://` only for hosts in the setting `web_apps.http_hosts`), `GET|PATCH|DELETE /web-apps/{id}` (`ETag` = the entry's version, `If-Match` on `PATCH` answers `412` when stale; `DELETE` archives and is refused with `409` naming the policies whose latest or assigned version uses it), `POST /web-apps/{id}/icon` (square PNG ≥ 512 px or SVG ≤ 1 MB without scripts, text, images or outside references; resvg makes 8 PNG sizes, 2 maskable and an `.ico` in the content store), `GET /web-apps/{id}/manifest` (W3C manifest). At publish `desktop.web_app@1` and `android.web_app@1` get every catalogue field from the entry named by `mdm.app_id` (the setting id must be that id); audited `web_app.create|update|icon|delete`.

Administrative Templates (`src/admx.rs`, `mdm-admx`; docs/contracts/v1.md §16): `PUT /admx/{file}` (`admx`, `adml` by language tag; parsed and checked, one file per namespace, replaces the same file name; audited `admx.import`), `GET /admx`, `DELETE /admx/{file}`, `GET /admx/policies?q=&class=&category=&direct=&lang=&offset=&limit=` (`category` includes its subcategories; `direct=true` only the category itself), `GET /admx/policies/{id}` (texts, elements, labels, defaults), `GET /admx/categories` (parent and direct policy counts per class, for the console's folder tree), `POST /admx/resolve` (preview). At publish every `windows.admin_templates@1` policy gets `title` and `values` (its registry values) from the imported templates; an unknown policy or an out-of-range option refuses the publish. `windows.updates@1` approvals get `approved_at` at publish, kept from the policy's previous version for an update already approved there (`src/updates.rs`; deferral, §17). `server/deploy/admx-import.py` imports a PolicyDefinitions folder (default: the templates of the Windows PC it runs on) through the same endpoint.
Access: `GET /me` (role, permissions and `preferences`: the person's console language), `PUT /me/preferences` (`{"locale": "de" | "system" | null}`, any role, audited as `preferences.update`), `GET|POST /api-tokens`, `DELETE /api-tokens/{id}` (role, optional `device_group_ids` scope, `ttl_days`; secret shown once), `GET /audit` (newest entries and whether the hash chain verifies). Every route needs a permission (`src/rbac.rs`); bootstrap tokens act as Owner.

Expired device certificates (`src/recover.rs`, TLS listener only): the handshake proves the device holds the key, and `/device/v1/recover/renew` (within 180 days of expiry), `GET /device/v1/recover/commands` and `POST /device/v1/recover/acks` (pending unenroll and wipe only) accept a certificate this MDM issued that isn't revoked, for a device that isn't retired. CRLs: `GET /pki/crl/{ca_id}` (public, DER, valid 24 h, regenerated per request).

Desktop agent packages: `POST /agent-releases/desktop[?package=deb|rpm|suse|static|msi|deb-desktop|rpm-desktop|suse-desktop&arch=x86_64|aarch64|i686&version=…]` (raw body; `i686` = 32-bit x86; `*-desktop` = the Linux desktop add-on `mydm-agent-desktop`; `<deb|rpm>-desktop-<gnome|kde|xfce>` = a desktop's own app) makes a package current. Package type, architecture and version are read from the file (MSI Property table and summary Template, .deb control, .rpm header, ELF header; version without epoch or package revision); given values are only checked against it and a mismatch is refused (400), as is a .deb or .rpm not named `mydm-agent`, `mydm-agent-desktop` or as one of the desktops' apps. Only `suse` (an RPM flavour) and a static binary's version must be given. A signed `agent_release@1` is refused when its version isn't the one its packages were uploaded as (a `-lab…` suffix on the upload is allowed); `/mdm/install.sh` and `/mdm/install.ps1` are rendered with the SHA-256 of every current package, and the device service serves packages publicly at `/mdm/agent/{sha256}`.

Local accounts (`src/accounts.rs`): `POST /auth/login` then `/auth/login/verify` with TOTP, HOTP, a recovery code or a WebAuthn assertion (`src/webauthn.rs`; needs `MDM_CONSOLE_URL`); `GET|POST /users`, `PATCH|DELETE /users/{id}` (name, role, scope, security key; a role or scope change ends the account's sessions; delete keeps the row with `deleted_at`, renamed, so the username is free), `POST /users/import` (`dry_run`; new accounts get a generated first password, returned once), `POST /users/{id}/reset` (a new password or disabling also ends sessions); the last enabled Owner account can't be demoted, disabled or deleted (409); `GET|POST /me/factors`, `POST /me/factors/{id}/confirm`, `DELETE /me/factors/{id}`.

Single sign-on (OIDC, `src/oidc.rs`): `GET|PUT /oidc` (Owner: issuer, client, secret sealed under the KEK, groups claim, group-to-role mappings). Public: `GET /auth/oidc` (configured?), `GET /auth/oidc/login` (code flow with PKCE S256, state, nonce), `GET /auth/oidc/callback` (ID token checked against the provider's JWKS, issuer, audience, expiry and nonce; first matching group gives the role; redirects to the console with an `mdmses_` 12-hour session in the URL fragment), `POST /auth/logout`. Sessions are stored hashed in `admin_sessions`; sign-ins and refusals are audited as `user:<email>`.
PKI: `GET /pki`, `POST /pki/roots` (certificate of the offline root CA), `POST /pki/intermediates` (`role`: device_identity, server_tls, network; returns a CSR to sign offline with `mdm-keytool ca-sign-intermediate`), `POST /pki/intermediates/{id}/certificate` (checked: signed by a registered root, matches the key).
Credential vault (`src/vault.rs`; PLAN.md "Credential vault"): `GET /devices/{id}/credentials` (managed accounts, state, rollback flag and version history; never secrets), `POST /devices/{id}/credentials/{account}/view` (`counter?`, `reason`, `second_factor` {`kind` totp/hotp/webauthn, `code`, `challenge?`}; permission `secret.view_admin_password`; local accounts with a confirmed factor, or single sign-on sessions after a step-up (`kind` `oidc`); audited; viewing the current version schedules a rotation after the grace period), `POST /devices/{id}/credentials/{account}/rotate` (also sends a signed `sync` command), checkout: `checkout_minutes` (15-1440) on `view` keeps the current password until then and `POST /devices/{id}/credentials/{account}/checkin` hands it back (both rotate at the next round), `POST /me/step-up` (local accounts: WebAuthn challenge for a security-key step-up; single sign-on sessions: `oidc_url`, the provider's sign-in page with `prompt=login` and `max_age=0`; the callback checks the same subject and an `auth_time` under 5 minutes old, marks the session, and the next step-up check uses that mark once). Four-eyes (`MDM_VAULT_APPROVAL=required`): `POST /devices/{id}/credentials/{account}/requests` (`counter?`, `reason`), `GET /credential-requests?device_id=&open=`, `POST /credential-requests/{rid}/approve` (another admin, with `second_factor`) or `/deny`; the view then passes `request_id` (one view, within an hour). BitLocker recovery keys (docs/contracts/v1.md §15) are accounts `bitlocker:<volume guid>` in the same calls (with `label` and per-version `key_id`); viewing one also needs `secret.view_recovery_key`; `GET /recovery-keys?key_id=<8+ leading characters>` finds the device and version by the key ID on the recovery screen (no secret).
App control (`src/app_control.rs`; docs/contracts/v1.md §24): `GET|POST /app-lists`, `GET|PATCH|DELETE /app-lists/{id}`, `POST /app-lists/{id}/entries`, `PATCH|DELETE /app-lists/{id}/entries/{eid}`, `POST …/entries/{eid}/link` and `…/feed`, `POST /app-lists/{id}/publish`, `GET /app-lists/{id}/versions/{v}`, `POST|DELETE /app-lists/{id}/rules[/{rid}]`, `POST /app-lists/{id}/decisions`, `POST /app-lists/{id}/auto-approve` (`app_control.manage`, unscoped callers); `GET /app-control/catalog|suggest|replay|events|training|requests` and `GET /devices/{id}/app-control` (`app_control.view`); `POST|DELETE /devices/{id}/app-control/training` and `POST /devices/{id}/app-control/suspend` (`app_control.train`; sign `app_control_train` / `app_control_suspend`); `POST /app-control/requests/{rid}/approve|deny` (`app_control.exception`; approve signs `app_control_allow` or adds the program to an allow list). Policies get `entries` and `training.started_at` filled in at publish. A background round every 15 minutes runs auto-approve rules, expires requests and prunes data (`app_control.*` settings).

Temporary admin rights (`src/admin_access.rs`; docs/contracts/v1.md §18): `GET /admin-access?device_id=&open=&limit=` (`device.view`), `POST /admin-access/{rid}/approve` (`minutes?`, `note?`; signs a `grant_admin` command in the same transaction), `POST /admin-access/{rid}/deny` (`note?`), `POST /admin-access/{rid}/revoke` (signs `revoke_admin`), `POST /devices/{id}/admin-access` (`account`, `minutes`, `reason?`: grant without a request; `202` with a waiting request when `admin_access.two_admin` is on). Approving or granting for an account with the caller's own name is refused (403 `own_account`); with two-admin approval the first approve records `first_approved_by` and keeps the request `pending`, the same admin can't give the second (409), and a different admin's approval sends the grant with the shorter of the two lengths. The device report refuses (status `denied`, audited `admin_access.limited`) a new request beyond `admin_access.max_open_per_device` waiting or `admin_access.max_per_day` per 24 hours. Deciding needs `device.admin_access` (Owner, Admin, Helpdesk). `POST /devices/{id}/commands` refuses `grant_admin` and `revoke_admin`.
App updates (`src/app_updates.rs`; PLAN.md "Upstream updates: quarantine, then automatic or manual approval"): `GET|POST /app-feeds`, `PATCH /app-feeds/{id}` (`kind` nuget_v2, nuget_v3, winget_github, winget_rest; `https://` only, plain `http://` on the loopback address for lab feeds; `credential` sealed to the feed-credential key, never returned; a new one keeps the old as previous, `""` removes both; moving the feed to another host drops it, and any address change halts its tracked apps, withdraws waiting versions and re-baselines), `GET|POST /app-updates/sources`, `GET|PATCH /app-updates/sources/{id}` (track a package: creates the catalog app named by `mdm.app_id`; `approval` manual or automatic, `quarantine_days` 0-90, `min_watch_hours`, `include_prerelease`, `prefs` {`architectures`, `allow_user_scope`, `display_name`, `version_source`}, `resume` after a halt; `GET` returns versions, group states, rules and rollouts), `POST /app-updates/sources/{id}/versions/{version}/approve|reject` (`reason`; early approval of a version in quarantine or needing review needs one), `PUT|DELETE /app-updates/sources/{id}/rules/{group_id}` (`rollout` automatic or manual, `extra_days`, `pinned_version`), `POST /app-updates/sources/{id}/rollout` (`group_ids`, optional approved `version`: roll out or back now), `POST /app-updates/run` (one engine pass). Permissions: `app.feed.manage` for feeds and tracked apps (Owner, Admin); `app.update.approve` for approve, reject and run (also App manager); rules and rollout need `policy.publish` plus `group.assign`, within the caller's device-group scope. The engine signs a new version of each affected policy (only the tracked `desktop.applications@1` / `desktop.store_app@1` setting changes) and the groups' manifests, as `system:app-updates`.
Update approvals (`src/update_approvals.rs`; PLAN.md "App and update management in the console"): `GET /update-approvals` (`item_kind`, `item_id`, `group_id`, `include_revoked`), `POST /update-approvals` (`item_kind` os_update (update GUID) or app_version (`<source_id>/<version>`, must be approved), `group_id` or none for every group, `action` install or optional (no deadline), `route` auto, wsus or agent, `deadline`, `reason`; replaces the active row for that item and group), `DELETE /update-approvals/{id}` (revoke; rows are history and never deleted). Every-group approvals need an unscoped caller; per-group ones also `policy.publish` + `group.assign` within scope. The WSUS endpoint reads `mdm_db::update_approvals::active_for_groups` (a group's row wins over the every-group row). Installed apps linked to feed packages (`src/app_discovery.rs`; PLAN.md "Installed apps linked to feed packages"): `POST /installed-apps/lookups` (`platform` + `app_key` of an installed app, or `query`; `202`, answered by staging, `429` when 20 wait), `GET /installed-apps/lookups/{id}` (`status` pending/done/failed, `results.packages` with `score`, `results.feed_errors`), `GET /installed-apps/links` (with `newest_approved`, `devices`, `behind`), `POST /installed-apps/links` (`platform`, `app_key`, then `source_id`, or `feed_id` + `package_id` (+ `track`: fields of a new tracked app)), `DELETE /installed-apps/links?platform=&app_key=`. Writes need `app.feed.manage` and an unscoped caller. `GET /apps/{id}/icon` (`app.view`): the app's icon from its feed (raster only, `nosniff`); `PATCH /app-updates/sources/{id}` takes `sync_details` (keep icon and description in step with the feed, default on). `POST /app-updates/sources/{id}/add-to-policy` (`policy_id`, `mode` install/upgrade/store; `policy.publish`) publishes the policy's next version with the newest approved package (`desktop.app_upgrade@1` for upgrade, detect names from linked installed apps). Pause and roll back: `POST /app-updates/sources/{id}/pause` (`reason`), `POST …/resume`, `POST …/versions/{version}/rollback` (`reason`, `pause`; groups on it move to the previous approved version, the version becomes rejected); `GET /app-updates/sources/{id}` adds `installed` (devices per version). Update approvals accept `action` `uninstall` for Windows updates. Package browser (PLAN.md "Package browser and apt repositories"): feeds of kind `apt` (`options`: `suite`, `components`, `architecture`, `signed_by` armored keys, or `trusted` for an unsigned repository; up to 68 KB), `GET /app-feeds/{id}/packages?q=&skip=&limit=` (`app.view`; the package list staging read from an apt index, with `total`, `index` state, `tracked`, `blocked`), `POST /app-feeds/{id}/refresh` (`app.feed.manage`; staging rereads the index now), `GET /app-updates/suggest?q=` (`app.view`, unscoped; names from tracked apps, apt indexes, recent searches and the inventory), `POST /installed-apps/lookups` also takes `feed_id` and `skip` (one feed, one page of 40, empty query = browse). Bulk import `POST /app-updates/sources/import` (`feed_id`, `text`, `track`; or `packages: [{feed_id, package_id, name}]` from several feeds; per-line `added`/`exists`/`blocked`/`invalid`) Android sources (PLAN.md "App catalog import from Google Play and F-Droid"): feeds of kind `fdroid` (`options.fingerprint`: SHA-256 of the repository's signing certificate; read like apt indexes, `packages` then carry the app `name`; tracked apps take `prefs.abis`; a pasted `f-droid.org/packages/<id>/` link imports `<id>`; their versions become `android.applications@1` values and roll out like desktop apps), and `GET|POST /apps/play` (`app.view` / `app.upload`; `text` with package names or Google Play links, or `packages: [{package, name}]`; adds catalog apps `play:<package>` with a suggested `android.play_app@1` value; nothing is fetched from Google). and the blocklist `GET|POST /app-updates/blocklist`, `DELETE /app-updates/blocklist/{id}` (`pattern` with `*`, `feed_id`, `reason`; tracking, linking and import refuse matches).
Approval rules for Windows updates: `GET|POST /approval-rules`, `PUT|DELETE /approval-rules/{id}` (`name`, `priority` (lower first), `classifications`, `severities`, `products` (names or GUIDs; empty = any), `superseding_only`, `delay_days` after release, `group_id` or every group, `action`, `route`, `deadline_days`; Owner and Admin, group rules also need `group.assign` within scope). The engine applies them with `update_approvals::apply_rules(updates)` once the update catalog (`os_updates`) is filled: one approval per update and target, by the first matching rule, as `system:app-updates`, never over an approval a person made or revoked. Also `GET /app-updates/versions` (filters `status` incl. `unapproved`, `arch`, `pinned`, `feed_id`, `source_id`, `q`, `sort`, `limit`, `offset`) and `POST /app-updates/versions/decide` (bulk approve or reject, all or nothing).
Unversioned: `GET /api/versions`, `GET /healthz`.

**Device, `/device/v1`**: `POST /enroll` (token), and with the device
credential: `POST /checkin`, `POST /credential/rotate`, `POST /inventory`,
`GET /inventory/hashes`, `GET /sync?km=&cursor=` (ETag/304), `POST /acks`,
`POST /reports`, `GET /key-manifests?after=`, `GET /content/{sha256}`, `POST /certificate/renew` (CSR), `POST /credentials/escrow|applied|status` (credential vault and BitLocker recovery keys, docs/contracts/v1.md §13, §15), `POST /admin-access/report` (temporary admin rights: requests, grants, removals; answers pending requests with the decision, §18), `POST /app-control/observations` and `POST /app-control/events` (app control: what training saw, blocks, users' requests; the answer carries the decisions, §24). `POST /enroll` takes an optional `csr` and returns `certificate_chain` and `root_cas`. Unversioned: `GET /mdm/agent/android/{sha256}.apk` (agent releases only, for QR provisioning), `GET /device/discovery`,
`GET /mdm/install.sh`, `GET /mdm/install.ps1` (plus `/mdm/v1/install.*`, and `/mdm/v2/install.*` for commands that name the console where devices use `mydm-device.<console name>`).

## Versioning and fallback

- Each major version is its own router (`/api/v1`, `/device/v1`); v2 will be
  nested beside it, never in place of it. Responses carry `Mdm-Api-Version`.
- Additive change only within a version. Wire types never use
  `deny_unknown_fields`, and every wire enum has an `Unknown` catch-all.
- `GET /device/discovery` lists device API versions, MQTT topic versions,
  envelope formats and the tenant's key manifest version. With an
  `Mdm-Agent-Version: <semver>; device-api=2,1` header it also returns the
  highest shared version. Agents fall back on 404/410/426
  (`mdm_core::versions::fallback_order`). The document is unsigned until
  `mdm-signer` exists (`kid`/`signature` are `null`).
- `mdm_http::mark_deprecated` adds `Deprecation`/`Sunset` to an old version.

## Keys and secrets

| Item | How it rolls |
| --- | --- |
| Stored secret hashes | Prefixed by scheme (`s1$…`); lookups try every scheme in `HASH_SCHEMES` |
| Admin bootstrap token | Several in `MDM_ADMIN_TOKENS` during the overlap ; optional, better taken out once there is an Owner or emergency account |
| Device credential (interim, until mTLS) | `POST /device/v1/credential/rotate`; the old one works until the new one is used or 7 days pass |
| Enrollment tokens | Short-lived, one-time by default, revocable |
| Audit hash chain | `hash_version` per row; the checker handles every version |
| Signing keys (trust root, policy, command, release) | `signing_keys`: `next → active → retiring → retired`, `revoked` for emergencies; role checks in `KeyRole::covers` |
| Key manifests | `key_manifests`, version only moves forward; reported in check-in and discovery |
| Keys of the environment (`MDM_KEK`, `MDM_BACKUP_RECIPIENTS`, `MDM_DEVICE_PROXY_KEYS`, `MDM_DIAGNOSTIC_KEYS`, `MDM_FEED_SEAL_KEY`, `MDM_ADMIN_TOKENS`) | `mdm-api` remembers at its start since when it knows each (table `environment_keys`; names, or a SHA-256 sealed under the KEK) and reminds admins after the settings `pki.*_max_age_days` ([how to replace each](../docs/WEB-ADMIN.md#keys-in-the-servers-environment)) |
| Secrets at rest | Sealed with the KEK as `<kek_kid>$<base64url(nonce‖ciphertext)>` (XChaCha20-Poly1305, AAD binds owner and purpose); roll by putting the new KEK first in `MDM_KEK`; `mdm_api::kek_rewrap` moves everything in the list `mdm_db::sealed::SEALED` to it; a new sealed column gets an entry there |
| Online signing keys (policy, command) | `POST /keys` adds `next` → sign a manifest that lists it → `POST /keys/{kid}/activate` (refused until a manifest lists it; the old key becomes `retiring`) → `retire` after the overlap. Emergency: `revoke` (the active key only with `replacement_kid`: a next key the latest manifest lists, activated in the same step; the last valid trust root never), then publish a manifest. What the old key signed is signed again by itself (`mdm-api/src/resign.rs`; `GET /keys/unsigned` lists the rest) |
| Trust root | Offline only. `mdm-keytool root-new`, register the public half with `POST /key-manifests/trust-roots`; rotation: register the successor (`next`), sign a manifest with the old root that lists it, activate it, then sign later manifests with the new root |
| Device offline secret | 32 bytes per device, sealed with the KEK; previous one kept |
| Credential vault history | Pruned at escrow by age (`MDM_VAULT_RETENTION_DAYS`, default 365) keeping the current version, the one a restored device holds and the newest `MDM_VAULT_KEEP_MIN` (default 10); audited |
| Credential vault key (X25519) | A `signing_keys` row with role `vault`, algorithm `x25519`, private half under the KEK. Same steps as an online key: `POST /keys {"role":"vault"}` → manifest → activate. Activating a new one re-seals every stored password version to it in the background (`mdm_signer::reseal_vault`); older keys keep opening what isn't moved yet. Default lifetime 365 days |

### Setting up signing (lab)

```sh
cargo run -p mdm-keytool -- root-new --version 1 --out root-1.json   # offline; prints kid + public key
curl -H "Authorization: Bearer $T" -d '{"public_key":"…"}' -H 'content-type: application/json' $API/api/v1/key-manifests/trust-roots
curl … -d '{"role":"policy"}' $API/api/v1/keys ; curl … -d '{"role":"command"}' $API/api/v1/keys
curl … -d '{"role":"vault"}' $API/api/v1/keys                       # credential vault (X25519)
# Self-update: an offline release key (see "Agent self-update" below)
cargo run -p mdm-keytool -- release-key-new --version 1 --out release-1.json   # prints kid + public key
curl … -d '{"role":"release","public_key":"…","kid":"release-1-…"}' $API/api/v1/key-manifests/offline-keys
curl … $API/api/v1/key-manifests/draft > draft.json
cargo run -p mdm-keytool -- manifest-sign --key root-1.json --in draft.json --out signed.json
curl … -d "{\"envelope\": $(cat signed.json)}" $API/api/v1/key-manifests
curl … -X POST $API/api/v1/keys/<kid>/activate                       # for each new key
```

## Agent self-update

Desktop agents update themselves to a release signed **offline** with the tenant's release key
(contract `docs/contracts/v1.md` §14). Upload the new packages under Apps, agent releases (as for
the install scripts), then sign and publish:

```sh
mdm-keytool release-sign --key release-1.json --tenant <tenant uuid> --version 0.2.0 \
  --package msi-x86_64=mydm-agent-0.2.0-windows-x86_64.msi --package deb-x86_64=mydm-agent-0.2.0-linux-x86_64.deb \
  --package deb-desktop-x86_64=mydm-agent-desktop-0.2.0-linux-x86_64.deb \
  --package rpm-x86_64=mydm-agent-0.2.0-linux-x86_64.rpm --package rpm-desktop-x86_64=mydm-agent-desktop-0.2.0-linux-x86_64.rpm \
  --package static-x86_64=mydm-agent-0.2.0-linux-x86_64 \
  --os msi-x86_64=windows:19045 --os deb-x86_64=ubuntu:22.04 --os deb-x86_64=debian:12 --out release.json
curl … -d "{\"envelope\": $(cat release.json)}" $API/api/v1/agent-releases/signed
```

Linux packages come in two parts: `mydm-agent` (headless) and the desktop add-on `mydm-agent-desktop` (tray, status window, autostart), keys `<deb|rpm|suse>-desktop-<arch>`. `release-sign` refuses a release that lists a deb, rpm or suse agent without its add-on (a desktop device updating from it would lose its tray); `--headless-only` overrides that for lab releases. Devices with the add-on (or with `/usr/bin/mdm-tray` from an older combined package) update both in one transaction.

The desktops' own apps (`mydm-agent-gnome`, `-kde`, `-xfce`) are optional in a release: `--package deb-desktop-gnome_x86_64=mydm-agent-gnome-0.2.0-linux-x86_64.deb` and so on, for deb and rpm, x86_64 and aarch64. Without them devices keep the pages.

`--os FLAVOUR=ID[:MIN[:MAX]]` limits a package to OS versions (Windows build numbers, os-release
`VERSION_ID`); a device on an OS a release no longer lists stays on the newest release that does
(its maximum agent version). Devices check hourly (`mydm-agent update` checks now), install through
a script outside the service and roll back if the new agent hasn't synced within 10 minutes; a
rolled-back version is reported (`agent_update_failed`) and never retried on that device.

### Rollout, packages on demand and server updates

Releases reach devices by the rollout rules on the console's **Updates** page (PLAN.md, "Agent
and server updates from the console"): settings `agent_updates.mode` (`automatic`, `manual`,
`paused`), `delay_hours`, `spread_days`, a rule per group (mode, extra wait, pinned version),
**Update now** for a group or devices (`POST /api/v1/agent-updates/now`, command `update_agent`)
and **Halt** per release. With a trial group, an A/B share, `require_promotion` or `stages` set, a release goes trial → A/B test → Promote → gradual stages, and halts itself when too many devices roll it back (`POST /api/v1/agent-updates/releases/{version}/promote`). Packages needn't be uploaded: with the publisher's signed agent index
(`agent_source.url`, `agent_source.keys`; the image's defaults `MDM_AGENT_INDEX_URL`,
`MDM_AGENT_INDEX_KEYS`) staging downloads a package the first time a device, an install script or
a signed release needs it, and `release-sign --from-index agent-index.json` signs a release from
the index without the files. The `-agents` image bundles every package (`MDM_AGENT_BUNDLE_DIR`).
The server image itself is updated by `deploy/mdm-host-update.sh` on the container host once an
Owner approves the version the index offers (or automatically in `server_updates.hour_utc`).

| Variable | Service | Meaning |
| --- | --- | --- |
| `MDM_AGENT_INDEX_URL` / `MDM_AGENT_INDEX_KEYS` | api, staging | Default agent index address and pinned publisher keys (`kid:key,…`) when the settings `agent_source.url` / `.keys` are empty; set by the release pipeline in the published image |
| `MDM_AGENT_INDEX_PQ_KEYS` | api, staging | The publisher's ML-DSA-65 index keys (`kid:key,…`), used while `agent_source.pq_keys` is empty and `agent_source.keys` doesn't name another publisher. With one, an index without a valid `agent-index.json.pq.sig` is refused; empty: not looked at. May be baked into the published image |
| `MDM_AGENT_BUNDLE_DIR` | api | Folder with bundled agent packages and their signed `agent-index.json` (the `-agents` image sets `/usr/share/mdm/agents`) |

## One-line enrollment

`POST /api/v1/enrollment/one-liners` creates a token (default 1 hour, 1 use;
up to 7 days) and returns two commands. Each downloads the bootstrap script
from a readable fixed URL, checks its SHA-256 (written into the command) and
only then runs it, passing the server, CA hash and token as arguments, never
in a URL:

```sh
curl -fsSL http://mdm.lan/mdm/install.sh -o /tmp/mdm-install.sh && echo "<sha256>  /tmp/mdm-install.sh" | sha256sum -c - && sudo sh /tmp/mdm-install.sh --server https://mdm.lan --ca-sha256 <hex> --token <token>
```

The scripts detect the distribution (deb, rpm, zypper, or a static binary on
other systemd distributions) or the Windows edition and architecture, install
the agent from the content store and run `mydm-agent enroll`. The agent passes
what was detected as `detected` at enrollment; it is stored on the device.
The agent and `/content/v1/agent/...` don't exist yet, so the scripts are the
contract for them.

## App feeds and staging

`crates/mdm-feeds` holds the feed clients (`FeedClient`: `search`, `versions`, `published_at`,
`resolve_winget`) for NuGet v2 (Chocolatey community and company feeds), NuGet v3, the winget
community repository on GitHub (one tree listing per check; publish time = newest commit touching
the version folder; set a token as the feed credential for GitHub's higher rate limit) and private
winget REST sources, plus `choco` (reads a `.nupkg` and turns its install script into one silent
installer by parsing it, never running it; steps after the install, such as shims, are left out and
listed), `hold` (quarantine, readiness, per-group targets) and `fetch` (capped downloads checked
against the published checksum). `cargo run -p mdm-feeds --example check -- <kind> <url> <package>`
checks a real feed (metadata; `CONVERT=1` also downloads the `.nupkg`, not the installer).

`services/mdm-staging` is the only process that calls feeds: it records new versions, refreshes
whether known ones are still listed, downloads and converts new ones into the content store and
writes the `desktop.applications@1` value. A version goes to review when it can't be converted or
verified, or when, compared with the last approved version, its script changed beyond version
numbers and checksums, its installer comes from another host or its installer type changed.
Interim: it shares the server's database and content directory (connected mode); the air-gapped
bundle replaces that link later.

## Compliance engine (phase 6, core only)

`mdm_core::compliance` holds the rule model of PLAN.md "Compliance
configuration": a `Profile` of `Rule`s with registry, file, service, sysctl
and package checks, tailoring (turn a rule off, change a value, with a reason)
and per-device exceptions with an expiry. `evaluate()` runs a profile against
a `Probe` (read-only device access, implemented per OS by the agent) and
returns one result per rule with the actual value, a score (pass / (pass +
fail), rounded down) and a state (`compliant`, `non_compliant`, `unknown` when
a check could not run). Unknown check types and operators are reported
`unsupported`, never failed. In enforce mode, `remediation_plan()` merges the
remediation settings of the failing rules per `type@major`; the agent applies
them through its plugins and evaluates again.

`compliance::scap` (cargo feature `scap`, enabled by `mdm-api`) imports an
XCCDF benchmark with its OVAL definitions, or one SCAP data stream, optionally
selecting an XCCDF profile. It converts rules whose OVAL definition is a single
`registry_test`, Windows `service_test`, `sysctl_test`, `rpminfo_test`,
`dpkginfo_test` or `file_test` with literal values, and lists every other
selected rule for manual review with the reason. DTDs are refused and the size
is capped. `cargo test -p mdm-core --features scap` runs its tests.

Profiles reach devices as the setting `desktop.compliance_profile@1` (contract
§20, approved 30 Nov 2026): `mdm-api` validates the profile at publish
(`ComplianceSetting::validate`, at most 5000 rules, patterns compiled, every
remediation checked against its own setting schema), devices test themselves
and post results to `POST /device/v1/compliance/results` (stored in
`device_compliance`, history in `compliance_results` only when a result
changed). Admin API: `POST /api/v1/compliance/import` (XCCDF/OVAL → draft
profile + manual-review list, `policy.edit`, audited `compliance.imported`),
`GET /api/v1/compliance/summary` (per profile and platform, plus devices
"not reporting"), `GET /api/v1/compliance/results?device_id=&setting_id=&outcome=`
and `GET /api/v1/compliance/failing-rules?profile_id=` (`device.view`). The
command `compliance_check` (`params.setting_id` optional) makes devices test now.

## Quiet answers, rate limits and bans

(PLAN.md, "Quiet answers to unrecognised traffic"; `mdm_http::guard`, `mdm_db::bans`.) A caller
without a credential gets no answer at all (the connection is closed; setting `protection.answer`
= `drop`, the default) or a bare `404` (`not_found`, for sites behind their own reverse proxy) on
every route of `/api/v1` and `/device/v1`, known or not and whatever the method; a wrong
credential gets `401`. Public routes
(sign-in, `/api/versions`, `/device/discovery`, enrollment, recovery with a client certificate,
install scripts, CRLs, network boot, WSUS, `/healthz`) answer as before, under per-address limits
(settings `protection.*`). Going over the sign-in, enrollment or probe limit bans the address for
15 minutes, doubling with each repeat up to a day; `GET /api/v1/blocked-addresses` lists bans,
`DELETE /api/v1/blocked-addresses/{address}` lifts one (Settings page: **Banned clients**;
`mydmctl bans`). Each ban logs `MDM-BAN client=… reason=… strikes=… until=…`; `deploy/fail2ban/`
has a filter and an example jail for a host fail2ban.

A request carrying a proxy header (`X-Forwarded-For`, `Forwarded`, `X-Real-IP` and similar) from
an address that isn't a trusted proxy gets the same quiet answer and counts as probing: list a
reverse proxy or load balancer in front of the server in `MDM_TRUSTED_PROXIES`.

Testing the API by hand. Any admin credential works as a bearer token: a bootstrap token from
`MDM_ADMIN_TOKENS`, an API token made on the console's Access page, or `mydmctl login` (which keeps
it for you; `mydmctl api GET devices` calls any endpoint):

```sh
curl -sS -H "Authorization: Bearer $MDM_TOKEN" http://127.0.0.1:8080/api/v1/me
```

To see why a request fails instead of the bare 404, start the server with
`MDM_DIAGNOSTIC_KEYS=<32+ random characters>` and send the key from loopback (or an address in
`protection.allowlist`). It shows the normal answers (`401` with a reason, `405` with `Allow`) and
keeps your address out of limits and bans; it grants no access by itself:

```sh
curl -sS -i -H "Mdm-Diagnostics: $MDM_DIAG_KEY" http://127.0.0.1:8080/api/v1/devices
curl -sS -i -H "Mdm-Diagnostics: $MDM_DIAG_KEY" -H "Authorization: Bearer $MDM_TOKEN" http://127.0.0.1:8080/api/v1/devices
```

Generate a key with `openssl rand -base64 32`; list two while you change it. Behind the
supervisor, `mdm-api`'s internal listener (`127.0.0.1:8079`) answers only the supervisor (its
per-start `MDM_INTERNAL_KEY`), so test through the console port. `RUST_LOG=mdm_http=debug` logs
every unrecognised request and every `429`.

## Not done yet

mTLS device certificates (`mdm-pki`), `mdm-signer` as its own service (it is an
in-process library for now) and a signed discovery document, two-admin approval for
key operations, server-side merged-hash verification, `mdm-gateway` and `mdm-supervisor`, row-level security
and per-service DB roles, inventory snapshots, RBAC/OIDC for admins, the events outbox, and MQTT.

## Nightly cleanup

Once a day at the hour of the setting `cleanup.hour_utc` (UTC), `mdm-api` revokes approvals of replaced Windows updates (`cleanup.revoke_superseded_days`), retires old approved app versions (`updates.keep_previous_approved`, per app `keep_previous_approved` on `PATCH /api/v1/app-updates/sources/{id}`) and lists unused content-store files older than `cleanup.content_grace_days`; it deletes them only with `cleanup.delete_files` on. `GET /api/v1/cleanup` (reports), `GET /api/v1/cleanup/preview`, `POST /api/v1/cleanup/run` (permission `setting.edit`).

## Built-in WSUS endpoint

Windows update catalog: `GET`/`POST /api/v1/os-updates/catalog-sync` shows and starts the download by staging, which also runs on the schedule of the settings `os_catalog.*` (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"). `GET`/`POST /api/v1/os-updates/file-downloads` shows the files approved updates still need and tries failed ones again; staging downloads them while `os_catalog.download_files` is on. `GET`/`POST /api/v1/os-updates/catalog-policies` lists the policies with an older catalog and moves them; `os_catalog.update_policies` does it after each import. `POST /api/v1/os-updates/import` `{"catalog_sha256"}` reads a wsusscn2.cab already in the content store in the background (202; about a minute) into `os_updates` and `os_update_files`, then runs the automatic approval rules; `GET /api/v1/os-updates` (`q`, `classification`, `include_superseded`, `approved`, `after`, `limit`), `GET /api/v1/os-updates/{update_id}` (files and approvals), `GET /api/v1/os-updates/catalogs`, `POST /api/v1/os-updates/files` `{"digest", "content_sha256"}` (registers the blob that holds an update file; its SHA-1 must match). Approvals: `/api/v1/update-approvals` with `item_kind` `os_update`.

`mdm-device` answers Windows Update clients (MS-WUSP) at `/ClientWebService/client.asmx`, `/SimpleAuthWebService/SimpleAuth.asmx`, `/ReportingWebService/ReportingWebService.asmx` and `/Content/{token}/{name}`, at the root and under `/wsus/v1`. Point PCs at it with `windows.update_source@1` (its `server_url` is the device API address, or the console's: the supervisor passes these four root paths, and nothing else of the device service, from the console port to `mdm-device`). A client gets updates only when its client ID matches the `windows_update_client_id` an enrolled Windows device reported, and only the updates its group approved in `windows.updates@1`, with their prerequisites, after deferral; the catalog is that setting's wsusscn2.cab, read once per process (about 30 s). Needs `MDM_KEK` (cookies and file links are sealed under it) and the content store. Clients and their reported events are in `wsus_clients` and `wsus_events`.
