# mdm-device: device API

Everything devices and their firmware talk to: the device API `/device/v1` (enrollment, sync, acks, reports, inventory, content, credential escrow, recovery), the unversioned `/device/discovery`, the hash-checked install scripts `/mdm/install.*`, agent downloads by SHA-256, CRLs, and, interim until their own services exist, network boot (`/boot/v1` and TFTP) and the built-in WSUS endpoint (`/wsus/v1`, MS-WUSP).

It listens on plain HTTP (`MDM_DEVICE_LISTEN`, default `127.0.0.1:8081`: scripts, downloads, boot files, WSUS) and on TLS with optional client certificates (`MDM_DEVICE_TLS_LISTEN`, the device API pinned to the tenant root). `mdm-broker` links its library for device identity.

<!-- toc:begin -->
**Contents**

- [Requests](#requests)
- [Run and test](#run-and-test)
- [Configuration](#configuration)
- [See also](#see-also)
- [Modules](#modules)
- [Routes](#routes)
<!-- toc:end -->

## Requests

`device_gate` runs before routing: callers without a credential get a bare `404` on every non-public route; a device is identified by its client certificate (matched by exact SHA-256 against `issued_certs`) or, interim, its bearer credential, and its tenant comes from that credential. `/device/v1/recover/*` accepts an expired certificate within the grace window and can only renew, report and collect unenroll or wipe commands. The WSUS endpoint serves a Windows Update client only when its client ID matches an enrolled, active Windows device. Public routes (install scripts, downloads, discovery, `/boot/v1`) are rate-limited.

## Run and test

```sh
cd server
MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm cargo run -p mdm-device   # 127.0.0.1:8081
DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm cargo test -p mdm-device
```

`tests/` holds the server's end-to-end flows; each starts `mdm-api` and `mdm-device` against a fresh database: `flow` and `policy_flow` (enrollment, signed policy, commands), `apps_flow`, `store_flow`, `web_apps_flow`, `drivers_flow`, `deployments_flow`, `wsus_flow`, `boot_flow`, `pki_flow`, `oidc_flow`, `accounts_flow`, `rbac_flow`, `quiet_flow`, `settings_flow`, `app_control_flow`, `user_signin_flow`, `end_users_flow`, `retire_flow`, `group_delete_flow`, `cleanup_flow`, `admx_flow`, `branding_flow`.

`examples/device_load/` is a load test with thousands of simulated devices, for a lab server only: `sh server/deploy/lab-device-load.sh` ([LAB-SETUP](../../../docs/LAB-SETUP.md#container-and-load-tests)). Its own tests: `cargo test -p mdm-device --example device_load`.

## Configuration

`MDM_DATABASE_URL`, `MDM_DEVICE_LISTEN`, `MDM_DEVICE_TLS_LISTEN`, `MDM_TLS_CERT` / `MDM_TLS_KEY` or `MDM_TLS_NAMES`, `MDM_KEK`, `MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, `MDM_CA_SHA256`, `MDM_CONTENT_DIR`, `MDM_VAULT_RETENTION_DAYS`, `MDM_VAULT_KEEP_MIN`, `MDM_WSUS_URL`, `MDM_NETBOOT_URL`, `MDM_NETBOOT_URL6`, `MDM_NETBOOT_TFTP_LISTEN`, `MDM_NETBOOT_DIR`, `MDM_NETBOOT_TENANT`, `MDM_NETBOOT_UPSTREAM`, `MDM_TRUSTED_PROXIES`, `MDM_DIAGNOSTIC_KEYS`. Every variable is described in [`AGENTS.md`](../../../AGENTS.md) §5 and [`server/README.md`](../../../server/README.md); numbers an admin may change are server settings (Settings page), not variables.

## See also

Wire contracts: [`docs/contracts/v1.md`](../../../docs/contracts/v1.md). [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §6, §7 and §9; [`docs/NETBOOT.md`](../../../docs/NETBOOT.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `admin_access.rs` | Device side of temporary admin rights: `POST /device/v1/admin-access/report` (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md §18). |
| `app_control.rs` | Device side of app control (PLAN.md, "Application allow and block lists (app control)"): |
| `app_icons.rs` | Icons of installed apps (docs/contracts/v1.md, "Icons of installed apps"): which ones the server wants from a device, and the route that takes them. |
| `audit_only.rs` | Compliance profiles in audit mode never make a device non-compliant (owner, 31 Dec 2026: "test and report mode should not cause non-compliance.. only enforce mode should lead to non-compliance"). |
| `boot.rs` | `/boot/v1`: the network boot API that PXE clients reach through netboot.xyz (PLAN.md, Network boot installs and recovery (PXE)). |
| `busy.rs` | Back-pressure for the device API (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Everything is queued"; docs/contracts/v1.md §37). |
| `byod.rs` | Personal phone enrollment page (docs/design/android-management-modes.md, "Build spec: work profiles"; contract §31): `GET /mdm/byod` explains what the organisation can and can't see and hands the enrollment details from the link's fragment … |
| `catalog_icons.rs` | Icons for the unapproved apps in a device's store (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: substitute icons"): the ones that come with MyDM for well-known packages, as one small PNG in the list itself. |
| `certs.rs` | Device identity certificates (PLAN.md, "Built-in certificate authority"; ARCHITECTURE.md §7.3): issued at enrollment from the device's own CSR, renewed over the existing identity, and checked when a device connects with a client … |
| `compliance.rs` | Device side of compliance profiles: `POST /device/v1/compliance/results` (PLAN.md, Compliance configuration; docs/contracts/v1.md §20). |
| `content.rs` | Downloads from the content store (PLAN.md "Offline content"). |
| `discovery.rs` | `GET /device/discovery` (unversioned; docs/contracts/v1.md §8, docs/design/versioned-apis-and-backward-compatibility.md "Discovery"). |
| `edge.rs` | `/edge/v1`: the server side of branch-site edges (docs/design/network-edge-and-staging-sites.md, phase 1). |
| `erase.rs` | A computer about to erase itself (docs/contracts/v1.md §53.3): it says it starts, gets the installer's files, and is noticed when it calls in again afterwards. |
| `factors.rs` | Device side of sign-in factors (contract §35; docs/design/identity-sso-and-sign-in-security.md, "Registering and removing factors"). |
| `ingest.rs` | Ingest queue (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: ingest queue"): while the process is more than three quarters busy ([`crate::busy`]), inventory, reports and compliance results are … |
| `install_plans.rs` | Install plans and short-lived approvals (`plan_approval@1`, docs/contracts/v1.md §38; docs/design/policy-drafts-and-install-plans.md, part B). |
| `lib.rs` | Device API, `/device/v1` (PLAN.md, REST API: "Devices use a separate path"). |
| `locations.rs` | `POST /device/v1/locations` (docs/contracts/v1.md §42.3): a device's location reports, idempotent per (device, at, trigger). |
| `main.rs` | Binary entry point: reads the environment and starts the program. |
| `network_certs.rs` | Network certificates (docs/contracts/v1.md §54): a phone whose policy has a company Wi-Fi with EAP-TLS gets a certificate from the `network` CA for a key it made itself. |
| `network_reports.rs` | `POST /device/v1/network-reports` (docs/design/network-troubleshooter.md): what the network troubleshooter found and relaxed while the device couldn't reach MyDM. |
| `ntp.rs` | MyDM's time service: an NTP server (RFC 5905, server mode) for the network's devices (docs/design/time-synchronization-optional.md; owner approved 30 Dec 2026). |
| `pacing.rs` | Download pacing (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: download pacing per group"; docs/contracts/v1.md §37.1): how many package downloads this process serves at once, in all and per device … |
| `pass_through.rs` | Pass-through downloads on the device API (PLAN.md, "Pass-through downloads (proxy instead of storing)"): a blob that lives upstream (`content_blobs.location = 'upstream'`) is fetched through staging's fetch endpoint … |
| `password_resets.rs` | Device side of the remote password reset (docs/contracts/v1.md §40): the answer to `reset_password` moves the reset to `set` or `failed`, and `POST /device/v1/password-resets/report` says what became of the temporary password. |
| `ports.rs` | `POST /device/v1/ports/observations` (docs/design/listening-ports.md): incoming connections a device counted per port and day while it trains or closes ports. |
| `proxy_tls.rs` | The server certificate a reverse proxy presents to devices when it ends TLS for them (docs/design/device-api-behind-a-reverse-proxy.md): devices trust only the tenant's root CA, so a public certificate doesn't do. |
| `ransomware.rs` | `POST /device/v1/ransomware/incidents` (docs/contracts/v1.md §47.2): programs a device stopped or reported, stored once per ID. |
| `recover.rs` | The recovery path for expired device certificates and the CRLs (PLAN.md, "Expired certificates and reconnecting" and "Built-in certificate authority"). |
| `removal.rs` | Removal requests from devices (docs/design/removal-requests.md; `mdm_core::removal`): |
| `scripts.rs` | Script run results from devices (docs/design/remote-commands-and-scripts.md, "Results and history"): `POST /device/v1/script-runs`, and what a `run_script` ack means for its run. |
| `signin.rs` | Device side of the sign-in broker (contract §34; docs/design/identity-sso-and-sign-in-security.md, "One web sign-in for every device flow (the sign-in broker)" and "Device enrollment"). |
| `sso.rs` | Device side of silent single sign-on (contract §41; docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices (device-bound)" and "The OS sign-in starts the SSO session"). |
| `staging.rs` | `/staging/v1`: the server side of paired remote staging machines (docs/design/network-edge-and- staging-sites.md, "Remote staging: design (phase 2)"). |
| `store.rs` | Unapproved apps in the device's app store (PLAN.md, "App lifecycle and internal app store": full-screen store; `mdm_core::store`): |
| `sync.rs` | HTTPS sync, command acknowledgements, compliance reports and key manifests (docs/contracts/v1.md §7; PLAN.md "HTTPS fallback polling"). |
| `time.rs` | Signed server time for devices with a wrong clock (`timestamp@1`, docs/contracts/v1.md §33; docs/design/expired-certificates-and-reconnecting.md, "Wrong device clocks"). |
| `tls.rs` | HTTPS with optional client certificates for the device API (ARCHITECTURE.md §7: "mTLS from here on"). |
| `tsa.rs` | `POST /pki/tsa`: MyDM's RFC 3161 time-stamping authority for other tools (docs/design/code-signing.md; owner, 16 Dec 2026: "also allow local timestamping"). |
| `usb_control.rs` | Device side of USB control on Windows and Linux (docs/contracts/v1.md §59.5): `POST /device/v1/usb/events` takes devices plugged in, blocks, would-blocks and uses allowed by an exception, plus users' requests to use a blocked device. |
| `user_signin.rs` | Device users signing in on enrolled devices: `POST /device/v1/user-signin` and `POST /device/v1/user-password` (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"; docs/contracts/v1.md §22, proposed; types in … |
| `user_sync.rs` | User settings sync, the device side: `/device/v1/user-sync/*` (docs/contracts/v1.md §36.3, §36.4; docs/design/user-settings-sync.md, "Policy, server, API and RBAC"; types in `mdm_core::user_sync::wire`). |
| `vault.rs` | Device side of the credential vault: `/device/v1/credentials/{escrow,applied,status}` (PLAN.md, "Credential vault: rotating device admin accounts"; docs/contracts/v1.md §13). |
| `work_profile.rs` | Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3). |
| `wsus.rs` | Built-in WSUS endpoint: Windows Update on enrolled PCs uses the MDM as its update server (PLAN.md, "Distribution through the WSUS channel"; build plan phase 14; protocol details in `mdm_wsus::wusp`). |
<!-- modules:end -->

## Routes

Generated from the service's routers (and, for `mdm-api`, the permissions in `rbac.rs`) by `python3 scripts/doc-tables.py --write`.

<!-- routes:begin -->
| Path | Methods | Handler module |
| --- | --- | --- |
| `/boot/v1/menu.ipxe` | GET | `boot` |
| `/boot/v1/pair` | GET | `boot` |
| `/boot/v1/pair/{key}` | GET | `boot` |
| `/boot/v1/code` | POST | `boot` |
| `/boot/v1/s/{key}/user-data` | GET | `boot` |
| `/boot/v1/s/{key}/meta-data` | GET | `boot` |
| `/boot/v1/s/{key}/vendor-data` | GET | `boot` |
| `/boot/v1/s/{key}/events` | POST | `boot` |
| `/boot/v1/s/{key}/ks.cfg` | GET | `boot` |
| `/boot/v1/s/{key}/preseed.cfg` | GET | `boot` |
| `/boot/v1/s/{key}/debian-early.sh` | GET | `boot` |
| `/boot/v1/s/{key}/debian-late.sh` | GET | `boot` |
| `/boot/v1/s/{key}/winpeshl.ini` | GET | `boot` |
| `/boot/v1/s/{key}/mdmpe.cmd` | GET | `boot` |
| `/boot/v1/s/{key}/pe.json` | GET | `boot` |
| `/boot/v1/s/{key}/unattend.xml` | GET | `boot` |
| `/boot/v1/s/{key}/firstboot.ps1` | GET | `boot` |
| `/boot/v1/s/{key}/setupcomplete.cmd` | GET | `boot` |
| `/boot/v1/s/{key}/prereq/{sha256}` | GET | `boot` |
| `/boot/v1/s/{key}/ping` | GET | `boot` |
| `/boot/v1/loader/{name}` | GET | `boot` |
| `/boot/v1/agent/mdm-agent.exe` | GET | `boot` |
| `/boot/v1/images/{id}/{*path}` | GET | `boot` |
| `/boot/v1/iso/{id}/{name}` | GET | `boot` |
| `/join` | POST | `edge` |
| `/wanted` | GET | `edge` |
| `/content/{sha256}` | GET/HEAD | `edge` |
| `/status` | POST | `edge` |
| `/credential/rotate` | POST | `edge` |
| `/certificate/renew` | POST | `edge` |
| `/device/discovery` | GET | `discovery` |
| `/healthz` | GET | `lib` |
| `/mdm/install.sh` | GET | `lib` |
| `/mdm/v1/install.sh` | GET | `lib` |
| `/mdm/install.ps1` | GET | `lib` |
| `/mdm/v1/install.ps1` | GET | `lib` |
| `/mdm/v2/install.sh` | GET | `lib` |
| `/mdm/v2/install.ps1` | GET | `lib` |
| `/mdm/agent/android/{file}` | GET | `content` |
| `/mdm/a/{prefix}` | GET | `content` |
| `/mdm/byod` | GET | `byod` |
| `/mdm/byod/app.apk` | GET | `byod` |
| `/mdm/agent/{sha256}` | GET | `content` |
| `/pki/crl/{ca_id}` | GET | `recover` |
| `/pki/ca/{ca_id}` | GET | `recover` |
| `/pki/tsa` | POST | `tsa` |
| `/device/v1/enroll` | POST | `lib` |
| `/device/v1/enroll/signin-requests` | POST | `signin` |
| `/device/v1/enroll/signin-requests/{id}` | GET | `signin` |
| `/device/v1/signin-requests` | POST | `signin` |
| `/device/v1/signin-requests/{id}` | GET | `signin` |
| `/device/v1/signin-tickets` | POST | `signin` |
| `/device/v1/factors` | GET/POST | `factors` |
| `/device/v1/factors/usage` | POST | `factors` |
| `/device/v1/factors/{id}` | DELETE | `factors` |
| `/device/v1/factors/{id}/confirm` | POST | `factors` |
| `/device/v1/work-profile/notice-key` | POST | `work_profile` |
| `/device/v1/work-profile/notice` | POST | `work_profile` |
| `/device/v1/checkin` | POST | `lib` |
| `/device/v1/credential/rotate` | POST | `lib` |
| `/device/v1/inventory` | POST | `lib` |
| `/device/v1/inventory/hashes` | GET | `lib` |
| `/device/v1/app-icons` | GET | `app_icons` |
| `/device/v1/app-icons/{sha256}` | PUT | `app_icons` |
| `/device/v1/sync` | GET | `sync` |
| `/device/v1/acks` | POST | `sync` |
| `/device/v1/reports` | POST | `sync` |
| `/device/v1/key-manifests` | GET | `sync` |
| `/device/v1/agent-release` | GET | `sync` |
| `/device/v1/content/{sha256}` | GET | `content` |
| `/device/v1/edge-reports` | POST | `edge` |
| `/device/v1/offline-secret/rotate` | POST | `sync` |
| `/device/v1/certificate/renew` | POST | `certs` |
| `/device/v1/network-certificate` | GET/POST | `network_certs` |
| `/device/v1/credentials/escrow` | POST | `vault` |
| `/device/v1/credentials/applied` | POST | `vault` |
| `/device/v1/credentials/status` | POST | `vault` |
| `/device/v1/admin-access/report` | POST | `admin_access` |
| `/device/v1/password-resets/report` | POST | `password_resets` |
| `/device/v1/script-runs` | POST | `scripts` |
| `/device/v1/app-control/observations` | POST | `app_control` |
| `/device/v1/app-control/events` | POST | `app_control` |
| `/device/v1/usb/events` | POST | `usb_control` |
| `/device/v1/ports/observations` | POST | `ports` |
| `/device/v1/store/catalog` | GET | `store` |
| `/device/v1/store/requests` | POST | `store` |
| `/device/v1/store/details` | POST | `store` |
| `/device/v1/user-signin` | POST | `user_signin` |
| `/device/v1/user-signin/ticket` | POST | `user_signin` |
| `/device/v1/user-password` | POST | `user_signin` |
| `/device/v1/sso/session` | POST | `sso` |
| `/device/v1/sso/session/end` | POST | `sso` |
| `/device/v1/sso/certificate` | POST | `sso` |
| `/device/v1/sso/challenge` | POST | `sso` |
| `/device/v1/sso/factor` | POST | `sso` |
| `/device/v1/user-sync/link` | POST/DELETE | `user_sync` |
| `/device/v1/user-sync/vault` | GET/PUT/DELETE | `user_sync` |
| `/device/v1/user-sync/items` | GET/POST | `user_sync` |
| `/device/v1/compliance/results` | POST | `compliance` |
| `/device/v1/recover/renew` | POST | `recover` |
| `/device/v1/recover/commands` | GET | `recover` |
| `/device/v1/recover/acks` | POST | `recover` |
| `/device/v1/recover/erase/start` | POST | `erase` |
| `/device/v1/recover/erase/{command_id}/{file}` | GET | `erase` |
| `/device/v1/time` | POST | `time` |
| `/device/v1/install-plans` | POST | `install_plans` |
| `/device/v1/erase/start` | POST | `erase` |
| `/device/v1/erase/{command_id}/{file}` | GET | `erase` |
| `/device/v1/removal-request` | GET/POST/DELETE | `removal` |
| `/device/v1/locations` | POST | `locations` |
| `/device/v1/ransomware/incidents` | POST | `ransomware` |
| `/device/v1/network-reports` | POST | `network_reports` |
| `/device/v1/recover/time` | POST | `time` |
| `/join` | POST | `staging` |
| `/keys` | POST | `staging` |
| `/keys/{kid}/activate` | POST | `staging` |
| `/certificate/renew` | POST | `staging` |
| `/status` | GET | `staging` |
| `/work` | GET | `staging` |
| `/results` | POST | `staging` |
| `/results/uploads` | GET/POST | `staging` |
| `/results/uploads/{upload}` | DELETE | `staging` |
| `/results/uploads/{upload}/parts/{n}` | PUT | `staging` |
| `/results/uploads/{upload}/complete` | POST | `staging` |
| `/wsus/v1/ClientWebService/client.asmx (also at /ClientWebService/client.asmx)` | POST | `wsus` |
| `/wsus/v1/SimpleAuthWebService/SimpleAuth.asmx (also at /SimpleAuthWebService/SimpleAuth.asmx)` | POST | `wsus` |
| `/wsus/v1/ReportingWebService/ReportingWebService.asmx (also at /ReportingWebService/ReportingWebService.asmx)` | POST | `wsus` |
| `/wsus/v1/Content/{token}/{name} (also at /Content/{token}/{name})` | GET/HEAD | `wsus` |
<!-- routes:end -->
