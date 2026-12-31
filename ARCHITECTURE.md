# My Device Management — Architecture

Updated 3 Dec 2026 (first draft 25 Nov 2026). Derived from `PLAN.md` (design and build plan), `docs/contracts/v1.md` (wire contracts) and the code on `main`. Where this document and `PLAN.md` disagree, `PLAN.md` is the source of detail and this document gets fixed.

Each component below is marked **built** (on `main`, tested), **interim** (built, but a stand-in for the planned design, with what replaces it), or **planned** (designed in `PLAN.md`, not built).

---

<!-- toc:begin -->
**Contents**

- [1. Purpose and scope](#1-purpose-and-scope)
- [2. Architectural principles](#2-architectural-principles)
- [3. System context](#3-system-context)
- [4. Deployment topology](#4-deployment-topology)
- [5. Server](#5-server)
  - [5.1 Process model today](#51-process-model-today)
  - [5.2 Services: today and planned](#52-services-today-and-planned)
  - [5.3 Shared code](#53-shared-code)
  - [5.4 Data](#54-data)
- [6. API routing and modules](#6-api-routing-and-modules)
  - [6.1 Request routing](#61-request-routing)
  - [6.2 Module map](#62-module-map)
  - [6.3 Route areas (generated)](#63-route-areas-generated)
- [7. Enrollment](#7-enrollment)
  - [7.1 Trust bootstrapping](#71-trust-bootstrapping)
  - [7.2 Flows](#72-flows)
  - [7.3 Certificate lifecycle](#73-certificate-lifecycle)
  - [7.4 Network boot installs and recovery](#74-network-boot-installs-and-recovery)
- [8. Device agents](#8-device-agents)
  - [8.1 Common agent contract](#81-common-agent-contract)
  - [8.2 Windows and Linux agent (Rust)](#82-windows-and-linux-agent-rust)
  - [8.3 Android agent (Java)](#83-android-agent-java)
  - [8.4 Setting types and plugins](#84-setting-types-and-plugins)
- [9. Policy, content and command delivery](#9-policy-content-and-command-delivery)
  - [9.1 Policy pipeline](#91-policy-pipeline)
  - [9.2 Apps and updates from staging](#92-apps-and-updates-from-staging)
  - [9.3 Commands](#93-commands)
  - [9.4 Connectivity and backoff](#94-connectivity-and-backoff)
  - [9.5 Windows Update channel](#95-windows-update-channel)
- [10. Security architecture](#10-security-architecture)
  - [10.1 Trust anchors and keys](#101-trust-anchors-and-keys)
  - [10.2 Trust boundaries](#102-trust-boundaries)
  - [10.3 Threats and controls (summary)](#103-threats-and-controls-summary)
- [11. Versioned APIs and fallback compatibility](#11-versioned-apis-and-fallback-compatibility)
- [12. Key rotation](#12-key-rotation)
- [13. Cross-cutting concerns](#13-cross-cutting-concerns)
- [14. Open decisions that affect the architecture](#14-open-decisions-that-affect-the-architecture)
<!-- toc:end -->

## 1. Purpose and scope

My Device Management (MyDM) is a self-hosted, offline-first MDM for **Windows, Linux and Android**. Every app, patch and policy reaches devices from servers on the local network; only an optional staging role ever touches the internet. It is free software (LGPL-3.0-only with attribution terms in `NOTICE`), published at <https://github.com/yplo/mydm>.

This document describes the *structure* of the system: its components, how they talk, where trust lives, and how a policy, an app or a command travels from an admin to a device. Feature detail (kiosk options, compliance rules, rollout phases, every setting type) stays in `PLAN.md`, the user guides in `docs/` and the contracts.

**In scope for v1:** the server image, web console and `mydmctl`, enrollment (token, one-liner, QR, network boot), the Windows/Linux Rust agent with its tray and app store, the Android Java agent (offline own-DPC mode; Google AMAPI mode as an option), signed policy and command delivery, app and update supply from staging, offline content, PKI, credential vault, multi-tenant-ready data model.
**Out of scope for v1:** iOS, macOS, native Windows MDM (OMA-DM) enrollment (after v1, `PLAN.md` "Native Windows MDM"), OpenWrt. Remote assistance is designed for phase 16 (`PLAN.md` "Remote assistance (Apache Guacamole)").

## 2. Architectural principles

| # | Principle | Consequence |
| --- | --- | --- |
| P1 | **Offline first.** Devices never need the internet; the server never needs it either. | Content is addressed by hash, not URL. Push is MQTT, not FCM/WNS. Updates come from an offline catalog. Time can come from the MDM. |
| P2 | **Devices keep working alone.** | Agents enforce the last verified policy, fix drift on a local timer and queue reports while unreachable. |
| P3 | **Sign, don't trust the pipe.** | Policies, commands, key manifests, agent releases and bundles carry an Ed25519 signature checked on the device, independently of TLS. |
| P4 | **Two trust hierarchies, kept apart.** | X.509 CAs for identity and TLS; a separate Ed25519 hierarchy (offline trust root → key manifest → role-limited policy, command and release keys) for what devices act on. Compromise of one doesn't give the other (§10.1). |
| P5 | **Devices decide, the server verifies.** | Agents merge policy and compute what they need; the server checks a compact plan against indexed lookups. |
| P6 | **One image, few moving parts.** | Rust services in one Linux container under a supervisor; PostgreSQL is the only required dependency. No Windows Server, WSUS or other Windows host is ever required on the server side. |
| P7 | **Everything is a plugin with a schema.** | A feature = server half + agent half + JSON Schema (`schema/settings/<type>@<major>.schema.json`); the console renders forms from the schema. |
| P8 | **Tenant-ready from day one.** | `tenant_id` on every table and every query, per-tenant CAs and signing keys, even for single-org installs (row-level security on top, §5.4). |
| P9 | **Every number is a setting.** | Server numbers live in the settings registry (`mdm_db::settings::REGISTRY`, console Settings page); device numbers reach devices inside the signed policy (`mdm.agent_config@1`). |
| P10 | **Every interface is versioned and backward compatible.** | Paths, topics, envelopes, sockets and setting types carry versions; changes within a version are additive; agents negotiate and fall back (§11). |
| P11 | **Every key rotates.** | Each key and secret has a `kid`, a lifetime and a routine and emergency rotation path that never strands an offline device (§12). |
| P12 | **New server features never break older agents.** | Missing data from an older agent means "not reported", never "non-compliant"; new behaviour comes as new setting types, which older agents report `unsupported` (counted as compliant), never as new values of old types. |
| P13 | **Quiet to strangers.** | A caller without a credential gets a bare `404` on every non-public route; failures are rate-limited and repeat offenders banned (§10.2). |

## 3. System context

```mermaid
flowchart LR
  subgraph Internet["Internet (optional, reached by staging only)"]
    direction TB
    SRC["Microsoft Update Catalog<br/>apt, dnf, apk repositories<br/>Chocolatey, NuGet, winget, F-Droid<br/>GitHub releases (agent index)"]
    VT["VirusTotal<br/>optional"]
  end

  STG["mdm-staging<br/>own role, or in the server<br/>with MDM_STAGING=connected"]
  USB[("Signed bundle on<br/>removable media<br/>(planned)")]

  subgraph Server["On-prem server (MDM_ROLE=server)"]
    direction TB
    MDM["mdm container"]
    DB[("PostgreSQL 17")]
    CLAM["ClamAV (optional)"]
  end

  ADM["Admins<br/>browser, mydmctl, scripts"]
  IDP["Identity provider<br/>OIDC, optional"]
  DEVS["Agents<br/>Windows, Linux, Android"]
  OSC["Without an agent:<br/>Windows Update client,<br/>PXE firmware"]

  SRC --> STG
  STG <--> VT
  STG -->|"connected"| MDM
  STG -.->|"air gap"| USB
  USB -.-> MDM
  MDM --- DB
  MDM --- CLAM
  ADM -->|"HTTPS /api/v1"| MDM
  MDM <-->|OIDC| IDP
  DEVS -->|"TLS 8443 with client cert,<br/>MQTT 8883"| MDM
  OSC -->|"WSUS and /boot/v1 on 8081,<br/>TFTP 69"| MDM
```

**External actors**

- **Admins** use the web console, which is a client of the same public REST API (`/api/v1`) that `mydmctl` and scripts use. Nothing in the console uses a private route.
- **Identity provider** (optional): OIDC with PKCE for admin sign-in (IdP groups map to roles). Local accounts with TOTP, HOTP, recovery codes and WebAuthn security keys work without one.
- **Staging** is the only component that reaches the internet: app feeds, the Microsoft Update Catalog, Linux repositories, the publisher's agent index and, if turned on, VirusTotal. Today it runs either as its own role or inside the server container with a restricted database role (`MDM_STAGING=connected`); air-gapped bundle transport is planned.
- **Branch sites** will get edge caches (the `edge` role, §4) that serve content by hash close to devices; today devices fetch everything from the server.
- **Windows Update clients and PXE firmware** talk to the built-in WSUS endpoint and the network boot service without an agent; both are tied back to enrolled devices or admin decisions (§7.4, §9.5).

## 4. Deployment topology

One image runs in several roles, chosen by `MDM_ROLE`; `mdm-supervisor` starts the services of the role:

| Role | Services started today | Listens on | Status |
| --- | --- | --- | --- |
| `server` | `mdm-api`, `mdm-device`, `mdm-broker`, plus `mdm-staging` with `MDM_STAGING=connected` | 8080 (console and `/api/v1`, owned by the supervisor), 8081 (device HTTP: install scripts, content, `/boot/v1`, WSUS), 8443 (device API over TLS with client certificates), 8883 (MQTT over TLS), optional 69/udp (TFTP) | **built** |
| `edge` | `mdm-device` | 8081, 8443 | **interim**: the planned edge is gateway + content + mirror caches at branch sites |
| `staging` | `mdm-staging` | nothing inbound | **built** |
| `witness` | supervisor (Raft vote only) | cluster port | **planned** (phase 10) |

```mermaid
flowchart TB
  subgraph Host["Container host"]
    subgraph MDMC["mdm container (ghcr.io/yplo/mydm, docker.io/yplo/mydm)"]
      SUP["mdm-supervisor (PID 1)"]
    end
    PG[("db: PostgreSQL 17")]
    CLAM["clamav (compose profile scan)"]
    VOL[("mdmdata volume<br/>content store, state")]
    UPD["deploy/mdm-host-update.sh<br/>(host side, by digest)"]
  end
  SUP --> PG
  SUP --> VOL
  SUP -.-> CLAM
  UPD -.->|"pull approved image,<br/>backup, restart, roll back"| MDMC
```

- **Images:** `mdm` (default) and `<version>-agents` with every agent package and the signed `agent-index.json` bundled for offline sites. Release versions are dates (`v26.12.2` → image `26.12.2`). Every published image is signed keyless with cosign and the server image carries an SBOM. The image will be layered (`base` → `remote` with `guacd` → `mesh` with `tailscaled` and `headscale`), each started only when its plugin is on (**planned**, phase 16).
- **Compose** (`deploy/compose.yml`): `db`, `mdm`, and `clamav` under the profile `scan` for the malware scan. Headscale, FreeRADIUS and `mdm-time` are **planned** options.
- **Server updates:** the console approves an image version; `deploy/mdm-host-update.sh` on the host pulls it by digest, backs up the database and rolls back on a failed health check. The server never updates its own container.
- **Sizing:** the console's Settings → Server sizing panel estimates memory, disk and network for the features switched on (`console/src/sizing.ts`, measured lab figures) against `/system/v1/resources` from the supervisor.
- **Scaling path:** single node (today) → active-active pool sharing one database (~10k devices per node target) → HA cluster with Raft-managed PostgreSQL failover (**planned**, phase 10). Agents will pick a home node by consistent hashing on device ID.

## 5. Server

### 5.1 Process model today

```mermaid
flowchart TB
  ADM["Admins :8080"] --> SUP
  DEVS["Devices :8081, :8443, :8883"] --> SVC
  subgraph MDM["mdm container"]
    SUP["mdm-supervisor (PID 1)<br/>starts and restarts the services,<br/>status page and /system/v1 on :8080"]
    subgraph SVC["Services (one process each)"]
      direction LR
      API["mdm-api<br/>/api/v1, console,<br/>background engines"]
      DEV["mdm-device<br/>/device/v1, content,<br/>/boot/v1, TFTP, WSUS"]
      BRK["mdm-broker<br/>MQTT push"]
      STG["mdm-staging<br/>feeds, catalogs, scans"]
    end
    LIBS["Linked into the services (interim):<br/>mdm-signer, mdm-pki, mdm-content,<br/>mdm-feeds, mdm-wsus, mdm-admx, mdm-netboot"]
  end
  DB[("PostgreSQL<br/>tables, audit chain,<br/>NOTIFY, queues")]
  CS[("Content store<br/>files by SHA-256")]

  SUP -->|"proxy with MDM_INTERNAL_KEY"| API
  SUP -.->|"starts, restarts"| SVC
  SVC -.- LIBS
  SVC -->|"staging as restricted<br/>role mdm_staging"| DB
  SVC --> CS
  DB -.->|"NOTIFY wakes broker and staging"| SVC
```

- **Front door:** the supervisor owns the console port. While `mdm-api` starts or is down it serves the status page, `/system/v1/status|events|resources` and `503 starting` for `/api/…`; once the API answers it proxies to it with a fresh per-start `MDM_INTERNAL_KEY`, so nothing else on the host can reach `mdm-api` directly.
- **Libraries instead of services (interim):** signing (`mdm-signer`), the CAs (`mdm-pki`) and the content store (`mdm-content`) run inside the calling process with keys sealed under the KEK. They become separate services with their own Unix users and sockets in the planned model (§5.2).
- **Background engines in `mdm-api`:** the app-update engine (quarantine, approval, rollout), deployments (trial, A/B, gradual stages for app versions and Windows updates), agent-update rollouts, app-control housekeeping and the nightly cleanup. They take the place of the planned `mdm-worker`.
- **Inside `mdm-device` (interim):** network boot (TFTP and `/boot/v1`, planned as `mdm-netboot`) and the WSUS endpoint (planned inside `mdm-updates`).
- **No message bus.** Changes and their audit entries are written in one transaction; services are woken with PostgreSQL `LISTEN/NOTIFY` (`mdm_push` for MQTT nudges, `mdm_feed_lookup` and the agent-package channel for staging); work queues are claimed with `FOR UPDATE SKIP LOCKED`.
- **Progress and logs:** services report start-up steps as `MDM-PROGRESS {json}` lines that the status page shows; bans are logged as `MDM-BAN` lines for fail2ban.

### 5.2 Services: today and planned

| Service | Owns | Status |
| --- | --- | --- |
| `mdm-supervisor` | Process lifecycle, health, front door and status page, resource probe for sizing; later backup/restore, upgrade and cluster (Raft) | **built** (backup, upgrade bundles and cluster planned) |
| `mdm-api` | Admin REST API, RBAC, approvals, settings registry, console files, OIDC and local accounts, background engines | **built** |
| `mdm-device` | Enrollment, sync, acks, reports, inventory, recovery, content downloads, install scripts, `/device/discovery`; interim home of network boot and the WSUS endpoint | **built** |
| `mdm-broker` | MQTT 3.1.1 push: certificate identity, per-device topic ACLs, nudges and acks | **built** (own server on the `rumqttc` codec) |
| `mdm-staging` | The only internet client: feeds, catalogs (Chocolatey, winget, apt, rpm, Alpine, F-Droid), conversion into the content store, driver lookups, agent package downloads, malware scan (ClamAV, VirusTotal) | **built** |
| `mdm-gateway` | TLS termination, client certificates, CRL checks, routing, rate limits; only path accepting expired device certificates, and only on `/device/v1/recover` | **planned** (today each service terminates its own TLS) |
| `mdm-signer` | Ed25519 signing with the policy and command keys; checks approvals in the database before signing | **interim** library (`server/crates/mdm-signer`) |
| `mdm-pki` | Root and intermediate CAs, device and server certificates, CRLs; later ACME, SCEP/EST | **interim** library |
| `mdm-content` | Files by SHA-256; app, agent and update downloads | **interim** library |
| `mdm-updates` | Windows update catalog (`wsusscn2.cab` import), approvals, the WSUS endpoint (MS-WUSP) | **interim**: catalog import in `mdm-api`, endpoint in `mdm-device` |
| `mdm-netboot` | TFTP and optional proxyDHCP for network installs | **interim** inside `mdm-device` |
| `mdm-mirror` | Partial apt/dnf mirrors re-signed with the MDM repository key | **planned** |
| `mdm-worker` | Ingest, rollout pacing, schedules, webhooks, LDAP sync, summaries | **planned** (engines live in `mdm-api` today) |
| `mdm-time`, `mdm-files` | NTP/NTS time service; file sync | **planned** (phases 8 and 12) |
| `mdm-amapi` | Google AMAPI binding; the only component that calls Google, never started on offline-only installs | **planned** (phase 13) |
| `mdm-remote`, `guacd`, Headscale | Remote assistance tunnels and the mesh; Rust replacements `mdm-guac` and `mdm-mesh` in phase 17 | **planned** (phase 16) |

Each service logs in to PostgreSQL with its own role, limited to the tables it needs; only `mdm-api` has the owner's login ([design](docs/design/database-roles-per-service.md)). Planned end state: each service also runs as its own Unix user behind Unix sockets with peer-UID checks; only `mdm-api` and `mdm-device` may ask `mdm-signer` to sign, only `mdm-pki`'s user can read CA keys. Read-only root filesystem, no added capabilities, per-service CPU and memory shares from the supervisor.

### 5.3 Shared code

One Cargo workspace (`server/`) builds every service, the agent (`agent/mdm-agent`), the user apps (`ui/`) and the tools:

| Crate | Used by | Holds |
| --- | --- | --- |
| `mdm-core` | server, agent, user apps | Wire types (`api`, `local`), canonical JSON, `envelope@1`, key manifests and `TrustStore`, policy merge, commands, unlock codes, versions and fallback, compliance engine, app control, vault, install scripts. No server-only dependencies. |
| `mdm-db` | server | sqlx migrations (expand-only), one module per area, settings registry, staging grants |
| `mdm-http` | server | Errors, paging, version and deprecation headers, the quiet-answer guard (`guard`), `serve` |
| `mdm-signer`, `mdm-pki`, `mdm-content` | server | Signing and KEK, CAs, content store (interim libraries) |
| `mdm-feeds`, `mdm-wsus`, `mdm-admx`, `mdm-apk`, `mdm-pkginfo`, `mdm-netboot` | server | Feed clients with network rules and signature checks; offline update catalog and MS-WUSP; ADMX resolution; package readers; network boot |
| `mdm-ui-core` | tray, store, credential provider | `agent_local@1` client, shared wording and translations, tray menu model, About text |
| `mdmctl`, `mdm-keytool` | admins | `mydmctl` over the public API; offline keys (`mydmctl keytool`) |

The Android agent mirrors `mdm-core`'s verification, merge and unlock code in pure Java (`android/core`); both are tested against the shared vectors in `schema/test-vectors`.

### 5.4 Data

One PostgreSQL database (61 migrations on 3 Dec 2026). Rules that shape the architecture:

- Every tenant-owned table has `tenant_id`, and every query filters by it; the tenant of a device comes from its credential, never from the request body. Row-level security on top is **built**: forced policies on every tenant table, and requests run as the role `mdm_app` with their tenant set (`mdm_db::tenant_scope`, docs/design/multi-tenancy.md).
- Published policy versions, audit rows, reports, inventory changes and events are **insert-only**. Current state is one row per device, updated by upsert.
- The audit log is a **hash chain** with a `hash_version` per row; every write goes in it with the actor from RBAC, in the same transaction as the change.
- Secrets at rest (online signing keys, CA keys, vault key, second factors, secret settings) are sealed under a rollable **KEK** (`MDM_KEK`, several `kid`s at once). Device passwords and recovery keys are sealed to the tenant's X25519 vault key on the device, so the server can't read them without the vault key.
- Bearer secrets (enrollment tokens, API tokens, sessions, device credentials) are stored only as scheme-prefixed hashes.
- Migrations are expand-then-contract; a release only adds. Staging connects as the restricted role `mdm_staging` with grants for exactly the tables it uses.
- Content lives on disk by SHA-256, never in the database. Anything that references content does so by a column named `…sha256`, which the nightly cleanup treats as "in use".

## 6. API routing and modules

Every HTTP route is declared in one service's axum router and handled by one module of that service. The route tables in this section and in each service's README are generated from the routers and `rbac.rs` by `python3 scripts/doc-tables.py --write`, and CI fails when they are out of date (`--check`).

### 6.1 Request routing

```mermaid
flowchart LR
  ADM["Console, mydmctl,<br/>scripts"] -->|":8080"| FRONT
  DEVS["Agents"] -->|":8443 TLS, :8081"| DGATE
  WUC["Windows Update client"] -->|":8081 /wsus/v1"| WSUS
  PXE["PXE firmware"] -->|"TFTP 69, :8081 /boot/v1"| BOOT
  DEVS -->|":8883 MQTT"| BRK["mdm-broker<br/>topic ACLs per device"]

  subgraph SUPV["mdm-supervisor"]
    FRONT["front: status page and /system/v1<br/>while the API is down"]
  end

  subgraph API["mdm-api"]
    SHIELD["guard: quiet 404, limits, bans"] --> AUTH["authenticate:<br/>session, API token, bootstrap token"]
    AUTH --> RBAC["rbac::required(method, path)<br/>refuses a route without a permission"]
    RBAC --> HAPI["handler module<br/>(policy, apps, vault, ...)"]
  end

  subgraph DEV["mdm-device"]
    DGATE["device_gate: quiet 404,<br/>client certificate or bearer credential"] --> HDEV["handler module<br/>(sync, content, vault, ...)"]
    WSUS["wsus: client ID must match<br/>an enrolled Windows device"]
    BOOT["boot: menu, pairing,<br/>answer files"]
  end

  FRONT -->|"proxy with MDM_INTERNAL_KEY"| SHIELD
  HAPI --> DB[("mdm-db<br/>one module per area,<br/>change + audit in one transaction")]
  HDEV --> DB
  WSUS --> DB
  BOOT --> DB
  HAPI -->|"sign at publish"| SGN["mdm-signer"]
  HDEV --> CS[("content store")]
  DB -.->|"NOTIFY mdm_push"| BRK
```

- **Order of the gates:** the guard runs before routing, so an unknown path and a known path without a credential get the same bare `404`. Authentication comes next; then `rbac::required()` names the permission for the exact route pattern, and a route missing from it is refused with `403`. Device-group scopes are checked for device and group routes. The public sign-in routes (`/api/v1/auth/*`, `/api/versions`) sit outside the gate with their own rate limits.
- **Device side:** `/device/v1/*` needs the device's client certificate (matched by exact hash) or its interim bearer credential; the tenant comes from that credential. Install scripts, agent downloads by hash, `/device/discovery`, CRLs and `/boot/v1` are public and rate-limited; `/device/v1/recover/*` accepts an expired certificate within the grace window.
- **Adding a route:** declare it in the service's router, give it a permission in `rbac.rs`, add a `mydmctl` command (`AGENTS.md` "Admin CLI"), add a public route to `PLAN.md`'s table of public routes, then run `python3 scripts/doc-tables.py --write`.

### 6.2 Module map

```mermaid
flowchart LR
  API["<b>mdm-api</b> (admin functions)<br/>Access: accounts, oidc, otp, webauthn, tokens, rbac, bans<br/>Fleet: handlers, end_users, pki, boot, compliance, security_tools<br/>Policy: policy, admx, settings, agent_settings, branding<br/>Apps: apps, app_updates, app_discovery, app_arch, play,<br/>store_requests, web_apps, web_app_icons, app_templates<br/>Updates: os_updates, update_approvals, updates, drivers,<br/>deployments, agent_updates, releases<br/>Secrets and control: vault, admin_access, app_control<br/>Housekeeping: cleanup"]
  STG["<b>mdm-staging</b><br/>feeds and catalogs, agent_source,<br/>drivers, scan"]
  CR["<b>Shared crates</b><br/>mdm-db: tables, audit, settings<br/>mdm-signer, mdm-pki, mdm-content: signing, CAs, files<br/>mdm-wsus, mdm-admx, mdm-netboot: Windows, PXE<br/>mdm-feeds, mdm-apk, mdm-pkginfo: feeds, packages<br/>mdm-core: wire types, envelope, merge"]
  DEV["<b>mdm-device</b> (device functions)<br/>Enrollment and sync: lib, sync, certs, recover, tls<br/>Delivery: content, wsus, boot<br/>Device reports: vault, admin_access, app_control,<br/>compliance, store, user_signin"]
  AG["<b>Agents</b><br/>Rust agent plugins (section 8.4)<br/>Android DpcBackend"]

  API --> CR
  STG --> CR
  DEV --> CR
  DEV -->|"signed policy, commands,<br/>content by hash"| AG
  AG -->|"reports, inventory,<br/>escrow, requests"| DEV
```

What each functional area spans, from the admin's page to the code on the device:

| Area | Admin API (`mdm-api` module) | Device side (`mdm-device` module) | Staging | Setting types → agent | Console page |
| --- | --- | --- | --- | --- | --- |
| Sign-in and admins | `/auth`, `/me`, `/users`, `/api-tokens`, `/oidc`, `/blocked-addresses` (`accounts`, `oidc`, `otp`, `webauthn`, `tokens`, `bans`, `rbac`) | — | — | — | Access, Settings |
| Enrollment | `/enrollment`, `/enrollment-tokens` (`handlers`) | `/device/v1/enroll`, `checkin`, `credential`, `/mdm/install.*`, `/mdm/agent`, `/mdm/a` (`lib`, `content`) | — | — | Enrollment |
| Devices, groups, users | `/devices`, `/device-groups`, `/end-users` (`handlers`, `end_users`) | `/device/v1/inventory` (`lib`) | — | inventory sections | Devices, Groups, Device users |
| Policies and signing | `/policies`, `/policy-templates`, `/setting-types`, `/keys`, `/key-manifests` (`policy`, `releases`) | `/device/v1/sync`, `acks`, `reports`, `key-manifests` (`sync`) | — | every type (§8.4) | Policies, Signing keys |
| Server and device settings | `/settings` (`settings`, `agent_settings`) | through the sync | — | `mdm.agent_config`, `mdm.agent_ui`, `mdm.helpdesk` | Settings |
| Administrative Templates | `/admx` (`admx`) | through the sync | — | `windows.admin_templates` | Admin Templates |
| Windows updates | `/os-updates`, `/update-approvals`, `/approval-rules`, `/deployments` (`os_updates`, `update_approvals`, `deployments`) | `/wsus/v1` (`wsus`), content | — | `windows.updates`, `windows.update_source` | — |
| Drivers | `/drivers` (`drivers`) | content | `drivers` (Update Catalog) | `windows.driver_updates` | Driver updates |
| Apps and feeds | `/apps`, `/app-feeds`, `/app-updates`, `/installed-apps`, `/content` (`apps`, `app_updates`, `app_discovery`, `app_arch`, `play`) | `/device/v1/content` (`content`) | `lib` (feeds), `scan` | `desktop.applications`, `desktop.app_upgrade`, `linux.apk_package`, `android.applications`, `android.play_app` | Apps, App updates, Package browser |
| Application templates | `/app-templates`, `/device-groups/{id}/app-templates` (`app_templates`); urgent release `/app-updates/sources/{id}/versions/{version}/urgent` (`app_updates`) | `/device/v1/content` (`content`) | `lib` (feeds), `scan` | `desktop.store_app` (a policy per template and group) | App updates |
| App store | `/store-requests` (`store_requests`) | `/device/v1/store` (`store`) | catalog cache | `desktop.store_app`, `mdm.agent_ui` | App updates |
| Web apps | `/web-apps` (`web_apps`, `web_app_icons`) | content (icon sets) | — | `desktop.web_app`, `android.web_app` | Web apps |
| App control | `/app-lists`, `/app-control` (`app_control`) | `/device/v1/app-control` (`app_control`) | — | `desktop.app_control`, `android.app_control` | App control |
| Credential vault and recovery keys | `/credential-requests`, `/recovery-keys`, `/devices/{id}/credentials` (`vault`) | `/device/v1/credentials` (`vault`) | — | `desktop.credential_rotation`, `windows.bitlocker`, `mdm.disk_encryption` | Devices (device page) |
| Temporary admin rights | `/admin-access` (`admin_access`) | `/device/v1/admin-access` (`admin_access`) | — | `desktop.temporary_admin` | Admin rights |
| Compliance and security tools | `/compliance`, `/security-tools` (`compliance`, `security_tools`) | `/device/v1/compliance` (`compliance`), inventory | — | `desktop.compliance_profile` | Compliance, Security tools |
| Sign-in on devices and kiosks | — | `/device/v1/user-signin`, `user-password` (`user_signin`) | — | `desktop.user_signin`, `android.user_signin`, `windows.kiosk`, `linux.kiosk`, `android.kiosk` | Policies |
| Network boot | `/boot`, `/devices/{id}/reinstall` (`boot`) | `/boot/v1`, TFTP (`boot`) | — | — | Network boot |
| Certificates and recovery | `/pki` (`pki`) | `/device/v1/certificate`, `/device/v1/recover`, `/pki/crl` (`certs`, `recover`) | — | — | — |
| Agent and server updates | `/agent-releases`, `/agent-source`, `/agent-updates`, `/server-update` (`releases`, `agent_updates`) | `/device/v1/agent-release` (`sync`) | `agent_source` | command `update_agent` | Updates |
| Housekeeping | `/cleanup` (`cleanup`) | — | — | — | Settings |
| Server status | — (supervisor: `/system/v1`, `front`, `status`, `resources`) | — | — | — | status page, Settings → Server sizing |

### 6.3 Route areas (generated)

Routes per service and path area. Every route with its methods, handler and permission is in the service's README: [`mdm-api`](server/services/mdm-api/README.md#routes), [`mdm-device`](server/services/mdm-device/README.md#routes), [`mdm-supervisor`](server/services/mdm-supervisor/README.md#routes). `mdm-broker` serves MQTT only (§9.3) and `mdm-staging` serves nothing.

<!-- route-areas:begin -->
| Service | Path area | Routes | Handler modules |
| --- | --- | --- | --- |
| `mdm-api` | `/api/v1/admin-access` | 4 | `admin_access` |
| `mdm-api` | `/api/v1/admx` | 6 | `admx` |
| `mdm-api` | `/api/v1/agent-releases` | 4 | `releases`, `apps` |
| `mdm-api` | `/api/v1/agent-source` | 3 | `agent_updates` |
| `mdm-api` | `/api/v1/agent-updates` | 7 | `agent_updates` |
| `mdm-api` | `/api/v1/api-tokens` | 2 | `tokens` |
| `mdm-api` | `/api/v1/app-control` | 9 | `app_control` |
| `mdm-api` | `/api/v1/app-downloads` | 4 | `app_downloads` |
| `mdm-api` | `/api/v1/app-feeds` | 6 | `app_updates`, `app_discovery`, `feed_order` |
| `mdm-api` | `/api/v1/app-lists` | 15 | `app_control`, `allowed_files`, `trace_learning` |
| `mdm-api` | `/api/v1/app-templates` | 6 | `app_templates`, `own_app_templates` |
| `mdm-api` | `/api/v1/app-updates` | 28 | `app_discovery`, `app_updates`, `app_dependencies`, `app_family` |
| `mdm-api` | `/api/v1/approval-rules` | 2 | `update_approvals` |
| `mdm-api` | `/api/v1/apps` | 25 | `apps`, `app_bulk`, `archive_apps`, `play`, `app_outcomes`, `provenance`, `app_paths`, `allowed_files`, `app_elevation`, `app_family`, `app_block`, `app_force`, `app_approve` |
| `mdm-api` | `/api/v1/audit` | 1 | `tokens` |
| `mdm-api` | `/api/v1/auth` | 10 | `oidc`, `saml`, `cli_signin`, `accounts`, `settings` |
| `mdm-api` | `/api/v1/backups` | 2 | `backups` |
| `mdm-api` | `/api/v1/blocked-addresses` | 2 | `bans` |
| `mdm-api` | `/api/v1/boot` | 20 | `boot`, `boot_folder`, `boot_import` |
| `mdm-api` | `/api/v1/break-glass` | 3 | `break_glass` |
| `mdm-api` | `/api/v1/certificates` | 1 | `cert_names` |
| `mdm-api` | `/api/v1/cleanup` | 3 | `cleanup` |
| `mdm-api` | `/api/v1/code-signing` | 6 | `codesign`, `codesign_sides` |
| `mdm-api` | `/api/v1/commands` | 1 | `dashboard` |
| `mdm-api` | `/api/v1/compliance` | 13 | `compliance`, `compliance_trend`, `baselines`, `evidence`, `compliance_actions` |
| `mdm-api` | `/api/v1/content` | 6 | `apps`, `branding`, `pass_through`, `codesign` |
| `mdm-api` | `/api/v1/credential-requests` | 3 | `vault` |
| `mdm-api` | `/api/v1/dashboard` | 1 | `dashboard` |
| `mdm-api` | `/api/v1/deployments` | 3 | `deployments` |
| `mdm-api` | `/api/v1/device-groups` | 9 | `handlers`, `pacing`, `user_sync`, `scripts`, `policy`, `effective`, `compliance_actions`, `app_templates` |
| `mdm-api` | `/api/v1/devices` | 54 | `handlers`, `end_users`, `password_resets`, `signin_factors`, `user_sync`, `reconnect`, `erase`, `replace`, `locations`, `server_access`, `ransomware`, `policy`, `effective`, `readiness`, `device_setup`, `driver_cleanup`, `helm_apps`, `container_images`, `device_names`, `vault`, `scripts`, `admin_access`, `ports`, `usb_control`, `app_control`, `provenance`, `compliance_actions`, `boot` |
| `mdm-api` | `/api/v1/directory-groups` | 1 | `directory_groups` |
| `mdm-api` | `/api/v1/drivers` | 12 | `drivers`, `driver_packages` |
| `mdm-api` | `/api/v1/edges` | 2 | `sites` |
| `mdm-api` | `/api/v1/end-users` | 11 | `end_users`, `user_groups`, `signin_factors`, `user_sync`, `sso` |
| `mdm-api` | `/api/v1/enrollment` | 3 | `handlers`, `apps` |
| `mdm-api` | `/api/v1/enrollment-tokens` | 2 | `handlers` |
| `mdm-api` | `/api/v1/feed-packages` | 1 | `app_discovery` |
| `mdm-api` | `/api/v1/firmware` | 4 | `firmware` |
| `mdm-api` | `/api/v1/games` | 2 | `games` |
| `mdm-api` | `/api/v1/identity-groups` | 1 | `user_groups` |
| `mdm-api` | `/api/v1/impersonation` | 1 | `impersonate` |
| `mdm-api` | `/api/v1/ingest` | 2 | `ingest` |
| `mdm-api` | `/api/v1/installed-apps` | 9 | `apps`, `app_icons`, `app_discovery`, `installed_match`, `app_removal` |
| `mdm-api` | `/api/v1/inventory` | 1 | `handlers` |
| `mdm-api` | `/api/v1/key-encryption` | 1 | `kek_rewrap` |
| `mdm-api` | `/api/v1/key-manifests` | 5 | `policy`, `releases` |
| `mdm-api` | `/api/v1/key-requests` | 3 | `key_approval` |
| `mdm-api` | `/api/v1/key-setup` | 1 | `key_setup` |
| `mdm-api` | `/api/v1/keys` | 5 | `policy`, `resign` |
| `mdm-api` | `/api/v1/location-sites` | 2 | `locations` |
| `mdm-api` | `/api/v1/locations` | 1 | `locations` |
| `mdm-api` | `/api/v1/me` | 11 | `accounts`, `tokens`, `roles`, `impersonate`, `cli_signin` |
| `mdm-api` | `/api/v1/nac` | 2 | `compliance_actions` |
| `mdm-api` | `/api/v1/naming-rules` | 4 | `naming` |
| `mdm-api` | `/api/v1/oidc` | 6 | `oidc`, `oidc_client_key` |
| `mdm-api` | `/api/v1/openapi.json` | 1 | `lib` |
| `mdm-api` | `/api/v1/os-updates` | 9 | `os_updates`, `os_catalog`, `os_update_files`, `catalog_policies` |
| `mdm-api` | `/api/v1/package-jobs` | 3 | `package_jobs` |
| `mdm-api` | `/api/v1/permissions` | 1 | `roles` |
| `mdm-api` | `/api/v1/pki` | 10 | `pki`, `codesign_block` |
| `mdm-api` | `/api/v1/policies` | 11 | `policy`, `unpublished`, `policy_drafts`, `all_groups`, `effective`, `stacks` |
| `mdm-api` | `/api/v1/policy-stacks` | 1 | `stacks` |
| `mdm-api` | `/api/v1/policy-templates` | 4 | `policy`, `stacks` |
| `mdm-api` | `/api/v1/ports` | 5 | `ports` |
| `mdm-api` | `/api/v1/ransomware` | 1 | `ransomware` |
| `mdm-api` | `/api/v1/readiness` | 1 | `readiness` |
| `mdm-api` | `/api/v1/recovery-keys` | 1 | `vault` |
| `mdm-api` | `/api/v1/removal-requests` | 4 | `removal_requests` |
| `mdm-api` | `/api/v1/removal-tools` | 2 | `removal_tools` |
| `mdm-api` | `/api/v1/replacements` | 5 | `replace` |
| `mdm-api` | `/api/v1/role-requests` | 3 | `role_approval` |
| `mdm-api` | `/api/v1/roles` | 3 | `roles` |
| `mdm-api` | `/api/v1/saml` | 8 | `saml` |
| `mdm-api` | `/api/v1/scripts` | 11 | `scripts` |
| `mdm-api` | `/api/v1/security-tools` | 3 | `security_tools` |
| `mdm-api` | `/api/v1/server-update` | 4 | `agent_updates` |
| `mdm-api` | `/api/v1/service-catalog` | 1 | `services` |
| `mdm-api` | `/api/v1/services` | 2 | `services` |
| `mdm-api` | `/api/v1/setting-types` | 2 | `policy`, `setting_support` |
| `mdm-api` | `/api/v1/settings` | 9 | `settings`, `agent_settings` |
| `mdm-api` | `/api/v1/setup` | 5 | `wizard`, `setup` |
| `mdm-api` | `/api/v1/signin-tokens` | 5 | `signin_tokens` |
| `mdm-api` | `/api/v1/sites` | 3 | `sites` |
| `mdm-api` | `/api/v1/sso` | 14 | `sso` |
| `mdm-api` | `/api/v1/staging-machines` | 12 | `staging_machines` |
| `mdm-api` | `/api/v1/storage` | 3 | `storage` |
| `mdm-api` | `/api/v1/store-icons` | 3 | `branding` |
| `mdm-api` | `/api/v1/store-requests` | 3 | `store_requests` |
| `mdm-api` | `/api/v1/syslog` | 3 | `syslog` |
| `mdm-api` | `/api/v1/update-approvals` | 2 | `update_approvals` |
| `mdm-api` | `/api/v1/upgrade` | 4 | `upgrade`, `company_admin` |
| `mdm-api` | `/api/v1/usb` | 5 | `usb_control` |
| `mdm-api` | `/api/v1/user-groups` | 6 | `user_groups` |
| `mdm-api` | `/api/v1/user-sync` | 3 | `user_sync`, `user_sync_apps` |
| `mdm-api` | `/api/v1/users` | 5 | `accounts`, `impersonate` |
| `mdm-api` | `/api/v1/waiting-devices` | 3 | `waiting_devices` |
| `mdm-api` | `/api/v1/web-apps` | 5 | `web_apps`, `web_app_detect` |
| `mdm-api` | `/api/versions` | 1 | `lib` |
| `mdm-api` | `/healthz` | 1 | `lib` |
| `mdm-api` | `/s/{code}` | 3 | `signin_page` |
| `mdm-device` | `/boot/v1` | 24 | `boot` |
| `mdm-device` | `/certificate/renew` | 2 | `edge`, `staging` |
| `mdm-device` | `/content/{sha256}` | 1 | `edge` |
| `mdm-device` | `/credential/rotate` | 1 | `edge` |
| `mdm-device` | `/device/discovery` | 1 | `discovery` |
| `mdm-device` | `/device/v1/acks` | 1 | `sync` |
| `mdm-device` | `/device/v1/admin-access` | 1 | `admin_access` |
| `mdm-device` | `/device/v1/agent-release` | 1 | `sync` |
| `mdm-device` | `/device/v1/app-control` | 2 | `app_control` |
| `mdm-device` | `/device/v1/app-icons` | 2 | `app_icons` |
| `mdm-device` | `/device/v1/certificate` | 1 | `certs` |
| `mdm-device` | `/device/v1/checkin` | 1 | `lib` |
| `mdm-device` | `/device/v1/compliance` | 1 | `compliance` |
| `mdm-device` | `/device/v1/content` | 1 | `content` |
| `mdm-device` | `/device/v1/credential` | 1 | `lib` |
| `mdm-device` | `/device/v1/credentials` | 3 | `vault` |
| `mdm-device` | `/device/v1/edge-reports` | 1 | `edge` |
| `mdm-device` | `/device/v1/enroll` | 3 | `lib`, `signin` |
| `mdm-device` | `/device/v1/erase` | 2 | `erase` |
| `mdm-device` | `/device/v1/factors` | 4 | `factors` |
| `mdm-device` | `/device/v1/install-plans` | 1 | `install_plans` |
| `mdm-device` | `/device/v1/inventory` | 2 | `lib` |
| `mdm-device` | `/device/v1/key-manifests` | 1 | `sync` |
| `mdm-device` | `/device/v1/locations` | 1 | `locations` |
| `mdm-device` | `/device/v1/network-certificate` | 1 | `network_certs` |
| `mdm-device` | `/device/v1/network-reports` | 1 | `network_reports` |
| `mdm-device` | `/device/v1/offline-secret` | 1 | `sync` |
| `mdm-device` | `/device/v1/password-resets` | 1 | `password_resets` |
| `mdm-device` | `/device/v1/ports` | 1 | `ports` |
| `mdm-device` | `/device/v1/ransomware` | 1 | `ransomware` |
| `mdm-device` | `/device/v1/recover` | 6 | `recover`, `erase`, `time` |
| `mdm-device` | `/device/v1/removal-request` | 1 | `removal` |
| `mdm-device` | `/device/v1/reports` | 1 | `sync` |
| `mdm-device` | `/device/v1/script-runs` | 1 | `scripts` |
| `mdm-device` | `/device/v1/signin-requests` | 2 | `signin` |
| `mdm-device` | `/device/v1/signin-tickets` | 1 | `signin` |
| `mdm-device` | `/device/v1/sso` | 5 | `sso` |
| `mdm-device` | `/device/v1/store` | 3 | `store` |
| `mdm-device` | `/device/v1/sync` | 1 | `sync` |
| `mdm-device` | `/device/v1/time` | 1 | `time` |
| `mdm-device` | `/device/v1/usb` | 1 | `usb_control` |
| `mdm-device` | `/device/v1/user-password` | 1 | `user_signin` |
| `mdm-device` | `/device/v1/user-signin` | 2 | `user_signin` |
| `mdm-device` | `/device/v1/user-sync` | 3 | `user_sync` |
| `mdm-device` | `/device/v1/work-profile` | 2 | `work_profile` |
| `mdm-device` | `/healthz` | 1 | `lib` |
| `mdm-device` | `/join` | 2 | `edge`, `staging` |
| `mdm-device` | `/keys` | 1 | `staging` |
| `mdm-device` | `/keys/{kid}` | 1 | `staging` |
| `mdm-device` | `/mdm/a` | 1 | `content` |
| `mdm-device` | `/mdm/agent` | 2 | `content` |
| `mdm-device` | `/mdm/byod` | 2 | `byod` |
| `mdm-device` | `/mdm/install.ps1` | 1 | `lib` |
| `mdm-device` | `/mdm/install.sh` | 1 | `lib` |
| `mdm-device` | `/mdm/v1` | 2 | `lib` |
| `mdm-device` | `/mdm/v2` | 2 | `lib` |
| `mdm-device` | `/pki/ca` | 1 | `recover` |
| `mdm-device` | `/pki/crl` | 1 | `recover` |
| `mdm-device` | `/pki/tsa` | 1 | `tsa` |
| `mdm-device` | `/results` | 1 | `staging` |
| `mdm-device` | `/results/uploads` | 4 | `staging` |
| `mdm-device` | `/status` | 2 | `edge`, `staging` |
| `mdm-device` | `/wanted` | 1 | `edge` |
| `mdm-device` | `/work` | 1 | `staging` |
| `mdm-device` | `/wsus/v1` | 4 | `wsus` |
| `mdm-edge` | `/device/v1/content` | 1 | `lib` |
| `mdm-edge` | `/edge/status` | 1 | `lib` |
| `mdm-edge` | `/healthz` | 1 | `lib` |
| `mdm-edge` | `/mdm/agent` | 2 | `lib` |
| `mdm-staging` | `/fetch/v1` | 1 | `pass_through` |
| `mdm-supervisor` | `/healthz` | 1 | `main` |
| `mdm-supervisor` | `/status` | 1 | `main` |
| `mdm-supervisor` | `/system/v1` | 3 | `front` |
<!-- route-areas:end -->

## 7. Enrollment

Enrollment turns an unknown device into one holding (a) a pinned trust anchor, (b) a device identity certificate whose key it generated, (c) its tenant's Ed25519 trust roots and current key manifest, and (d) a per-device offline secret.

### 7.1 Trust bootstrapping

First contact is **pinned, never trust-on-first-use**. The pin (SHA-256 of the tenant root CA) is carried by whatever started the enrollment:

| Platform | Carrier of the pin and server address |
| --- | --- |
| Android | Short admin extras in the QR code (`s` server, `t` token, `p` pin, `m` mode), or `adb` for the lab |
| Windows / Linux | The console's one-liner (`--ca-sha256`), a network boot answer file, or a Yocto provisioning file |
| Admin's browser | The console address the admin types; WebAuthn is bound to `MDM_CONSOLE_URL` |

The one-liner's bootstrap script is fetched before any trust exists, so the console writes the script's SHA-256 into the command and the script carries the SHA-256 of every agent package it can install (a new release changes the script hash, so old copied commands fail). Enrollment tokens are passed only as script arguments and sent only over the pinned TLS, never in a URL. Android's QR download of the agent APK (`/mdm/a/<12 hex>`) happens before any trust exists, so it relies on the APK signing-certificate checksum in the QR.

### 7.2 Flows

| Flow | Used for | Authenticates with | Status |
| --- | --- | --- | --- |
| Token | Kiosks, shared and unattended devices, servers | Enrollment token: hashed, expiring, use-limited, scoped to one device group | **built** |
| One-liner (Windows / Linux) | Any desktop or server | Hash-checked PowerShell or POSIX `sh` script that picks the right MSI / .deb / .rpm / static package for the OS and processor, then runs the token flow | **built** |
| QR provisioning (Android) | Fully managed devices | Token in the admin extras | **built** |
| Network boot | Machines with no OS | Single-use token bound to the install session's hardware and group (§7.4) | **built** |
| Yocto image | Embedded Linux | Provisioning file read at first boot by `mydm-provision` | **built** |
| OIDC + PKCE, device code, BYOD portal | User-driven enrollment | ID token, groups claim mapped to device groups | **planned** |
| Re-enrollment | Device past the expired-certificate grace window | Admin re-enrollment code plus proof of the old private key | **planned** |

```mermaid
sequenceDiagram
  autonumber
  participant D as Device agent
  participant V as mdm-device
  participant P as CA (mdm-pki library)
  participant DB as PostgreSQL

  D->>D: Generate key pair and CSR
  Note over D: Android Keystore, or a desktop key file<br/>readable by the service only (TPM planned)
  D->>V: POST /device/v1/enroll with token, CSR, inventory (TLS pinned to the root hash)
  V->>DB: Check token hash, expiry, uses and group
  V->>P: Issue device certificate with the server-assigned device ID
  V->>DB: Create device, offline secret, interim bearer credential, audit row
  V-->>D: Certificate chain, trust roots, key manifest, offline secret, credential
  D->>D: Verify chain against the pinned hash, store state
  D->>V: First sync over TLS with the client certificate
  V-->>D: Signed group manifests and policy versions
```

Key properties:

- The device ID in the certificate is the server's, never the CSR subject's. Certificates are accepted for login only by exact SHA-256 against `issued_certs` (live, not revoked), so revocation is immediate.
- The bearer device credential returned at enrollment is an **interim** fallback beside the client certificate; it rotates through `POST /device/v1/credential/rotate`. Mandatory mTLS through `mdm-gateway` replaces it.
- The offline secret is delivered over the pinned channel (never in a QR) and kept by the agent for offline unlock and unenroll codes.
- Agents report capabilities in the `mdm` inventory section; the server offers features (for example unenroll keeping the hardening) only to agents that list them.
- The same hardware (platform plus a meaningful serial) enrolling again retires the old device record.
- Replacing a device with new hardware works the same way (owner, 9 Dec 2026; contract §43, `docs/design/replace-device.md`): the new hardware gets its own record, which inherits the old one's group, user, mode and settings, and the old record is retired and linked to it. Before 9 Dec 2026 the design said the record stayed the same.

**Device record lifecycle.** A device record (`devices.status`) is created `active` by enrollment and
only ever moves on to `retired`; enrolling again always makes a new record (`mdm-device/src/lib.rs`
`enroll` and `retire`, `sync.rs` `retire_if_final`). The schema also allows `pending` and `lost`, but
nothing sets them today: lost mode is a command, not a record status.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> active: enroll with a valid token
  active --> active: sync, reports, credential and certificate renewal
  active --> retired: unenroll or wipe acknowledged as done
  active --> retired: offline unenroll reported by the device
  active --> retired: same platform and serial enrolls again
  active --> retired: network reinstall of this device enrolls
  retired --> [*]: certificates revoked, sign-in refused
```

### 7.3 Certificate lifecycle

- Device certificates: renewed over mTLS at 70 % of their life, revoked when a device is retired, unenrolled or wiped. CRLs are published per issuing CA (`/pki/crl/{ca_id}`).
- **Recovery path** (`/device/v1/recover/*`, **built**): an expired certificate from a current or retired CA, not revoked, device not retired, within a 180-day grace window, can only renew, report, and collect pending unenroll and wipe commands. Both agents use it.
- **Clock sanity:** agents reject an impossible clock (before last-known-good or build date); signed server timestamps are **planned**.
- **CA rotation** (**built**, [design](docs/design/root-ca-rotation.md), contract §50): the next root is made offline and cross-signed by the one in use; devices get it in the signed list `server_trust@1` (policy key) before it is switched to, and the server sends the cross-signed certificate, so a device that was away gets in with the old root. The same list names revoked CA certificates, which agents refuse in any server chain (§50.6), so a leaked server TLS intermediate stops working without a new root.

A device certificate and the intermediate CA that issues it (`cert_authorities.status`,
`mdm-db/src/pki.rs`; agent side `mdm-agent/src/cert.rs`, server side `mdm-device/src/recover.rs`):

```mermaid
stateDiagram-v2
  direction LR
  state "Device certificate" as DC {
    [*] --> valid: issued at enrollment from the device's CSR
    valid --> valid: renewed at 70 % of its life
    valid --> revoked: device retired
    valid --> expired: not renewed in time
    expired --> valid: renewed through /device/v1/recover/renew
    expired --> [*]: past the 180-day grace window, enroll again
    revoked --> [*]
  }
  state "Intermediate CA" as CA {
    [*] --> pending: created, key wrapped under the KEK, CSR out
    pending --> active: certificate signed by the offline root uploaded
    active --> retired: next intermediate of the same role activated
    retired --> [*]: issued certificates stay valid until they expire
  }
```

### 7.4 Network boot installs and recovery

A machine with no OS enrolls through a PXE install (`PLAN.md` "Network boot installs and recovery", `docs/NETBOOT.md`). Firmware gets a netboot.xyz loader over TFTP (the site's DHCP points at the MDM; MyDM runs no DHCP), the loader reads the generated `menu.ipxe` and chains to `/boot/v1/menu.ipxe` with the machine's SMBIOS facts and processor architecture. The server decides: an armed reinstall or registered hardware installs; a known device boots its disk; unknown hardware pairs with an admin in the console or types an enrollment code. The answer file (Ubuntu autoinstall, kickstart, or `unattend.xml` with `mdm-agent pe-install` in WinPE) carries no password and a single-use token bound to the session's hardware and group; the first boot enrolls through the token flow over pinned TLS. Boot traffic is unauthenticated, so no disk is wiped without an admin decision, session URLs are short-lived and address-bound, and a profile whose image doesn't fit the machine's architecture is refused.

## 8. Device agents

### 8.1 Common agent contract

All agents implement the same contract: the `/device/v1` wire types (`mdm_core::api`), the MQTT topic list, the signed formats in `docs/contracts/v1.md` and the setting JSON Schemas.

```mermaid
flowchart TB
  T["Transport: MQTT nudge (fast path) or HTTPS poll (fallback, same TLS)<br/>versions picked from /device/discovery"]
  V["Verify: Ed25519 signature, kid in the key manifest with the right role,<br/>version not older than held, not expired"]
  M["Merge the group policies by priority (shared deterministic code)<br/>result: merged-policy hash"]
  R["Route each setting by type and major to its plugin<br/>unknown type or major: report unsupported"]
  A["Plugin apply, check, undo (drift loop on a timer)"]
  S[("Local state: last good policy, cursor,<br/>queued reports, content cache, undo records")]
  P["Report: per-setting states, inventory changes, acks, compliance results"]
  T --> V --> M --> R --> A --> P
  A <--> S
  V --> S
```

- **Unsupported or disallowed settings** are reported `unsupported`, never failed, so one policy serves a mixed fleet and older agents stay compliant (P12). On publish the server fills a setting's `platforms` from its schema, so devices drop other platforms' settings in the merge.
- **Undo:** every plugin records what it changed; a setting a later policy drops is put back. Unenroll removes everything except, on request, the hardening listed in `KEEP_ON_UNENROLL` (contract §21).
- **Drift loop:** every setting is re-checked on a timer and re-applied; enforcement continues with the server unreachable.
- **Self-update** (contract §14): desktop releases are `agent_release@1` envelopes signed offline with a release key, with OS limits per package, offered per rollout rules and rolled back by a watchdog if the new agent doesn't sync. Android updates are APKs from the content store.
- **Content:** settings name packages and images by SHA-256; the agent fetches `/device/v1/content/{sha256}`, checks the hash and never installs a package built for another processor (`mdm.architectures`, `mdm.abis`).

### 8.2 Windows and Linux agent (Rust)

| Layer | Windows | Linux |
| --- | --- | --- |
| Service | Windows service `MyDMAgent` (SYSTEM), `C:\Program Files\MyDM`, state in `%ProgramData%\MyDM` | systemd unit `mydm-agent.service` (root) or SysV on Yocto, state in `/var/lib/mydm` |
| Core | tokio, rustls (TLS with client certificate, pinned root), own MQTT client, Ed25519 verification, `mdm-core` merge; state in one JSON file written atomically | same |
| Appliers | Registry and `Registry.pol` writer, Group Policy and ADMX values, security policy, firewall, Windows Update through its own API with an offline catalog, `pnputil` drivers, MSI/EXE/MSIX, Assigned Access, BitLocker through WMI, App Control for Business and AppLocker | files, sysctl, systemd, nftables, NetworkManager, PAM and sudoers, apt/dnf/zypper/apk/opkg, LUKS2 reporting, fanotify app control, Plymouth |
| Key storage | Key file readable by the service only (**interim**; TPM planned) | same |
| Other OS hooks | Credential provider DLL `mydm-credprov.dll`: the **Ask IT** tile in the administrator prompt and a sign-in tile (§10.2) | `pam_mydm.so` for MyDM-account sign-in on login screens |
| User apps | Tray (Win32 notification icon), WinUI 3 App Store (C++/WinRT, Windows 10 1809+), web store from the tray elsewhere | Tray (StatusNotifierItem), web store from the tray; GTK4 / Qt 6 portals **planned** |
| Packaging | MSI (x64, x86, arm64) | `.deb`, `.rpm` (headless `mydm-agent` + desktop add-on `mydm-agent-desktop`), static binaries, Yocto layer `meta-mydm`; x86_64, aarch64, i686 |

Plugins are modules compiled into the one signed binary behind a shared `Plugin` trait, with a `Sys` trait between them and the OS so every plugin is tested against a fake. Device-visible names are `mydm-…`; internal names keep `mdm` (`agent/README.md` "Names on devices").

**Privilege split** (contract §19): the service holds every privilege and secret. The user's apps run as the signed-in user with no rights and talk to it only over the local socket `agent_local@1` (`/run/mdm/agent.sock`, `\\.\pipe\MyDM.Agent`). The service builds every answer field by field (never a key, password or secret) and accepts only actions with their own checks: sync now, install an app the verified policy offers, request an unapproved app, request admin rights, set the startup PIN. Clients check that the other end really is the service before trusting it. The web store is served by the tray on loopback with a one-time launch token, cookie, `Host` and `X-MyDM-Store` checks.

### 8.3 Android agent (Java)

One app (Java, no Kotlin; Material Design 3), because only an app can become device or profile owner. `android/core` holds the pure-Java verification, merge, unlock and sync engine; `android/app` holds the Android parts.

| Mode | Agent role | Enrolled by | Status |
| --- | --- | --- | --- |
| Fully managed | Device owner | QR on a factory-reset device, or `adb` (lab) | **built** |
| BYOD work profile | Profile owner | Company portal + OIDC | **planned** |
| Company-owned work profile | Profile owner, org-owned (Android 11+) | QR | **planned** |

- **Transport:** MQTT in a foreground service (`PushService`, `systemExempted`); a scheduled sync job (`SyncJobService`) polls and carries out queued enrollment with backoff.
- **Keys:** device identity key in Android Keystore; the device certificate is presented for mTLS.
- **What it does:** passcode, screen lock, restrictions, system updates, Wi-Fi, CA certificates, silent installs from the content store and Google Play package names, app control (suspend, hide, uninstall), branding, kiosk (lock task with `KioskActivity`), MyDM-account sign-in, lock/reboot/message/wipe commands, status screen, app store, offline unlock screen.
- **Offline unlock:** HMAC-SHA256(offline secret, action ‖ device ID ‖ challenge) truncated to 8 digits, single-use, short-lived challenge, exponential lockout, audited at the next sync. The passcode reset token is escrowed in the credential vault for the `reset_passcode` action.

#### Two backends: offline own-DPC and Google AMAPI

```mermaid
flowchart LR
  SET["Verified, merged settings"] --> PB{"PolicyBackend"}
  PB -->|"offline flavour, default,<br/>no Google libraries"| DPC["DpcBackend"]
  PB -.->|"gms flavour (planned)"| AMB["AmapiBackend"]
  DPC --> DPM["DevicePolicyManager<br/>(MyDM app is device owner)"]
  AMB -.-> ADP["Android Device Policy<br/>(MyDM app as extension app)"]
```

| | Offline mode (default, **built**) | AMAPI mode (**planned**, phase 13) |
| --- | --- | --- |
| Device owner | MyDM app | Android Device Policy |
| Policy path | Signed MDM policy from the MDM | Signed merged MDM policy → `mdm-amapi` → AMAPI `Policy` → Google → device |
| Works offline | Yes | Keeps the last policy; changes need Google |
| MDM-only features | All | Through the extension app; no offline unlock codes |

Settings code talks only to `PolicyBackend`; CI checks that the offline APK contains no Google library. Android setting schemas use AMAPI `Policy` field names where they overlap and declare the AMAPI field each maps to (`x-amapi`).

### 8.4 Setting types and plugins

Settings are typed `namespace.name@major` (`android.`, `windows.`, `linux.`, `desktop.` for Windows and Linux, `mdm.` for the agent itself); a new type or major is a new schema file. The families and the contract sections that fix their device behaviour:

| Family | Examples | Contract |
| --- | --- | --- |
| Baseline configuration | password, screen lock, firewall, CA certificates, time, network, sysctl, registry, group policy | §9 (Android); schemas for the rest |
| Agent behaviour | `mdm.agent_config@1` (intervals, push port), `mdm.agent_ui@1` (tray, store, helpdesk) | §9, §19, §25 |
| Windows management | Administrative Templates, security policy, updates with deferral, update source (WSUS), drivers, kiosk, pinned and removed apps | §16, §17, §23 |
| Apps | desktop applications, app store entries, upgrades, Alpine packages, Android applications, Google Play apps, web apps | §25, §28 |
| Secrets and access | credential rotation, BitLocker recovery keys, disk encryption and startup PIN, temporary admin rights, user sign-in | §13, §15, §18, §22, §23 |
| Control and compliance | app control (allow and block lists), compliance profiles | §20, §24 |
| Look | branding images (wallpaper, lock screen, logos, boot logo) | — |

`README.md` "Setting types by platform" lists every type and where it works.

#### Plugin map (generated)

Every setting type (one schema in `schema/settings/`), the agent code that applies it and the `mdm-api` modules that handle it beyond schema validation (fields filled at publish, rollout, managed policies). Rust plugins are listed in `plugins::all()` and implement `Plugin` (`name`, `majors`, `platforms`, `apply`, `remove`); Android settings go through `DpcBackend`. "No agent yet" means devices report the type `unsupported`.

<!-- plugins:begin -->
| Setting type | Platforms | Applied by | Server side (`mdm-api`) |
| --- | --- | --- | --- |
| `android.app_control@1` | Android | Android `DpcBackend`, `Labels` | `app_control` |
| `android.applications@1` | Android | Android `DpcBackend`, `InstallSource`, `StoreHistory`, `Labels`, `StoreActivity` | `app_arch`, `app_details`, `app_discovery`, `app_force`, `app_removal`, `app_updates`, `store_requests`, `training` |
| `android.branding@1` | Android | Android `DpcBackend`, `Labels` | `policy`, `setup` |
| `android.ca_certificate@1` | Android | Android `DpcBackend`, `Labels` | `cert_names`, `cert_trust`, `default_policies` |
| `android.compliance_profile@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `android.kiosk@1` | Android | Android `DpcBackend`, `PromptGate`, `Labels`, `SigninActivity` | schema validation only |
| `android.kiosk_home@1` | Android | Android `DpcBackend`, `Labels` | `policy` |
| `android.password@1` | Android | Android `DpcBackend`, `Labels` | `setup` |
| `android.play_app@1` | Android | Android `DpcBackend`, `InstallSource`, `StoreHistory`, `Labels`, `StoreActivity` | `app_discovery`, `app_removal`, `play` |
| `android.restrictions@1` | Android | Android `DpcBackend`, `Labels` | `setup` |
| `android.screen_lock@1` | Android | Android `DpcBackend`, `Labels` | `setup` |
| `android.system_update@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `android.time@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `android.usb@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `android.user_signin@1` | Android | Android `DpcBackend`, `Labels`, `SigninActivity`, `StatusActivity` | schema validation only |
| `android.user_sync@1` | Android | Android `DpcBackend`, `Labels`, `SyncActivity` | schema validation only |
| `android.web_app@1` | Android | Android `DpcBackend`, `Labels`, `StoreActivity`, `WebAppActivity` | `web_apps` |
| `android.wifi@1` | Android | Android `DpcBackend`, `Labels` | `policy` |
| `android.work_profile@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `desktop.app_control@1` | Windows, Linux | Rust agent `app_control/mod.rs` (`AppControl`) | `app_control` |
| `desktop.app_upgrade@1` | Windows, Linux | Rust agent `plugins/applications.rs` (`AppUpgrade`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `store_requests`, `user_copies` |
| `desktop.applications@1` | Windows, Linux | Rust agent `plugins/applications.rs` (`Applications`) | `app_arch`, `app_details`, `app_discovery`, `app_elevation`, `app_removal`, `app_updates`, `apps`, `store_requests`, `training`, `user_copies` |
| `desktop.branding@1` | Windows, Linux | Rust agent `plugins/branding.rs` (`Branding`) | `policy`, `setup` |
| `desktop.ca_certificates@1` | Windows, Linux, Freebsd | Rust agent `plugins/ca_certificates.rs` (`CaCertificates`) | `cert_names`, `cert_trust`, `default_policies` |
| `desktop.compliance_profile@1` | Windows, Linux, Freebsd | Rust agent `compliance_profile.rs` (`ComplianceProfile`) | schema validation only |
| `desktop.credential_rotation@1` | Windows, Linux, Freebsd | Rust agent `credentials.rs` (`CredentialRotation`) | `company_admin`, `setup` |
| `desktop.device_sso@1` | Windows, Linux | Rust agent `plugins/device_sso.rs` (`DeviceSso`) | schema validation only |
| `desktop.driver_package@1` | Linux, Freebsd | Rust agent `plugins/driver_packages.rs` (`DriverPackages`) | `driver_packages`, `drivers` |
| `desktop.firewall@1` | Windows, Linux | Rust agent `plugins/firewall.rs` (`Firewall`) | `setup` |
| `desktop.hosts_entries@1` | Windows, Linux | Rust agent `plugins/hosts_entries.rs` (`HostsEntries`) | schema validation only |
| `desktop.network@1` | Windows, Linux | Rust agent `plugins/network.rs` (`Network`) | schema validation only |
| `desktop.password@1` | Windows, Linux, Freebsd | Rust agent `plugins/password.rs` (`Password`) | `setup` |
| `desktop.port_exceptions@1` | Windows, Linux | Rust agent `plugins/port_exceptions.rs` (`PortExceptions`) | `policy`, `ports` |
| `desktop.ransomware_protection@1` | Windows, Linux | Rust agent `ransomware/mod.rs` (`RansomwareProtection`) | schema validation only |
| `desktop.runtime@1` | Windows, Linux | Rust agent `plugins/runtimes.rs` (`Runtimes`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `training` |
| `desktop.screen_lock@1` | Windows, Linux | Rust agent `plugins/screen_lock.rs` (`ScreenLock`) | `setup` |
| `desktop.serial_console@1` | Windows, Linux | Rust agent `plugins/serial_console.rs` (`SerialConsolePlugin`) | schema validation only |
| `desktop.signin_factor@1` | Windows, Linux, Freebsd | Rust agent `plugins/signin_factor.rs` (`SigninFactor`) | schema validation only |
| `desktop.startup_install@1` | Windows, Linux | Rust agent `store_restart.rs` (`StoreRestartPlugin`) | schema validation only |
| `desktop.store_app@1` | Windows, Linux | Rust agent `plugins/applications.rs` (`StoreApps`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `own_app_templates`, `store_requests` |
| `desktop.temporary_admin@1` | Windows, Linux | Rust agent `admin_access.rs` (`TemporaryAdmin`) | `setup` |
| `desktop.time@1` | Windows, Linux, Freebsd | Rust agent `plugins/time.rs` (`Time`) | schema validation only |
| `desktop.usb_control@1` | Windows, Linux | Rust agent `usb_control/mod.rs` (`UsbControl`) | `policy`, `usb_control` |
| `desktop.user_signin@1` | Windows, Linux | Rust agent `plugins/user_signin.rs` (`UserSignin`) | `company_admin` |
| `desktop.user_sync@1` | Windows, Linux | no agent yet | `user_sync_apps` |
| `desktop.web_app@1` | Windows, Linux | Rust agent `plugins/web_apps.rs` (`WebApps`) | `web_apps` |
| `freebsd.pf@1` | Freebsd | Rust agent `plugins/freebsd.rs` (`Pf`) | schema validation only |
| `freebsd.pkg_package@1` | Freebsd | Rust agent `plugins/applications.rs` (`PkgPackages`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `store_requests`, `training` |
| `freebsd.rc_conf@1` | Freebsd | Rust agent `plugins/freebsd.rs` (`RcConf`) | schema validation only |
| `freebsd.sysctl@1` | Freebsd | Rust agent `plugins/freebsd.rs` (`Sysctl`) | schema validation only |
| `freebsd.updates@1` | Freebsd | Rust agent `plugins/freebsd.rs` (`Updates`) | schema validation only |
| `linux.apk_package@1` | Linux | Rust agent `plugins/applications.rs` (`ApkPackages`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `store_requests`, `training` |
| `linux.container_update@1` | Linux | Rust agent `plugins/container_update.rs` (`ContainerUpdate`) | `app_updates`, `container_images` |
| `linux.directory_signin@1` | Linux | Rust agent `plugins/directory_signin.rs` (`DirectorySignin`) | schema validation only |
| `linux.firmware_updates@1` | Linux | Rust agent `plugins/firmware_updates.rs` (`FirmwareUpdates`) | `drivers` |
| `linux.helm_release@1` | Linux | Rust agent `plugins/helm_release.rs` (`HelmRelease`) | `app_updates`, `helm_apps` |
| `linux.k3s@1` | Linux | Rust agent `plugins/k3s.rs` (`K3s`) | `policy` |
| `linux.k3s_app@1` | Linux | Rust agent `plugins/k3s.rs` (`K3sApp`) | schema validation only |
| `linux.kiosk@1` | Linux | Rust agent `plugins/kiosk.rs` (`LinuxKiosk`) | schema validation only |
| `linux.sysctl@1` | Linux | Rust agent `plugins/sysctl.rs` (`Sysctl`) | schema validation only |
| `linux.systemd_unit@1` | Linux | Rust agent `plugins/systemd_units.rs` (`SystemdUnits`) | `policy` |
| `linux.vm_guest_tools@1` | Linux | Rust agent `plugins/vm_tools.rs` (`VmGuestTools`) | `device_setup` |
| `mdm.agent_config@1` | Windows, Linux, Android, Freebsd | Rust agent `plugins/agent_config.rs` (`AgentConfig`); Android `DpcBackend`, `Labels` | `agent_settings` |
| `mdm.agent_protection@1` | Windows | Rust agent `protection.rs` (`AgentProtectionPlugin`) | `default_policies`, `policy` |
| `mdm.agent_storage@1` | Windows, Linux, Freebsd, Android | Rust agent `plugins/agent_config.rs` (`AgentStorage`); Android `DpcBackend`, `StorageJob`, `Labels` | schema validation only |
| `mdm.agent_ui@1` | Android, Windows, Linux, Freebsd | Rust agent `plugins/agent_config.rs` (`AgentUi`); Android `DpcBackend`, `Labels`, `StatusActivity`, `StoreLauncher` | `default_policies`, `policy` |
| `mdm.contact_loss@1` | Windows, Linux, Freebsd, Android | Rust agent `contact_loss.rs` (`ContactLoss`); Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.content_sources@1` | Android, Windows, Linux, Freebsd | Rust agent `plugins/agent_config.rs` (`ContentSources`); Android `DpcBackend`, `Labels` | `sites` |
| `mdm.device_naming@1` | Windows, Linux, Freebsd, Android | Rust agent `plugins/agent_config.rs` (`DeviceNaming`); Android `DpcBackend`, `Labels` | `default_policies`, `naming` |
| `mdm.device_setup@1` | Linux | Rust agent `device_setup.rs` (`DeviceSetupPlugin`) | schema validation only |
| `mdm.disk_encryption@1` | Windows, Linux, Android | Rust agent `disk_encryption.rs` (`DiskEncryption`); Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.download_rules@1` | Android | Android `DpcBackend`, `Labels` | `app_force` |
| `mdm.helpdesk@1` | Android, Windows, Linux, Freebsd | Rust agent `plugins/agent_config.rs` (`Helpdesk`); Android `ContactLossGuard`, `DpcBackend`, `Labels`, `StatusActivity` | `setup` |
| `mdm.install_plan@1` | Windows, Linux, Freebsd, Android | Rust agent `install_plan.rs` (`Setting`); Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.install_prompts@1` | Android, Windows, Linux | Rust agent `install_prompts.rs` (`InstallPromptsPlugin`); Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.kiosk_unlock@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.location@1` | Android | Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.network_recovery@1` | Windows, Linux, Freebsd, Android | Rust agent `plugins/server_access.rs` (`NetworkRecoveryPlugin`); Android `DpcBackend`, `Labels` | `default_policies` |
| `mdm.offline_codes@1` | Windows, Linux, Android | Rust agent `kiosk_unlock.rs` (`OfflineCodes`); Android `DpcBackend`, `Labels` | `setup` |
| `mdm.removal_request@1` | Windows, Linux, Freebsd, Android | Rust agent `plugins/agent_config.rs` (`RemovalRequests`); Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.script@1` | Windows, Linux, Freebsd | Rust agent `scripts.rs` (`ScriptPlugin`) | `scripts` |
| `mdm.server_access@1` | Windows, Linux, Freebsd, Android | Rust agent `plugins/server_access.rs` (`ServerAccessPlugin`); Android `DpcBackend`, `Labels` | `server_access` |
| `mdm.signed_time@1` | Windows, Linux, Freebsd, Android | Rust agent `clock.rs` (`SignedTime`); Android `DpcBackend`, `Labels` | schema validation only |
| `mdm.update_schedule@1` | Windows, Linux, Freebsd, Android | Rust agent `schedule.rs` (`UpdateSchedulePlugin`); Android `DpcBackend`, `Labels` | `setup` |
| `windows.admin_templates@1` | Windows | Rust agent `plugins/admin_templates.rs` (`AdminTemplates`) | `admx` |
| `windows.app_elevation@1` | Windows | Rust agent `app_elevation.rs` (`AppElevation`) | `app_elevation` |
| `windows.archive_app@1` | Windows | Rust agent `plugins/archive_apps.rs` (`ArchiveApps`) | `app_arch`, `app_details`, `app_discovery`, `app_elevation`, `app_removal`, `app_updates`, `policy`, `store_requests`, `training` |
| `windows.bitlocker@1` | Windows | Rust agent `bitlocker.rs` (`BitLocker`) | schema validation only |
| `windows.code_signing_trust@1` | Windows | Rust agent `plugins/ca_certificates.rs` (`CodeSigningTrust`) | `agent_settings`, `codesign` |
| `windows.driver_cleanup@1` | Windows | Rust agent `driver_store.rs` (`DriverCleanup`) | schema validation only |
| `windows.driver_updates@1` | Windows | Rust agent `plugins/driver_updates.rs` (`DriverUpdates`) | `drivers` |
| `windows.group_policy@1` | Windows | Rust agent `plugins/group_policy.rs` (`GroupPolicy`) | schema validation only |
| `windows.kiosk@1` | Windows | Rust agent `plugins/kiosk.rs` (`WindowsKiosk`) | schema validation only |
| `windows.mapped_drives@1` | Windows | Rust agent `plugins/mapped_drives.rs` (`MappedDrives`) | schema validation only |
| `windows.msix_app@1` | Windows | Rust agent `plugins/msix_apps.rs` (`MsixApps`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `apps`, `policy`, `store_requests`, `training` |
| `windows.pinned_apps@1` | Windows | Rust agent `plugins/pinned_apps.rs` (`PinnedApps`) | schema validation only |
| `windows.registry@1` | Windows | Rust agent `plugins/registry.rs` (`Registry`) | schema validation only |
| `windows.remove_apps@1` | Windows | Rust agent `plugins/remove_apps.rs` (`RemoveApps`) | `app_removal`, `removal_tools` |
| `windows.security_policy@1` | Windows | Rust agent `plugins/security_policy.rs` (`SecurityPolicy`) | schema validation only |
| `windows.service@1` | Windows | Rust agent `plugins/services.rs` (`Services`) | `policy` |
| `windows.shortcuts@1` | Windows | Rust agent `plugins/shortcuts.rs` (`Shortcuts`) | schema validation only |
| `windows.untrusted_certificates@1` | Windows | Rust agent `plugins/ca_certificates.rs` (`UntrustedCertificates`) | `agent_settings`, `codesign_block` |
| `windows.update_source@1` | Windows | Rust agent `plugins/update_source.rs` (`UpdateSource`) | `agent_settings`, `windows_update` |
| `windows.updates@1` | Windows | Rust agent `plugins/windows_updates.rs` (`WindowsUpdates`) | `catalog_policies`, `updates` |
| `windows.vm_guest_app@1` | Windows | Rust agent `plugins/applications.rs` (`VmGuestApp`) | `app_arch`, `app_details`, `app_discovery`, `app_removal`, `app_updates`, `store_requests` |
<!-- plugins:end -->

## 9. Policy, content and command delivery

### 9.1 Policy pipeline

```mermaid
sequenceDiagram
  autonumber
  participant A as Admin (console, mydmctl)
  participant API as mdm-api
  participant DB as PostgreSQL
  participant B as mdm-broker
  participant D as Agent
  participant V as mdm-device

  A->>API: Publish a policy version (schema-validated)
  API->>API: Fill server fields (platforms, ADMX values, icons, architectures)
  API->>API: Sign the version and the group manifests with the policy key
  API->>DB: Insert immutable version, assignment, audit row, NOTIFY mdm_push
  DB-->>B: NOTIFY
  B-->>D: Nudge on mdm/v1/{tenant}/grp/{group}/notify
  D->>V: GET /device/v1/sync (ETag)
  V-->>D: Signed group manifests, policy versions, pending commands
  D->>D: Verify, refuse downgrade, merge by priority
  opt Planned: per-device approval of the plan
    D->>V: POST plan (merged hash, items to install)
    V-->>D: Short-lived approval signed with the command key
  end
  D->>V: GET /device/v1/content/{sha256} for referenced packages
  D->>D: Apply through plugins, check, record undo
  D->>V: Report per-setting states, inventory, acks
```

- **Versions are immutable.** Edits create the next version; rollback is a new signed assignment of an older version.
- **Effective policy** = the device's group policies merged deterministically by priority, by code shared between server and agents. Managed policies the server writes itself (`Settings: <group>` for per-group agent settings, `Drivers: <group>`) are ordinary signed policies at priority 0.
- **Signing granularity:** once per group version, not per device. Server-side verification of each device's merged hash and the per-device approval are **planned**.
- **Rollouts:** app versions, Windows updates and agent releases go through trial groups, A/B tests and gradual stages with an automatic halt (`mdm-api/src/deployments.rs`, `agent_updates.rs`).

Rollout phases, shared by agent releases (`agent_release_rollouts`), approved app versions and
Windows updates (`deployment_rollouts`), moved by `mdm_core::updates::next_phase` every 5 minutes.
Which phases a rollout passes through depends on its settings (trial group, A/B share, Promote by
hand); a halt is checked first in every phase:

```mermaid
stateDiagram-v2
  [*] --> waiting: released or approved
  waiting --> trial: delay over, trial group set
  waiting --> ab_test: delay over, no trial, A/B share set
  waiting --> awaiting_promotion: delay over, Promote by hand
  waiting --> gradual: delay over, nothing else set
  trial --> ab_test: trial hours over, enough trial devices updated, A/B set
  trial --> awaiting_promotion: same, no A/B, Promote by hand
  trial --> gradual: same, otherwise
  ab_test --> awaiting_promotion: A/B hours over, Promote by hand
  ab_test --> gradual: A/B hours over
  awaiting_promotion --> gradual: an admin promotes it
  gradual --> complete: stages reach 100 %
  waiting --> halted: too many failures (or an admin, agent releases only)
  trial --> halted
  ab_test --> halted
  awaiting_promotion --> halted
  gradual --> halted
  halted --> waiting: an admin resumes it (agent releases)
  complete --> [*]
```

### 9.2 Apps and updates from staging

```mermaid
flowchart TB
  F["Feed or catalog<br/>(Chocolatey, winget, apt, rpm,<br/>Alpine, F-Droid, MS Update Catalog)"] -->|"staging only:<br/>HTTPS, signatures checked"| C["Convert: installer to disk,<br/>content store by SHA-256"]
  C --> SC{"Malware scan<br/>(ClamAV, VirusTotal)<br/>if turned on"}
  SC -->|"clean, or warn"| Q["Quarantine<br/>publish date + watch time,<br/>withdrawn if the feed pulls it"]
  SC -->|"infected and block"| X["Rejected"]
  Q --> AP{"Approval per app<br/>manual or automatic"}
  AP --> RO["Rollout per group<br/>delay, stages, pins, halt"]
  RO --> PV["New signed policy version:<br/>package fields of the app setting rewritten"]
  PV --> DEV["Agents install by hash"]
```

- Only `mdm-staging` talks to feeds, through `mdm-feeds`, which enforces the network rules (HTTPS only, credentials only to the configured host, public addresses only for feed-supplied links) and each source's own signatures (apt `InRelease`, rpm `repomd.xml` and package headers, Alpine indexes and packages, F-Droid's signed `entry.jar`, Authenticode for drivers against pinned Microsoft roots).
- Rollout only rewrites the package fields of existing app settings in a new signed version, so older agents need nothing new; the engine never downgrades on its own.
- **Pass-through downloads** (serve an online download through the MDM instead of storing it; on by itself below 50 GB free) are **planned**, awaiting approval (`PLAN.md` "Pass-through downloads").
- **Agent packages:** the publisher's signed `agent_index@1` (keys pinned in `agent_source.keys`) decides which packages a server downloads; devices still trust only the tenant's offline-signed `agent_release@1`.

### 9.3 Commands

Commands (lock, wipe, sync, reboot, message, unenroll, grant or revoke admin rights, compliance check, update agent, …) are signed with the tenant's **command key**, carry a unique ID and an expiry, and wait in a per-device outbox until acknowledged.

| Channel | When | Guarantees |
| --- | --- | --- |
| MQTT nudge on `mdm/v1/{tenant}/dev/{id}/cmd` | Device online | Fast; the device then syncs and verifies |
| `GET /device/v1/sync` | Every poll, MQTT or not | Returns the policy revision, key manifest version and pending commands |
| `/device/v1/recover/*` | Certificate expired | Only renewal, unenroll and wipe |
| Offline unlock or unenroll code | No network at all | Verified on the device with the offline secret |

MQTT only nudges: every command also waits in the outbox, so a lost message is never a lost command. Agents de-duplicate by command ID, verify signature and expiry before acting, and acknowledge on `…/ack` or in the next sync. Four-eyes approval before signing (wipe, bulk actions) is **planned**; the credential vault already offers it for password views (`MDM_VAULT_APPROVAL=required`).

A command's status in the outbox (`device_commands.status`, `mdm-db/src/commands.rs`). A final
status is never overwritten, so a repeated acknowledgement is harmless; an agent that reports
`pending` keeps the command in the outbox:

```mermaid
stateDiagram-v2
  direction LR
  [*] --> queued: signed with the command key, MQTT nudge
  queued --> queued: listed in every sync until acknowledged
  queued --> done: device acknowledges
  queued --> failed: device acknowledges
  queued --> rejected: signature, expiry or scope refused
  queued --> unsupported: agent can't run this type
  queued --> expired: expires_at passed before a final result
  done --> [*]: unenroll or wipe also retires the device
  failed --> [*]
  rejected --> [*]
  unsupported --> [*]
  expired --> [*]
```

### 9.4 Connectivity and backoff

- MQTT is the fast path, not a requirement; agents poll on the interval from `mdm.agent_config@1` either way.
- When nothing answers: exponential backoff with jitter, capped; one success resets it; the agent keeps enforcing and queues reports.
- The push port is a device setting (`agent.mqtt_port`), so the broker can move without breaking older agents, which fall back to polling.

### 9.5 Windows Update channel

The built-in WSUS endpoint (MS-WUSP in Rust, served by `mdm-device` on 8081, **built**) lets Windows Update itself install approved updates from the MDM. A client is served only after its client ID matches an enrolled, active Windows device; it is offered only that device's approved updates and their prerequisites; file links are KEK-sealed SHA-256s of content-store blobs. `windows.update_source@1` points Windows Update at the endpoint and puts the old values back when dropped. The agent's own offline scan and install (`windows.updates@1`) remains the fallback, and installs what WSUS can't carry. No WSUS server, Windows Server or Windows machine is ever needed on the server side.

## 10. Security architecture

### 10.1 Trust anchors and keys

```mermaid
flowchart TB
  subgraph X509["X.509 hierarchy: identity and TLS"]
    ROOT["Root CA per tenant<br/>offline (mydmctl keytool ca-root-new)"]
    IDCA["Device identity CA"]
    TLSCA["Server TLS CA"]
    NETCA["Network CA (company Wi-Fi, 802.1X)"]
    EDGECA["Edge CA (branch edges)"]
    DC["Device certificates"]
    SC["Server certificates"]
    ROOT --> IDCA
    ROOT --> TLSCA
    ROOT -.-> NETCA
    ROOT --> EDGECA
    IDCA --> DC
    TLSCA --> SC
  end
  subgraph ED["Ed25519 hierarchy: what devices act on"]
    TR["Trust root per tenant<br/>offline"]
    KM["Key manifest (versioned, TUF-style)"]
    PK["Policy key<br/>online, under KEK"]
    CK["Command key<br/>online, under KEK"]
    RK["Release key<br/>offline"]
    VK["Vault key (X25519)<br/>online, under KEK"]
    TR --> KM
    KM --> PK
    KM --> CK
    KM --> RK
    KM --> VK
  end
```

| Key | Held by | Protects | If compromised |
| --- | --- | --- | --- |
| Root CA (per tenant) | Offline | Intermediates | Rotate by cross-signed root and pin set |
| Device identity CA | Server, sealed under the KEK | Device certificates | Rogue devices could connect; can't forge policies (P4) |
| Server TLS CA | Server, sealed under the KEK | Server certificates (`MDM_TLS_NAMES`) | Impersonation of services; agents still verify signatures |
| Ed25519 trust root (per tenant) | Offline | Key manifests only | Revoked by a successor root |
| Policy key | Server, sealed (hardware token planned) | Policy versions, group manifests | Revoked through a new key manifest; live versions re-signed |
| Command key | Server, sealed | Commands, approvals | Can't publish policy or ship agents (role-limited) |
| Release key | Offline (`mydmctl keytool release-sign`) | Desktop agent releases | Revoked through the manifest |
| Vault key (X25519) | Server, sealed | Escrowed admin passwords, BitLocker recovery keys, Android reset tokens | Re-seal stored versions under a new key |
| Agent index key | Publisher (GitHub secret `MDM_INDEX_KEY`; offline copy) | Which agent packages servers download | Several keys pinned at once; roll by listing both |
| Feed-credential key | Public half on `mdm-api`, private halves on staging | Feed passwords and tokens | Roll with `mdm-staging --new-feed-key` |
| Key-encryption key | Environment (`MDM_KEK`, several `kid`s) | Every secret at rest | Re-wrap under the new version |
| Device keys | Android Keystore; desktop key file (TPM planned) | Device identity | One device |
| Offline secret (per device) | Device and server | Offline unlock and unenroll codes | One device |
| Admin factors | Server, sealed | TOTP/HOTP seeds, recovery codes; WebAuthn public keys | Reset the account's factors |

### 10.2 Trust boundaries

1. **Internet ↔ staging:** only staging reaches the internet; every package is checked against its source's signature and hash before it enters the content store, and staging runs as a restricted database role. Air-gapped transfer will be by signed bundle.
2. **Device ↔ server:** TLS pinned to the tenant root; client certificate accepted only by exact hash; tenant from the credential; MQTT ACLs limit a device to its own `cmd`/`msg`, its groups' `notify`, and publishing its own `ack`/`status`. Devices verify every signed payload regardless of TLS.
3. **Anyone ↔ the server's ports:** callers without a credential get a bare `404` on every non-public route, known or not; public routes are rate-limited; repeat offenders are banned for doubling periods, shared through `address_bans`; `mdm-api` answers only the supervisor (`MDM_INTERNAL_KEY`); diagnostics keys turn quiet answers off for admins without granting access.
4. **Admin ↔ API:** OIDC session, local account with second factors, or API token; RBAC with device-group scopes on every route (a route missing from the permission table is refused); step-up with a fresh second factor for secrets; four-eyes for vault views when configured and for Owner-only settings.
5. **Service ↔ service:** today one container with in-process libraries and per-start internal keys, and a PostgreSQL role per service; planned Unix sockets with peer-UID checks and key directories readable by one user.
6. **Tenant ↔ tenant:** `tenant_id` filtered in every query, per-tenant CAs, signing keys, MQTT prefixes and audit chains; row-level security (built) and a cross-tenant CI suite (planned).
7. **Agent service ↔ user apps:** unprivileged clients over `agent_local@1`, filtered read-only view, fixed set of checked actions, client checks the server's identity (§8.2).
8. **Agent ↔ sign-in and elevation:** the credential provider and `pam_mydm` pass what the person types only to the root/SYSTEM-only sign-in socket (`agent_signin@1`); the Ask IT tile is accepted only from `consent.exe` running as SYSTEM, and a program runs elevated only when a signed approval carries its digest.
9. **MDM ↔ Google (AMAPI mode, planned):** Google and Android Device Policy are trusted for what they enforce on AMAPI-mode devices; the extension app still verifies MDM signatures.
10. **Admin ↔ device desktop (remote assistance, planned):** the device decides from its signed policy and asks the signed-in user; the agent opens the tunnel itself to its pinned server for one loopback port; one-time credentials never reach the browser.

### 10.3 Threats and controls (summary)

| Threat | Primary controls |
| --- | --- |
| Server compromise → fleet compromise | Role-limited keys under an offline trust root, release key never on the server, hash-chained audit; planned: signer isolation, approvals checked by the signer, hardware-held policy key |
| Malicious or replayed policy | Ed25519 signatures with role-limited keys, monotonic versions for policies and key manifests, command expiry |
| Signing key leak | Key manifest revocation on the next sync, role separation, `replacement_kid` so a role is never left without a key |
| Rogue enrollment | Pinned first contact, hashed use-limited tokens scoped to one group, tokens never in URLs, hash-checked bootstrap scripts |
| Stolen device identity | Certificates matched by exact hash, immediate revocation on retire; hardware-backed keys on Android (TPM planned on desktops) |
| Scanning and brute force against the server | Quiet answers, per-address limits, shared bans, fail2ban hooks |
| Insider admin abuse | Scoped RBAC, step-up for secrets, four-eyes for vault views and Owner-only settings, hash-chained audit |
| Offline code brute force | Single-use challenge, short lifetime, exponential lockout, audit upload |
| Bad policy bricks the fleet | Undo records, rollback = reassign an older version, staged rollouts with automatic halt, local break-glass |
| Malicious package from a feed | Source signatures, quarantine with withdrawal checks, malware scan before approval, per-group rollout |
| Supply chain of MyDM itself | Pinned dependencies, signed agent index and releases, cosign-signed images with SBOM and provenance |
| Agent tampering | Windows service hardening and self-protection (contract §26, being built); BPF LSM on Linux left out in favour of fanotify (`PLAN.md`) |

## 11. Versioned APIs and fallback compatibility

Every interface carries a version, changes within a version are additive, and new releases keep talking to older peers. Full rules: `PLAN.md` "Versioned APIs and backward compatibility".

| Interface | Versioned by | Kept for |
| --- | --- | --- |
| Admin API | `/api/vN` (`GET /api/versions`) | 12 months after `vN+1`, with `Deprecation` / `Sunset` headers |
| Device API | `/device/vN` + `Mdm-Agent-Version: <semver>; device-api=…` | While any supported agent uses it, and at least 18 months after `vN+1` |
| Enroll / recover / unenroll | Per device API version | Until no device of that version remains |
| Bootstrap scripts | `/mdm/install.{sh,ps1}` (current), `/mdm/vN/install.{sh,ps1}` (pinned) | Every supported agent release |
| MQTT | `mdm/vN/{tenant}/…` + payload `v` | While devices use it |
| Signed envelope | `format` + `kid` | Every format a supported agent needs |
| Setting types | `type@major` | Down-converted when lossless, else reported `unsupported` |
| Local sockets | `agent_local@1`, `agent_signin@1` handshake | Current and previous major |
| Webhooks, bundles, backups | `api_version`, `bundle_format`, `backup_format` | Current and previous (bundles and backups: 3 years) |

```mermaid
flowchart LR
  A["Agent start or reconnect"] --> B["GET /device/discovery<br/>supported versions<br/>(unsigned today, signed planned)"]
  B -->|ok| C["Pick the highest common<br/>version per interface"]
  B -->|fails| D["Use cached discovery<br/>or the built-in version"]
  C --> E["Call /device/vN"]
  D --> E
  E -->|"404, 410 or 426"| F["Try the next lower version,<br/>down to the enrolled one"]
  F --> E
  F -->|"none left"| G["Recovery path:<br/>signed agent upgrade"]
  E -->|2xx| H["Normal operation"]
```

Within a version: readers ignore unknown fields (no `deny_unknown_fields` on wire types), unknown enum values map to `unknown`, nothing is removed or renamed, and signatures cover the exact canonical JSON bytes received (RFC 8785), so added fields never break verification.

## 12. Key rotation

Agents trust one offline **Ed25519 trust root** per tenant and learn every signing key from a versioned **key manifest** signed by it. Each signature names its `kid`; each key has a role (policy, command, release, vault) checked with `KeyRole::covers`.

```mermaid
stateDiagram-v2
  [*] --> next: generated, listed in a signed manifest
  next --> active: activated (manifest already on devices)
  active --> retiring: successor activated
  retiring --> retired: overlap window over
  next --> revoked: emergency
  active --> revoked: emergency, with a replacement_kid
  retiring --> revoked: emergency
  retired --> [*]
  revoked --> [*]
```

| Step | Routine rotation | Emergency (compromise) |
| --- | --- | --- |
| 1 | New key drafted into a manifest as "next"; the trust root signs it offline | Manifest revoking the `kid`, signed by the trust root |
| 2 | Manifest reaches devices on their next sync | Pushed with the next nudge and sync |
| 3 | Server switches to the new key | Switches now to the `replacement_kid`; live versions and pending commands re-signed |
| 4 | Old key keeps verifying during the overlap, then retired | Agents reject the `kid` as soon as they hold the manifest |
| Late devices | Fetch the latest manifest first; it chains to the root they hold | Same |

- **Built:** statuses `next → active → retiring → retired` and `revoked`, manifests that only move forward, a role never left without a valid key, the last valid trust root never revocable, vault re-sealing on a new vault key, several KEKs, admin tokens, diagnostics keys, index keys and feed keys valid at once, device credential rotation.
- **CA hierarchy:** cross-signed roots and intermediates, pin set (current + next) pushed in signed policy before use.
- **Planned:** two-admin approval of key operations, the phase 9 rotation drill for every key class, ACME for server TLS, automatic background re-wrapping of secrets.
- Every key and secret has a schedule and overlap rule in `PLAN.md` "Key inventory and rotation".

## 13. Cross-cutting concerns

- **Observability:** the supervisor's status page and `/system/v1/status|events|resources`; `MDM-PROGRESS` and `MDM-BAN` log lines; audit log in the console and `mydmctl audit`. Prometheus metrics, syslog forwarding and signed webhooks are **planned**.
- **Languages:** console, Android app, tray and stores in US/UK/Singapore English, Simplified and Traditional Chinese, Japanese, Korean, Malay, Indonesian and German; each follows the system language with a per-person choice. Completeness tests in every client. Server text stays English.
- **Licence and attribution:** every source file carries the SPDX header and the section 7(b) line; packages ship `LICENSE`, `LICENSE.GPL-3.0` and `NOTICE`; every app shows an About entry with version, copyright, licence and the project link (`AGENTS.md` §6).
- **Releases:** GitHub receives squashed `main` and date tags; CI builds agents for every OS and processor, the image (both registries, cosign-signed) and, on tags, the signed agent index and offline bundles. GitLab CI runs the same jobs on merge requests, with a Windows runner for the WinUI 3 store.
- **Admin command line:** `mydmctl` covers the public API, with `mydmctl api` for any endpoint and `mydmctl keytool` for offline keys.
- **Backups:** PostgreSQL plus the content volume today by the host's tools (the host updater backs up before each server update); age-encrypted backups with a signed manifest and restore tests are **planned**.
- **Time and mesh:** `mdm-time` (NTP/NTS) and Headscale/Tailscale with ACLs from MDM groups are **planned**.
- **Extensibility:** a plugin = setting schema + server half + agent half, compiled in. Sandboxed third-party agent plugins (wasmtime) and out-of-process server plugins are future options.

## 14. Open decisions that affect the architecture

- Is one connected staging machine allowed, or is every site fully air-gapped? (Connected mode is built; the bundle path is not.)
- Which Android devices: Google-certified, rugged or AOSP builds?
- Which sites, if any, may reach Google and use AMAPI mode, and is Android Enterprise programme registration needed?
- Windows: native MDM enrollment (MS-MDE2 / MS-MDM) is designed in `PLAN.md` "Native Windows MDM" (owner, 30 Nov 2026); still open: when it is scheduled, and whether WNS push may be offered at sites with internet access.
- First-run setup and recovery in the web admin (`PLAN.md` "First-run setup, recovery and system status in the web admin"): offline keys made in the admin's browser (WebAssembly keytool) or only on an offline laptop; default KEK unlock at restart; upgrades as payloads in the data volume.
- Identity sources beyond local accounts and OIDC (LDAP/AD sync), and an on-prem IdP for air-gapped sites.
- Expected fleet size, which sizes nodes and edge caches and decides whether clustering is needed at go-live.
- Hardware tokens: which PKCS#11 devices to support for the policy key and trust root ceremonies.
- Awaiting the owner: clock-free offline codes, offline unenroll and break-glass (contract §27, branch `feature/offline-codes`); pass-through downloads (`PLAN.md` "Pass-through downloads").
- Remote assistance (`PLAN.md` "Remote assistance (Apache Guacamole)"): decided 1 Dec 2026: a plugin with `guacd` in the layered default image, Tailscale or Headscale as a second route with mesh records per device, optional recording locally or on a mapped path, and Rust engines (`mdm-guac`, `mdm-mesh`) in phase 17 with the C/Go ones as interim and fallback. Taken as recommended unless the owner says otherwise: the console as the Guacamole client, our own Rust VNC helper on Windows, consent rules, Android view-only first.
