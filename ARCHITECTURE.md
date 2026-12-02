# My Device Management — Architecture

Draft, 25 Nov 2026. Derived from `PLAN.md` (design) and `README.md` (phased build guide). Where this document and `PLAN.md` disagree, `PLAN.md` is the source of detail and this document should be fixed. Section 13 records the inconsistencies found in the first draft and how each was resolved.

---

## 1. Purpose and scope

My Device Management (MyDM) is a self-hosted, offline-first MDM for **Windows, Linux and Android**. Every app, patch and policy reaches devices from servers on the local network; only an optional staging machine ever touches the internet.

This document describes the *structure* of the system: its components, how they talk, where trust lives, and how a policy or command travels from an admin to a device. It deliberately leaves feature detail (kiosk options, compliance rules, update rings, file sync) to `PLAN.md`.

**In scope for v1:** server, admin console, enrollment, Windows/Linux Rust agent, Android Java agent (offline own-DPC mode, plus optional Google AMAPI mode), policy and command delivery, offline content, PKI, multi-tenant-ready data model.
**Out of scope for v1:** iOS, macOS, remote screen control, native Windows MDM (OMA-DM) enrollment.

## 2. Architectural principles

| # | Principle | Consequence |
| --- | --- | --- |
| P1 | **Offline first.** Devices never need the internet; the server never needs it either. | Content is addressed by hash, not URL. Push is MQTT, not FCM/WNS. Time can come from the MDM. |
| P2 | **Devices keep working alone.** | Agents enforce the last verified policy, fix drift on a local timer and queue reports while unreachable. |
| P3 | **Sign, don't trust the pipe.** | Policies, commands, bundles and agent updates carry an Ed25519 signature checked on the device, independently of TLS. |
| P4 | **Two trust hierarchies, kept apart.** | X.509 CA hierarchy for identity/TLS; separate Ed25519 hierarchy (offline trust root → key manifest → role-limited policy, command and release keys) for what devices act on. Compromise of one doesn't give the other. |
| P5 | **Devices decide, the server verifies.** | Agents merge policy and compute what they need; the server checks a compact plan against indexed lookups. |
| P6 | **One image, few moving parts.** | Rust services in one Linux container under a supervisor; PostgreSQL is the only required dependency. No Windows Server, WSUS or other Windows host is ever required on the server side. |
| P7 | **Everything is a plugin with a schema.** | A feature = server half + agent half + JSON Schema; the console renders forms from the schema. |
| P8 | **Tenant-ready from day one.** | `tenant_id` + row-level security on every table, per-tenant CAs and signing keys, even for single-org installs. |
| P9 | **Every number is a setting.** | Intervals, limits and lifetimes live in a settings registry, delivered to devices inside the signed policy. |
| P10 | **Every interface is versioned and backward compatible.** | Paths, topics, envelopes and setting types carry versions; changes within a version are additive; agents negotiate and fall back to older versions (§10). |
| P11 | **Every key rotates.** | Each key and secret has a `kid`, a lifetime and a routine and emergency rotation path that never strands an offline device (§11). |

## 3. System context

```mermaid
flowchart LR
  subgraph Internet["Internet (optional)"]
    MS[Microsoft Update Catalog]
    UP[apt / dnf upstreams]
    FEEDS[App feeds<br/>Chocolatey / NuGet]
  end

  subgraph DMZ["Staging (MDM_ROLE=staging)"]
    STG[mdm-staging]
  end

  USB[(Signed bundle<br/>on removable media)]

  subgraph DC["On-prem server (MDM_ROLE=server)"]
    MDM[mdm container]
    DB[(PostgreSQL)]
    HS[Headscale<br/>optional]
    RAD[FreeRADIUS<br/>optional]
  end

  subgraph Site["Branch site"]
    EDGE[Edge cache<br/>MDM_ROLE=edge]
  end

  ADM[Admins<br/>browser / API / scripts]
  IDP[Identity provider<br/>OIDC / LDAP, optional]
  SIEM[SIEM / ticketing<br/>webhooks, syslog]

  WIN[Windows agent]
  LNX[Linux agent]
  AND[Android agent]

  MS & UP & FEEDS --> STG
  STG -- connected sync --> MDM
  STG -- air-gap export --> USB --> MDM
  MDM <--> DB
  ADM -- HTTPS /api/v1 --> MDM
  MDM <-- OIDC / LDAP --> IDP
  MDM -- webhooks --> SIEM
  MDM -- content, mirrors --> EDGE
  WIN & LNX & AND -- mTLS 443 + MQTT 8883 --> MDM
  WIN & LNX & AND -- content by hash --> EDGE
  WIN & LNX & AND -. mesh .-> HS
  WIN & LNX & AND -. 802.1X .-> RAD
```

**External actors**

- **Admins** use the web console, which is a client of the same public REST API (`/api/v1`) that scripts and integrations use.
- **Identity provider** (optional): OIDC for admin sign-in and user-driven enrollment; LDAP/AD sync for groups.
- **Staging machine**: the only internet-facing role. Fetches update catalogs, mirrors and app feeds, then either syncs to the server or exports a signed bundle.
- **Receivers**: SIEM, ticketing or chat systems on the internal network, via signed webhooks and syslog.

## 4. Deployment topology

One image (`mdm`) runs in three roles, selected by `MDM_ROLE`:

| Role | Services started | Exposed | Where it runs |
| --- | --- | --- | --- |
| `server` | all (see §5) | 443, 8883, optional 123/udp and 4460 | Central site, one node or a 3+ node cluster |
| `edge` | gateway, content, mirror | 443 | Each branch site, close to devices |
| `staging` | `mdm-staging` only | none inbound | Machine with internet access, or none at all for air-gapped installs |
| `witness` | supervisor (Raft vote only) | cluster port | Third machine for two-node clusters |

Alongside the `mdm` container: `db` (PostgreSQL 17; can run inside `mdm` for labs), and optionally `headscale` (mesh with embedded DERP) and `freeradius` (802.1X for sites with no RADIUS). The default `mdm` image is layered (`base` → `remote` with `guacd` → `mesh` with `tailscaled` and `headscale`), so remote assistance and a built-in Headscale need no extra container; the supervisor starts each only when its plugin is on, and the `-base` tag leaves them out (planned, PLAN.md "Remote assistance (Apache Guacamole)").

**Install and upgrade** are offline: images travel inside the signed bundle (`docker save` → `docker load`), and the supervisor refuses unsigned upgrade bundles, takes a backup first, and rolls back automatically if health checks fail within 10 minutes.

**Scaling path:** single node (default) → active-active pool sharing one database (~10k devices/node target) → full HA cluster with Raft-managed PostgreSQL failover (phase 10). Agents pick a home node by consistent hashing on device ID and fail over down the node list.

## 5. Server

### 5.1 Process model

```mermaid
flowchart TB
  subgraph mdm["mdm container"]
    SUP[mdm-supervisor<br/>PID 1, root only to drop privileges]
    GW[mdm-gateway<br/>rustls, mTLS, routing]
    API[mdm-api<br/>/api/v1 + console static]
    DEV[mdm-device<br/>/device/v1 enroll, sync, recover]
    BRK[mdm-broker<br/>rumqttd, cert auth, ACLs]
    PKI[mdm-pki<br/>CA keys, CRL, ACME]
    SGN[mdm-signer<br/>Ed25519 keys]
    CNT[mdm-content<br/>SHA-256 store]
    MIR[mdm-mirror<br/>apt / dnf]
    UPD[mdm-updates<br/>WSUS catalog]
    WRK[mdm-worker<br/>queues, jobs, webhooks]
    OPT[mdm-time / mdm-files<br/>optional]
  end
  DB[(PostgreSQL<br/>role per service, RLS)]

  SUP -. starts, restarts, cgroups .-> GW & API & DEV & BRK & PKI & SGN & CNT & MIR & UPD & WRK & OPT
  GW -- unix socket --> API & DEV & CNT & MIR
  API & DEV -- unix socket, caller UID checked --> SGN
  API & DEV -- unix socket --> PKI
  API & DEV & WRK & BRK & PKI & SGN & UPD --> DB
```

- All services are binaries from one Cargo workspace sharing `mdm-core` (types, schemas), `mdm-db`, `mdm-auth`, `mdm-crypto`, and the policy-merge crate also used by agents.
- **Internal transport** is Unix sockets inside the container. Each service runs as its own Unix user; every socket checks the peer UID. Only `mdm-api` and `mdm-device` may ask `mdm-signer` to sign; only `mdm-pki`'s user can read CA keys; only `mdm-signer`'s user can read signing keys.
- **No message bus.** Events go to a PostgreSQL outbox in the same transaction as the change and are announced with `LISTEN/NOTIFY`. Work queues are partitioned append-only tables claimed with `FOR UPDATE SKIP LOCKED`.
- **Hardening:** read-only root filesystem, no added capabilities, per-service PostgreSQL roles, per-service CPU and memory shares set by the supervisor.

### 5.2 Service responsibilities

| Service | Owns | Notes |
| --- | --- | --- |
| `mdm-supervisor` | Process lifecycle, health, logs, backup/restore, upgrade/rollback, dependency setup, cluster (Raft) | Single entry point; `mdm-supervisor backup|restore|cluster` CLI |
| `mdm-gateway` | TLS termination, client-cert validation, CRL checks, routing, rate limits, ingest `202 Accepted` | Only path that accepts expired device certs, and only on `/device/v1/recover` |
| `mdm-api` | Admin REST API, RBAC, approvals, settings registry, console static files, OIDC/LDAP | Same API for console and scripts; OpenAPI 3.1 generated from code |
| `mdm-device` | Enrollment, sync, plan verification, recovery, device-facing reports | Separate from admin traffic by path *and* process |
| `mdm-broker` | MQTT for commands, messages, notifies, presence | Tenant-prefixed topics; Mosquitto is the fallback if load tests fail |
| `mdm-pki` | Root/intermediate CAs, device/server/network certs, CRLs, ACME, optional SCEP/EST | rcgen; per-tenant CAs |
| `mdm-signer` | Signing with the policy key (group versions, manifests) and the command key (commands, approvals, timestamps, discovery) | Checks in the DB that a publish or wipe was approved before signing; policy key may be on a hardware token |
| `mdm-content` | Content-addressed blobs; app, agent and update downloads | Same on server and edge |
| `mdm-mirror` | Partial apt/dnf mirrors re-signed with the MDM repo key | |
| `mdm-updates` | Windows update catalog from `wsusscn2.cab` and full metadata (MS-WSUSSS on staging), approvals per ring; optional built-in WSUS endpoint (MS-WUSP) for Windows Update Agent | Agent scan and install remains the fallback |
| `mdm-worker` | Ingest batches, rollout pacing, schedules, webhooks, LDAP sync, summaries | Any node can drain any queue |
| `mdm-netboot` | TFTP and optional proxyDHCP for network installs: netboot.xyz loaders and generated iPXE files; decisions and answer files come from `mdm-device` under `/boot/v1` | Server and edge roles; read-only, binds UDP 67/69/4011 only; interim inside `mdm-device` |
| `mdm-staging` | Fetching from the internet, Chocolatey internalising, bundle export; polls tracked apps on Chocolatey/NuGet and winget feeds and converts new versions, which `mdm-api` then holds in quarantine, approves and rolls out (PLAN.md "Upstream updates") | Runs only in the staging role |
| `mdm-amapi` (optional) | Google AMAPI enterprise binding, policy translation, commands, enrollment tokens, Pub/Sub state | Only component that calls Google; server role where outbound is allowed, otherwise staging role with mTLS link; never started on offline-only installs |
| `mdm-remote` (planned) | Remote assistance tunnel endpoint: accepts the reverse tunnels agents open for a signed `remote_session` and hands each to `guacd` on a loopback port, or sends `guacd` to the device's mesh address; `mdm-api` relays the console's Guacamole protocol to `guacd`, which runs in the image's `remote` layer (PLAN.md "Remote assistance (Apache Guacamole)") | Interim inside `mdm-device`; one loopback stream per session, never another host |

### 5.3 Data

One PostgreSQL database, `tenant_id` + row-level security on every table. Main areas: identity, devices, enrollment, policies, compliance, content, messaging/audit, plus plugin tables under their own prefix. Rules that shape the architecture:

- Published policy versions, audit rows, reports, inventory changes and events are **insert-only**, partitioned by time and tenant, written with batched `COPY`.
- Current state is **one row per device**, updated by upsert; dashboard totals come from background summary tables, never hot counters.
- Admin edits use optimistic concurrency (`ETag` / `If-Match`).
- The audit log is a per-tenant **hash chain**, appended by one writer task per tenant.
- Secrets (escrowed keys, offline secrets, Wi-Fi passwords, OIDC client secrets) are encrypted at rest.

## 6. Enrollment

Enrollment turns an unknown device into one holding (a) a pinned trust anchor, (b) a device identity certificate whose key it generated, (c) its tenant's Ed25519 trust root and current key manifest, and (d) a per-device offline secret.

### 6.1 Trust bootstrapping

First contact is **pinned, never trust-on-first-use**. The pin (SHA-256 of the tenant root) is carried by whatever started the enrollment:

| Platform | Carrier of the pin and server address |
| --- | --- |
| Android | `ca_sha256` and `server_url` in the QR provisioning admin extras |
| Windows / Linux | Embedded in the MDM-built MSI / .deb / .rpm (with the Ed25519 trust root), or passed as `--ca-sha256` in the console's one-liner |
| OIDC link (any) | Query parameters of the enrollment link |

The one-liner's bootstrap script is fetched before any trust exists too, so the console writes the script's SHA-256 into the command and the script carries the hashes of the packages it installs; the token is passed only as an argument and sent only over pinned TLS (`PLAN.md`, *One-line enrollment scripts for Windows and Linux*).

Android's QR download of the agent APK happens before any trust exists, so it uses plain HTTP on the LAN (or a publicly trusted cert) and relies on the APK signing-cert checksum in the QR for integrity.

### 6.2 Flows

| Flow | Used for | Authenticates with |
| --- | --- | --- |
| Token | Kiosks, shared and unattended devices, servers | One-time-ish enrollment token: hashed, expiring, use-limited, scoped to one device group |
| OIDC + PKCE (browser) | Windows/Linux desktops, Android user devices | ID token validated by the server; groups claim mapped to MDM groups |
| OIDC device code | Headless Linux | Same, user signs in elsewhere |
| BYOD company portal | Android work profile on personal phones | OIDC; portal creates the work profile |
| Re-enrollment | Device past the expired-cert grace window | OIDC or admin re-enrollment code, *plus* proof of the old private key |
| One-liner (Windows / Linux) | Any desktop or server, single or mass rollout | Console-generated PowerShell or bash command: hash-checked bootstrap script detects the OS, distribution and architecture, installs the right MSI / .deb / .rpm, then runs the token or OIDC flow |

```mermaid
sequenceDiagram
  autonumber
  participant D as Device agent
  participant G as mdm-gateway
  participant V as mdm-device
  participant P as mdm-pki
  participant S as mdm-signer
  participant I as IdP (OIDC flows)

  D->>D: Generate key pair (TPM / Android Keystore / root-only file)
  alt Token flow
    D->>G: POST /device/v1/enroll {token, CSR, capabilities}
  else OIDC flow
    D->>I: Auth code + PKCE (browser / Custom Tab / device code)
    D->>G: POST /device/v1/enroll {code, verifier, CSR, capabilities}
    V->>I: Exchange code, validate ID token, read groups
  end
  G->>V: forward (server TLS, pin checked by agent)
  V->>V: Validate token or ID token, resolve tenant + device group, JIT user
  V->>P: Issue device cert from tenant Device identity CA
  V->>V: Create device record, offline secret, (mesh pre-auth key)
  V-->>D: cert chain, root + intermediates, trust root + key manifest, offline secret, node list, discovery doc
  D->>D: Verify chain against pinned root hash, install root in OS trust store
  D->>G: mTLS from here on: first sync, pull signed policy
```

Key properties:

- **Tenant comes from the certificate's issuing CA**, never from the request body.
- The offline secret is delivered over mTLS (never in a QR), stored under a hardware-backed key where available, and encrypted at rest on the server.
- Agents report a **capability list** (OS build, TPM, kernel features, management mode…) at enrollment and on change; the server predicts option readiness from it.

### 6.3 Certificate lifecycle

- Device certs: 1 year, renewed over mTLS at 70%, revoked at retire/unenroll; CRL checked by gateway, broker and RADIUS.
- **Recovery path** (`/device/v1/recover`): accepts an *expired* cert from a current or retired MDM CA, not revoked, device not retired, with proof of possession, within a 180-day grace window. It can only renew, report, and collect pending unenroll/wipe commands.
- **Clock sanity:** agents reject an impossible clock (before last-known-good or build date) and can set the clock from the server's signed timestamp.
- **CA rotation:** new CAs are cross-signed and pushed as a pin set (current + next) inside a signed policy *before* use; root changes need the offline root key and two admins.

### 6.4 Network boot installs and recovery

A machine with no OS enrolls through a PXE install (`PLAN.md`, *Network boot installs and recovery*). Firmware PXE gets a netboot.xyz loader from `mdm-netboot` (site DHCP options 66/67 or proxyDHCP); the loader reads the MDM-generated `menu.ipxe` from TFTP and chains to `/boot/v1/menu.ipxe` on `mdm-device` with the machine's SMBIOS facts. The server decides: an armed reinstall or registered hardware installs; a known device boots its disk; unknown hardware pairs with an admin in the console or types an enrolment code. The install's answer file (autoinstall, kickstart, preseed or `unattend.xml` with `mdm-agent pe-install` in WinPE) carries no password and a single-use enrollment token bound to the session's hardware and group; the first boot enrolls through the normal token flow over TLS pinned to the root hash, and policy restores accounts and apps. Boot traffic is unauthenticated, so no disk is wiped without an admin decision and session URLs are short-lived, address-bound and carry no enrollment token. Each boot address belongs to one tenant.

## 7. Device agents

### 7.1 Common agent contract

All three agents implement the same contract, fixed in phase 0 as the `/device/v1` OpenAPI spec, the MQTT topic list and the setting JSON Schemas:

```
   ┌──────────────────── transport ─────────────────────┐
   │ MQTT (fast path)  HTTPS poll (fallback, same mTLS) │
   │ versions negotiated via /device/discovery          │
   └────────────────────────┬───────────────────────────┘
                            ▼
  verify (Ed25519, kid in key manifest with the right role, version ≥ held, not expired)
                            ▼
  merge group policies (shared deterministic crate) ──► merged-policy hash
                            ▼
  route each setting by type ─► plugin.apply / plugin.check / plugin.inventory
                            ▼
  local state (SQLite / Room): last-good policy, cursor, queued reports, content cache
                            ▼
  report: per-setting state, inventory deltas, acks  ──► ingest queue
```

- **Unsupported or disallowed settings** are reported as `unsupported` / `not allowed in this mode`, never as failures, so one policy can serve a mixed fleet.
- **Drift loop:** every setting is re-checked on a timer (default 15 min) and re-applied.
- **Dependency states** per option: requested → checking → setting up → waiting for restart → enabled, or blocked / failed. Blocked is reported separately from non-compliant.
- **Resource limits:** low CPU/I/O priority, CPU cap (default one core), storage budget shared with logs and cache.
- **Self-update:** binary/package signed with the release key, rings like policies, automatic rollback if no check-in within 10 minutes. Server supports agents up to two releases old; older agents are offered a signed upgrade through their recovery path (§10).

### 7.2 Windows and Linux agent (Rust)

| Layer | Windows | Linux |
| --- | --- | --- |
| Service | Windows service (`windows-service`), runs as SYSTEM | systemd unit, runs as root |
| Core | tokio, rustls (mTLS), rumqttc, reqwest, ed25519-dalek, serde, rusqlite | same |
| Appliers | `windows/`: windows-rs for registry, services, WMI; native `Registry.pol` writer; netsh, wusa/DISM, msiexec/Appx | `linux/`: files, systemd, nmcli, nftables/firewalld, PAM, apt/dnf from mirror |
| Key storage | TPM (CNG / Platform Crypto Provider) where present | TPM where present, otherwise root-only key file |
| Deep enforcement | Compliance engine, USB installation restrictions, BitLocker escrow | eBPF via Aya (BPF LSM exec control, USB write block, per-app network, self-protection) with fanotify / mount / nftables / auditd fallbacks; LUKS escrow |
| User-session helper | Per-user process: notifications, prompts, user-scoped certs, Cloud Files provider | Per-user process via XDG autostart, D-Bus notifications, FUSE mount |
| User app | WinUI 3 company portal (C++/WinRT) linking Rust `mdm-ui-core` via `cxx` | `mdm-ui-gnome` (GTK4), `mdm-ui-kde` (Qt 6), `mdm-portal` (Tauri) fallback, chosen by `mdm-ui` launcher |
| Packaging | MSI (portal bundled self-contained) | .deb / .rpm; UI packages per desktop present |

Plugins are crates compiled in behind cargo features implementing a shared `Plugin` trait; no runtime native loading, so the agent stays one signed binary. Shared code never calls OS APIs directly; each setting type has an `Applier` implementation per OS.

**Privilege split:** the service holds all privileges and secrets. UIs and the session helper are unprivileged clients over a named pipe / Unix socket; the service answers only with that device's data filtered by `agent_ui`, and accepts no setting changes from them (app-store installs and requests go *through* the service).

### 7.3 Android agent (Java)

One app, plugins as Java modules behind the same interface, because only an app can become device or profile owner.

| Mode | Agent role | Enrolled by | Scope of control |
| --- | --- | --- | --- |
| Fully managed | Device owner | QR on factory-reset device | Whole device; kiosk possible |
| BYOD work profile | Profile owner | Company portal + OIDC | Work profile only; no personal apps or location |
| Company-owned work profile | Profile owner, org-owned (Android 11+) | QR on factory-reset device | Work profile + selected device-wide rules |

- Settings carry `scope: device | work_profile | personal`; the agent applies each to the right side.
- **Transport:** MQTT in a foreground service (5–15 min keep-alive); HTTPS polling as a scheduled job when MQTT is down. Doze and OEM battery savers are a known risk to validate on real hardware.
- **Keys:** device identity key and offline-secret wrapping key in Android Keystore (hardware-backed where available); client certs via KeyChain.
- **Kiosk:** Launcher3 fork as persistent home app plus lock task; hidden admin gesture to the offline unlock screen.
- **Offline unlock:** HMAC-SHA256(offline secret, action ‖ device ID ‖ challenge) truncated to 8 digits, single-use, 15-minute challenge, exponential lockout, audited at next sync.

#### Two backends: offline own-DPC and Google AMAPI

The same Java app supports Google's Android Management API, chosen per enrollment (device group default). Full design: `PLAN.md`, *Google Android Management API (AMAPI) compatibility*.

```
                 ┌──────────── Java app ────────────┐
 settings ─────► │ PolicyBackend                    │
                 │  ├─ DpcBackend   (offline flavour, no Google libs)  → DevicePolicyManager
                 │  └─ AmapiBackend (gms flavour, AMAPI SDK extension) → Android Device Policy
                 └──────────────────────────────────┘
```

| | Offline mode (default) | AMAPI mode |
| --- | --- | --- |
| Device owner | MDM Java app | Android Device Policy |
| Policy path | Signed MDM policy from the MDM | Signed merged MDM policy → `mdm-amapi` → AMAPI `Policy` → Google → device |
| Commands | Signed, MQTT / HTTPS | `devices.issueCommand` / `devices.delete`; MDM-only actions to the extension app over MQTT |
| Works offline | Yes | Keeps last policy; changes need Google |
| MDM-only features | All | Extension app: portal, settings view, app store, inventory extras, messages; no offline unlock codes |

- Each Android setting schema declares its AMAPI `Policy` field; settings without one show as "not supported in AMAPI mode" in preflight. AMAPI policy JSON can be imported and exported.
- Versioning, rings, rollback and audit are unchanged because translation starts from the signed MDM policy; the AMAPI policy records the MDM version it came from.
- Switching a device between modes needs a factory reset (or re-creating the work profile).

## 8. Policy and command delivery

### 8.1 Policy pipeline

```mermaid
sequenceDiagram
  autonumber
  participant A as Admin (console/API)
  participant API as mdm-api
  participant S as mdm-signer
  participant DB as PostgreSQL
  participant B as mdm-broker
  participant D as Agent
  participant E as Edge / content

  A->>API: Edit draft (schema-validated), publish to ring
  API->>DB: Approval needed? (broad ring, four-eyes)
  API->>S: Sign policy version with policy key (once per group version)
  S->>DB: Check approval, record signature
  API->>DB: Insert immutable version + assignment + outbox event
  DB-->>B: NOTIFY → publish mdm/v1/{tenant}/grp/{group}/notify "policy vN"
  B-->>D: notify (or D learns revision on next poll)
  D->>E: GET signed group manifests (ETag, cacheable)
  D->>D: Verify signatures, refuse downgrade, merge by priority → hash
  D->>API: POST plan {merged hash, items to install/change}
  API->>API: Verify plan (approval, ring, window, eligibility, revocation)
  API->>S: Sign short-lived approval (command key) for exactly those items
  API-->>D: Signed approval
  D->>E: Download content by hash, verify
  D->>D: Apply via plugins, check
  D->>API: Report per-setting state (202, queued ingest)
```

- **Versions are immutable.** Edits create the next version; rollback is a new signed assignment of an older version.
- **Effective policy** = device groups + primary user's groups, merged deterministically by priority, using one crate shared by server and agents. The server caches the expected merged hash per *set of groups*, so verification is a lookup.
- **Signing granularity:** once per group version, not per device. The per-device piece is the short-lived approval.
- **Rollouts** are paced by the worker in waves per site and edge cache; agents add jitter; `Retry-After` gives back-pressure.
- `agent_config` (intervals, backoff, budgets) and `server_trust` (pinning mode, pin set) travel as ordinary signed settings, so they are versioned and ring-rolled like everything else.

### 8.2 Commands

Commands (lock, wipe, sync, reboot, password reset, unenroll, …) are signed by `mdm-signer` with the tenant's command key, carry a unique ID and an **expiry** (unenroll: 90 days by default), and are written to a **per-device outbox** before delivery.

| Channel | When | Guarantees |
| --- | --- | --- |
| MQTT `mdm/v1/{tenant}/dev/{id}/cmd`, QoS 1, persistent session | Device online | Fast; may duplicate |
| `GET /device/v1/sync?cursor=…` | MQTT down ≥ 2 min, or never connected | Returns policy revision, key manifest version, pending commands and messages, new cursor |
| `/device/v1/recover` | Certificate expired | Only unenroll / wipe and renewal |
| Offline code or signed file on USB | No network at all | Device-local verification |

Agents de-duplicate by command ID, verify signature and expiry before acting, and acknowledge on `…/ack` or in the next sync. Sensitive commands (wipe, bulk > 50 devices, admin-password views) pass four-eyes approval *before* signing; the signer checks the approval itself.

### 8.3 Connectivity and backoff

- MQTT is the fast path, not a requirement. HTTPS polling runs every 5 minutes while the server answers but MQTT doesn't.
- When nothing answers: exponential backoff from 1 minute, doubling, ±20% jitter, capped at 3 days. One success resets it; a network change triggers an immediate retry.
- During backoff the agent keeps enforcing and queues reports.
- Server-side presence: retained `status` topic with last-will, plus last check-in, channel and backoff in the console.

### 8.4 Content

All binaries live in a content-addressed store keyed by SHA-256; policies reference hashes, never URLs. The source is therefore irrelevant (server, edge cache, peer node, USB), and the agent checks hash and the approval/bundle signature before installing. Content enters from staging by connected sync or by a signed air-gap bundle that the server imports only if the signature verifies.

**Windows sources:** Microsoft Update (security, cumulative, optional, feature, driver updates and Microsoft apps such as Office MSI, Edge, .NET, Visual C++), Microsoft 365 Apps via the Office Deployment Tool, Defender definitions, Chocolatey/NuGet feeds, winget (community and private sources) and manual import all land in the same content store and catalog through staging or upload.

**WSUS channel (Windows, where possible):** Microsoft Update content, MSI/MSP/EXE apps from any source, Defender definitions and the agent's own MSI can also reach devices through Windows Update Agent, from the MDM's built-in WSUS endpoint in `mdm-updates` (the default, running in the Linux container: no WSUS or Windows Server needed) or, optionally, from a site's existing WSUS server driven by the `wsus-publisher` agent plugin on that server. All Windows-specific server work (Authenticode checks and signing, MSI parsing, metadata sync) is Rust on Linux. Approvals stay in the MDM and map to WSUS target groups; the agent writes the Windows Update policy values (no AD needed); locally published items are signed with the code-signing CA's WSUS publishing certificate; files are the same content-store blobs. A per-group `windows_update_source` (`wsus_preferred` by default, `wsus_builtin`, `wsus_existing`, `agent`) picks the channel, and the agent installs directly whenever WSUS can't carry an item (MSIX, user-scope, script packages, Click-to-Run, dependency steps) or fails. Details: `PLAN.md`, *Distribution through the WSUS channel*.

## 9. Security architecture

### 9.1 Trust anchors and keys

| Key | Held by | Protects | If compromised |
| --- | --- | --- | --- |
| Root CA (per tenant) | Offline media / hardware token | Intermediates | Rotate via cross-signed root and pin set; two-admin ceremony |
| Device identity CA | `mdm-pki`, encrypted | Device mTLS certs | Rogue devices could connect; can't forge policies (P4) |
| Server TLS CA | `mdm-pki`, encrypted | Server, edge, ACME-issued certs | Impersonation of services; agents still verify signatures |
| Network CA | `mdm-pki`, encrypted | 802.1X client certs | Network access only |
| Ed25519 trust root (per tenant) | Offline, 2-of-N admins; pre-generated successor stored separately | Key manifests only | Revoked by the successor root |
| Policy signing key (per tenant) | `mdm-signer`; hardware token recommended | Policy versions, group manifests, `agent_config`, `server_trust` | Revoked through a new key manifest; live versions re-signed |
| Command signing key (per tenant) | `mdm-signer`, online | Commands, approvals, signed timestamps, discovery | Can't publish policy or ship agents (role-limited); revoked through manifest |
| Release signing key | Build pipeline and staging, offline | Agent binaries, upgrade and content bundles | Revoked through manifest; malicious upgrades blocked |
| Google service account key (AMAPI mode) | `mdm-amapi`, encrypted | AMAPI enterprise | Control of AMAPI-mode devices in that tenant; rotated yearly |
| WSUS publishing certificate | `mdm-pki` (code-signing CA) / WSUS host | Locally published Windows updates and apps | Malicious updates through Windows Update; rotated after pushing the new cert to Trusted Publishers |
| Mirror repo key | `mdm-mirror` | Re-signed apt/dnf metadata | Malicious Linux packages via mirror; rotated by policy |
| Key-encryption key | Unlocked at start by TPM or passphrase | Secrets at rest (envelope encryption) | Re-wrap under new version |
| Backup key (age) | Offline | Backup confidentiality | Read access to backups |
| Device keys | TPM / Keystore / root-only file | Device identity | One device |
| Offline secret (per device) | Device (hardware-wrapped), server (encrypted) | Offline unlock / unenroll codes | One device |

The full rotation schedule for every key and secret is in §11.

### 9.2 Trust boundaries

1. **Internet ↔ staging:** everything crossing into the server is a signed bundle; the server verifies before import.
2. **Device ↔ gateway:** mTLS with pinned server trust by default; tenant derived from the issuing CA; MQTT ACLs restrict a device to its own and its groups' topics.
3. **Admin ↔ API:** OIDC or API token, RBAC with scopes on every request (the UI hiding things is not the control), MFA step-up for sensitive actions within 15 minutes, four-eyes for the dangerous set.
4. **Service ↔ service:** Unix sockets with UID checks; key directories readable by one user; per-service DB roles.
5. **Tenant ↔ tenant:** RLS on every table, per-tenant CAs, signing keys, MQTT prefixes, Headscale instances, RADIUS realms and audit chains; a cross-tenant test suite runs in CI.
6. **MDM ↔ Google (AMAPI mode only):** Google and Android Device Policy are trusted for what they enforce on AMAPI-mode devices; the extension app still verifies MDM signatures and uses its own mTLS identity.
7. **Agent service ↔ user apps:** unprivileged clients, read-only filtered view, no secrets.
8. **Admin ↔ device desktop (remote assistance, planned):** the device decides from its signed policy and asks the signed-in user; the agent opens the tunnel itself, to its pinned server, for one loopback port only; credentials are one-time (local account, 5-minute SSH certificate) and never reach the browser; `guacd` listens only on the container's loopback; on the mesh route only `tag:mdm-server` may reach devices' remote ports, and the device's node must match the mesh record the MDM holds for it.

### 9.3 Threats and controls (summary)

| Threat | Primary controls |
| --- | --- |
| Server compromise → fleet compromise | Signer isolation, approvals checked by the signer, hardware-held key option, audit hash chain, external pen test before go-live |
| Malicious or replayed policy | Ed25519 signatures with role-limited keys, monotonic version check on policies and key manifests (downgrade refusal), command expiry, per-device approval tied to merged hash |
| Signing key leak | Key manifest revocation pushed on next sync, role separation, policy key on hardware token, trust root offline |
| Version downgrade of the protocol | Discovery document is signed; agents never go below the version they enrolled with except on the recovery path |
| Rogue enrollment | Pinned first contact, hashed use-limited tokens scoped to one group, OIDC validation, mapped groups only |
| Stolen device identity | Hardware-backed keys, CRLs at gateway/broker/RADIUS, retire revokes immediately |
| MITM / rogue CA | Pinned mode by default; downgrade to system trust needs owner + second admin |
| Insider admin abuse | Scoped RBAC, four-eyes, MFA step-up, hash-chained audit, break-glass alerts |
| Offline code brute force | Single-use challenge, 15-min lifetime, exponential lockout, audit upload |
| Bad policy bricks fleet | Rings, last-known-good on device, local break-glass admin, rollback = re-publish |
| Supply chain | Pinned dependencies, reproducible agent builds, signed releases and bundles |
| Agent tampering on Linux | BPF LSM self-protection where available; removal detected and reported (root can still unload) |

## 10. Versioned APIs and fallback compatibility

Every interface carries a version, changes within a version are additive, and new releases keep talking to older peers. Full rules: `PLAN.md`, *Versioned APIs and backward compatibility*.

| Interface | Versioned by | Kept for |
| --- | --- | --- |
| Admin API | `/api/vN` | 12 months after `vN+1`, with `Deprecation` / `Sunset` headers |
| Device API | `/device/vN` + `Mdm-Agent-Version` | While any supported agent uses it, and ≥ 18 months after `vN+1` |
| Enroll / recover / unenroll | Per device API version | Until no device of that version remains |
| Enrollment bootstrap scripts | `/mdm/install.{sh,ps1}` (current), `/mdm/vN/install.{sh,ps1}` (pinned) | Every supported agent release |
| MQTT | `mdm/vN/{tenant}/…` + payload `v` | While devices use it |
| Signed envelope | `format` + `kid` | Every format a supported agent needs |
| Setting types | `type@major` | Down-converted when lossless, else reported `unsupported` |
| Agent local socket, webhooks, bundles, backups, cluster protocol | Handshake / `api_version` / `*_format` / protocol level | Current and previous (bundles and backups: 3 years) |

```mermaid
flowchart LR
  A[Agent start / reconnect] --> B[GET /device/discovery<br/>signed: supported versions]
  B -->|ok| C[Pick highest common version<br/>per interface]
  B -->|fails| D[Use cached discovery<br/>or built-in version]
  C --> E[Call /device/vN]
  D --> E
  E -->|404 / 410 / 426| F[Try next lower version<br/>down to enrolled version]
  F --> E
  F -->|none left| G[Recovery path:<br/>signed agent-upgrade command]
  E -->|2xx| H[Normal operation]
```

Within a version: must-ignore unknown fields, unknown enum values map to `unknown`, no removals or renames, signatures over canonical JSON (RFC 8785). CI replays recorded traffic from every supported older agent and client.

## 11. Key rotation

Agents trust one offline **Ed25519 trust root** per tenant and learn every signing key from a versioned **key manifest** signed by it (TUF-style). Each signature names its `kid`; each key has a role (policy, command, release) and a validity window.

| Step | Routine rotation | Emergency (compromise) |
| --- | --- | --- |
| 1 | New key added to manifest as "next"; trust root signs it (two admins) | Manifest revoking the `kid` signed by trust root at once |
| 2 | Manifest reaches devices on next sync; console tracks uptake | Pushed on MQTT and sync immediately |
| 3 | Signer switches at 95% uptake or after 30 days | Signer switches now; live policies and pending commands re-signed |
| 4 | Old key verifies for 90 more days (> command expiry and backoff cap), then retired | Agents reject the `kid` as soon as they hold the manifest |
| Late devices | Fetch latest manifest first; it chains to the root they hold | Same |

- **Trust root:** rotated by a manifest signed by the old root, so devices step forward through every root they missed; a pre-generated successor root, stored separately, can revoke a compromised one.
- **CA hierarchy:** cross-signed roots and intermediates, pin set (current + next) pushed in `server_trust` before use; server TLS via ACME every 90 days; device keys replaced every second renewal.
- **Secrets at rest:** envelope encryption with versioned data keys under a key-encryption key, re-wrapped in the background yearly.
- **Everything else** (AMAPI service account key, mirror key, offline secrets, reset tokens, admin passwords, recovery keys, backup key, webhook secrets with dual signatures, API tokens, session key, IdP secrets, DB role passwords, break-glass) has a schedule and overlap rule in `PLAN.md`, *Key inventory and rotation*, and appears on the console's key inventory page.
- **Drills:** every key class, an emergency revocation and a root rotation with long-offline devices are rehearsed in phase 9.

## 12. Cross-cutting concerns

- **Observability:** Prometheus metrics per service (queue depth, devices online, failed applies), merged supervisor logs, syslog/SIEM forwarding, webhooks with HMAC signatures and an outbox for at-least-once delivery.
- **Backups:** PostgreSQL base + WAL (point-in-time), content incremental by hash, keys encrypted separately, all age-encrypted with a signed manifest; weekly automatic restore test.
- **Time:** optional `mdm-time` (ntpd-rs, NTP + NTS); signed server timestamps as a fallback on every platform.
- **Mesh:** optional Headscale with Tailscale clients configured through system policies; ACLs generated from MDM groups and signed like policy.
- **Extensibility:** plugin manifest = id, version, platforms, setting types, commands, topics, permissions, dependencies. Server plugins register at start; agent plugins are compiled in. Future: wasmtime for sandboxed third-party agent plugins, gRPC for out-of-process server plugins.

## 13. Inconsistencies resolved

The first draft of this document found ten disagreements in the source documents. All were fixed in `PLAN.md` and `README.md` on 25 Nov 2026.

| # | Issue | Resolution |
| --- | --- | --- |
| 1 | Policy key described as offline-capable, yet commands and approvals need online signing | Split into role-limited keys under an offline trust root: policy (hardware token), command (online), release (offline) |
| 2 | MQTT topics with and without tenant prefix | Single form `mdm/v1/{tenant}/…`, versioned |
| 3 | Old 0–5 build plan in `PLAN.md` vs. 13-phase guide in `README.md` | `PLAN.md` now points to `README.md`; on 30 Nov 2026 the build guide moved into `PLAN.md` "Build plan" and `README.md` became the feature overview |
| 4 | WSUS cab coverage check in phase 6 vs. phase 7 spike | Phase 7 spike |
| 5 | BYOD phones offline > 3 days marked unenrolled and revoked | Offline first; "work profile likely removed" after 30 days with recovery-path-only cert; unenrolled at the 90-day deadline or on admin confirmation |
| 6 | Two key-custody models (host mount vs. encrypted copies per node) | One model: offline keys never on servers; online keys encrypted under a TPM- or passphrase-unlocked KEK, or on a hardware token, on every node |
| 7 | "About 25 tables" | Core tables listed; full list generated from migrations |
| 8 | Policy "YAML document" vs. JSON everywhere else | YAML or forms for authoring; signed as canonical JSON (RFC 8785) |
| 9 | Typo in open decisions | Fixed |
| 10 | Native Windows MDM "in phase 5" vs. "Later" | After v1 |

## 14. Open decisions that affect the architecture

- Is one connected staging machine allowed, or is every site fully air-gapped?
- Which Android devices: Google-certified, rugged or AOSP builds?
- Which sites, if any, may reach Google and use AMAPI mode, and is Android Enterprise programme registration needed?
- Windows: agent only, or native MDM enrollment too (after v1)? The owner asked on 30 Nov 2026 to support MS-MDE2 and MS-MDM where feasible; the design is in `PLAN.md` "Native Windows MDM". Still open: when it is scheduled, and whether WNS push may be offered at sites with internet access.
- First-run setup and recovery in the web admin (`PLAN.md` "First-run setup, recovery and system status in the web admin"): offline keys made and used in the admin's browser (WebAssembly keytool) or only on an offline laptop; default KEK unlock at restart; upgrades as payloads in the data volume.
- Identity: built-in users only, or AD/LDAP/OIDC? (An on-prem IdP is needed for OIDC at air-gapped sites.)
- Expected fleet size, which sizes nodes and edge caches and decides whether clustering is needed at go-live.
- Hardware tokens: which PKCS#11 devices to support for the policy key and trust root ceremonies.
- Remote assistance (`PLAN.md` "Remote assistance (Apache Guacamole)"): decided 1 Dec 2026: a plugin with `guacd` in the layered default image, Tailscale or Headscale as a second route with mesh records per device, optional recording locally or on a mapped path, and Rust engines (`mdm-guac` for `guacd`, `mdm-mesh` for Headscale) in phase 17 with the C/Go ones as interim and fallback. Taken as recommended unless the owner says otherwise: the console as the Guacamole client, our own Rust VNC helper on Windows, consent rules, Android view-only first.
