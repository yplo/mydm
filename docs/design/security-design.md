# Security design

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The MDM can run code as admin on every device, so a compromised server is a compromised fleet. These controls are part of v1, not later hardening.

- **Device identity:** each device gets a client certificate from the MDM's own CA at enrollment. All agent traffic uses mutual TLS.
- **Enrollment tokens:** one-time, expiring, tied to a device group. A leaked token can enroll one device, not many.
- **Two trust hierarchies, kept apart:** the built-in CA hierarchy (offline root, online intermediates) signs certificates. A separate Ed25519 hierarchy signs everything devices act on: an offline trust root signs a key manifest naming the policy key (hardware token recommended), the online command key and the offline release key, each limited to its own payload types (see Key inventory and rotation).
- **Every key rotates:** each key has a version, a lifetime and a tested rotation path, routine or emergency, that doesn't strand devices.
- **Signed everything:** policies, content bundles and agent updates are all signature-checked by the agent before use.
- **Admin access:** role-based permissions with scopes, MFA for the console, and approval by a second admin for sensitive actions (see Role-based access control for admins).
- **Audit log:** append-only, with each entry hash-chained to the previous one so tampering is detectable.
- **Secrets on devices:** Wi-Fi passwords and recovery keys are encrypted for the target device only; BitLocker and LUKS recovery keys are escrowed to the server.
- **Supply chain:** pin dependencies, build agents reproducibly, and sign release binaries.
- **Quiet to strangers:** callers without a credential get a bare 404 on everything but the public paths, failed sign-ins and enrollments are rate limited per address, repeat offenders are banned, and internal APIs answer only registered clients (see Quiet answers to unrecognised traffic).

**Certificate pinning (optional):**

By default, agents trust only the MDM's own CA when they connect to the server, so no other certificate authority can intercept them. Pinning can be turned off where the server needs a publicly trusted or corporate certificate.

| Mode | Agent trusts for server connections | Use when |
| --- | --- | --- |
| Pinned (default) | Only the pinned MDM CA certificate(s) | Normal offline deployments with the MDM's own CA |
| System trust | Any certificate the OS trusts, with hostname check | Server uses a public certificate (for example Let's Encrypt) or a corporate PKI |
| System trust + pin | OS trust, and the chain must also include a pinned CA | Corporate PKI, but only one specific issuing CA allowed |

- **Where it applies:** HTTPS sync and fallback polling, MQTT, enrollment, the company portal and edge caches, on all platforms.
- **Set per group:** a server-wide default, overridable per device group through a signed `server_trust` policy setting.
- **Downgrade protection:** switching a group from pinned to system trust needs the owner role and a second admin's approval, and is logged.
- **Rotation:** a pin set holds the current and the next CA hash, pushed in a signed policy before the CA changes, so devices don't lose contact during rotation.
- **Still protected without pinning:** devices still present client certificates (mTLS), and every policy and command is still checked against the tenant's Ed25519 signing keys. An attacker with a valid server certificate still can't forge policies or commands. Pinning adds protection for the connection itself and for enrollment.
- **Proxies:** a proxy that inspects TLS breaks mutual TLS. Device traffic must bypass inspection whichever mode is used.
- **Android enrollment:** the `ca_sha256` value in the QR is optional. With it, the agent pins your CA from the first connection; without it, the server must have a certificate the phone already trusts.
- **Outbound connections:** the same optional pin can be set for the identity provider, LDAP and each webhook target.

## Quiet answers to unrecognised traffic

Owner's request, 2 Dec 2026: the server says nothing useful to callers it doesn't recognise, bans repeat offenders like fail2ban, and only registered clients reach the internal APIs. Built on branch `feature/quiet-api` (`mdm_http::guard`, `mdm_db::bans`).

**Bare 404 for strangers.** A request to the admin API (`/api/v1`) without a bearer credential, or to the device API (`/device/v1`) with neither a bearer credential nor a client certificate, gets `404` with no body and no MyDM headers. The answer is the same whether the route exists or not and whatever the method. The gate runs before routing (`mdm-api` `authenticate`, `mdm-device` `device_gate`), and both nested routers have their own fallback, so unknown paths go through the gate too. A wrong credential still gets `401` on every path, known or not: the console uses it to go back to sign-in, and agents use it to start certificate recovery. A presented client certificate counts as a credential, so expired-certificate recovery keeps working. `405 Method Not Allowed` (which lists methods in `Allow`) becomes the bare 404 everywhere, and `Allow` is removed from fallback answers. Open as before: `/api/v1/auth/*`, `/api/versions`, `/healthz`, the console's static files, `/device/discovery`, `/device/v1/enroll`, `/device/v1/recover/*` with a client certificate, install scripts and agent packages, CRLs, network boot and the WSUS endpoint.

**No answer at all** (owner, 2 Dec 2026): the setting `protection.answer` (Owner) chooses what those callers and banned addresses get: `drop` (default) closes the connection without sending a byte, `not_found` sends the bare 404. The services are served by `mdm_http::serve` (and the TLS listener through `mdm_http::serve::service`) instead of `axum::serve`: a response marked `guard::Silence` makes the connection's service fail, and hyper then closes the connection without writing (HTTP/1) or resets the stream (HTTP/2). Behind the supervisor, `mdm-api` answers the internal hop with the 404 and the header `Mdm-Quiet: drop`; the supervisor removes the header and drops its client's connection, rather than taking a closed connection as the API being down. Trade-off: behind a site's own reverse proxy a dropped connection becomes `502 Bad Gateway`, which itself tells a scanner something is there, so such sites choose `not_found`; a dropped connection also looks like a network fault to a confused but legitimate client (use a diagnostics key). The supervisor's own few routes (`/system/v1/resources` without a sign-in, unknown methods) answer the bare 404: it has no database to read the setting from.

Older agents: they always send a credential or a certificate to the routes that need one, so nothing changes for them (rule 5). Only callers with no credential see the change.

**Rate limits per client address** (token buckets in each process; IPv6 per /64; settings `protection.*`, Owner):

| Class | Routes | Counts | Default | Over the limit |
| --- | --- | --- | --- | --- |
| Sign-in | `/api/v1/auth/login`, `/login/verify`, `/api/v1/auth/command-line/token` (a wrong secret), `/oidc/callback`, the SAML ACS `/api/v1/saml/acs`, the sign-in broker page `/s/<code>` and its `/login` and `/decision` (unknown codes are probes), the first-run wizard's `POST /api/v1/setup/wizard`, `/setup/wizard/code` and `/setup/wizard/internet` (wrong setup codes) | failed attempts only | 20 a minute | `429` with `Retry-After`, then a ban |
| Enrollment | `/device/v1/enroll`, `/device/v1/recover/*`, `/device/v1/enroll/signin-requests` and its polls | failed attempts only | 30 a minute | `429` with `Retry-After`, then a ban |
| Public | `/device/discovery`, `/api/v1/auth/command-line` (`mydmctl login --sso`), `/mdm/install.*`, `/mdm/byod`, `/mdm/byod/app.apk`, `/pki/ca/<id>`, `/pki/crl/<id>`, `/api/versions`, `/api/v1/auth/branding`, `GET /api/v1/setup/wizard` (only while a new installation waits for setup), `/api/v1/openapi.json` (the public part without a valid credential; with one, what the caller's role may call), `/auth/oidc`, `/auth/oidc/login`, `/auth/saml/login`, `/api/v1/saml/metadata` | every request | 300 a minute | `429` only, never a ban (a rollout behind one NAT) |
| Probes | bare 404s and wrong credentials | every one | 30 a minute | a ban |

Successful sign-ins and enrollments never count, so a mass rollout behind one NAT is never slowed. 0 turns a limit off.

**Bans (fail2ban-style).** Going over a sign-in or enrollment limit, or the probe limit, is a strike. Each strike bans the address: the first for `protection.ban_minutes` (15), each further one twice as long as the one before, up to `protection.ban_max_hours` (24). Strikes are forgotten after `protection.forget_hours` (24) without a new one. A banned address gets the bare 404 for every route of `mdm-api` and `mdm-device`. Bans live in PostgreSQL (`address_bans`, server-wide since a ban is decided before any tenant is known; migration `20261202000140`), so both services share them; each process re-reads the list every 10 s. Never banned: loopback and the `protection.allowlist` ranges (`Kind::AddressList`, validated on save). Every ban is audited (`address.banned`, actor `system`, default tenant) and logged as one line, `MDM-BAN client=<address> reason=<login|enroll|probe> strikes=<n> until=<time>`, which `deploy/fail2ban/` turns into a host firewall ban for sites that run fail2ban. `protection.ban` off: limits only delay.

**Banned clients in Settings.** The Settings page lists them under "Unrecognised traffic and bans" (address, reason, ban count, banned until, last strike) with **Unban**; `GET /api/v1/blocked-addresses` (`setting.view`), `DELETE /api/v1/blocked-addresses/{address}` (`setting.edit`: Owner and Admin; audited `address.unbanned`; forgets the strikes); `mydmctl bans list|unban`.

**Forged proxy headers** (owner, 2 Dec 2026): a request that carries a header only a proxy may set (`Forwarded`, `X-Forwarded-For`/`-Host`/`-Proto`/`-Port`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Mdm-Internal-Key`, `Mdm-Spoofed`; `guard::PROXY_HEADERS`) from a peer that isn't a trusted proxy gets the quiet answer on every route, public ones included, and counts as a probe against its real address, even with a diagnostics key. The supervisor checks its own clients the same way: its `/system/v1/*` routes answer the bare 404, and a proxied request is passed on without the forged `X-Forwarded-For` and flagged with `Mdm-Spoofed: 1` (removed when a client sends it), so `mdm-api` answers quietly. A site with a reverse proxy or load balancer in front lists it in `MDM_TRUSTED_PROXIES`, or every request through it would be refused.

**Client address.** The connection's peer, or, when the peer is a trusted proxy (loopback, i.e. the supervisor, or `MDM_TRUSTED_PROXIES`), the right-most `X-Forwarded-For` entry that isn't itself trusted.

**Internal APIs: only registered clients.**

| Internal API | Who may call it | How it is locked down |
| --- | --- | --- |
| `mdm-api`'s internal listener (`MDM_API_INTERNAL_LISTEN`, 127.0.0.1:8079) behind the supervisor | the supervisor only | The supervisor makes a fresh random key at every start and passes it to `mdm-api` only (`MDM_INTERNAL_KEY`); it adds the key (`Mdm-Internal-Key`) to every proxied request and drops any copy a client sent. Without it, every route answers the bare 404, so another process on the host can't reach the API around the supervisor or forge `X-Forwarded-For`. |
| Supervisor health port (`MDM_SUPERVISOR_LISTEN`, 127.0.0.1:8090) | `/healthz`: anyone who can reach it (container health check); `/status`: loopback only | Bound to loopback by default; `/status` (services, restarts, exits) answers the bare 404 to any other peer even if the port is bound wider; other paths the bare 404. |
| `/system/v1/resources` on the console port | a signed-in admin | The supervisor checks the caller's bearer credential against `/api/v1/me`; anyone else gets the bare 404. `/system/v1/status` and `/system/v1/events` stay public on purpose: the status page shows them before anyone can sign in, and they carry only the state and progress messages. The server's version is in `/system/v1/status` only for a caller whose bearer credential the API accepts (and, for the older host updater, after an approved host update until it reports, 15 minutes at most), and never in the event stream. |
| MQTT broker (`mdm-broker`, 8883) | enrolled devices | Mutual TLS with a device certificate from the device identity CA; per-device topic ACLs. Unchanged. |
| PostgreSQL | the services | Not published by `deploy/compose.yml`; `mdm-device`, `mdm-broker` and `mdm-staging` log in with roles of their own that reach only the tables they need ([design](database-roles-per-service.md)). Unix sockets with peer-UID checks remain planned (ARCHITECTURE.md). |

**Diagnostics keys for admins.** To test the API by hand: `MDM_DIAGNOSTIC_KEYS` (comma-separated, at least 32 characters each, several at once so a key rolls) and the header `Mdm-Diagnostics: <key>`, accepted only from loopback or the allowlist. With a valid key the quiet answers become the normal ones (`401` with a reason for a missing credential, `405` with `Allow`) and the address is never limited or banned. A diagnostics key grants no access: calls still need a bearer credential (a bootstrap token from `MDM_ADMIN_TOKENS`, an API token made on the console's Access page, or `mydmctl login`). Its use is logged and audited (`diagnostics.used`, at most once an hour per key per process); the key itself is never logged. For simply calling the API, `mydmctl` or an API token is the better tool; the diagnostics key is for seeing why a request fails.

Trade-offs: a missing token now looks like a wrong URL (use a diagnostics key, or the debug log: `RUST_LOG=mdm_http=debug` logs every unrecognised request and every 429); an admin's own typos to unknown `/api/v1` paths count as probes (put the admins' network on the allowlist); bans are per address, so a NAT many devices share should be on the allowlist (many agents with a credential the server no longer knows would otherwise add up to probing).
