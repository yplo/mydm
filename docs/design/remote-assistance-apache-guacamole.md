# Remote assistance (Apache Guacamole)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Plugin and image layers](#plugin-and-image-layers)
- [Rust instead of `guacd` (owner, 1 Dec 2026)](#rust-instead-of-guacd-owner-1-dec-2026)
- [How the pieces fit](#how-the-pieces-fit)
- [Asking for help and consent](#asking-for-help-and-consent)
- [Per platform](#per-platform)
- [Recording and audit](#recording-and-audit)
- [RBAC and settings](#rbac-and-settings)
- [Versions, keys and older agents](#versions-keys-and-older-agents)
- [Database](#database)
- [Delivery](#delivery)
- [Decisions](#decisions)
<!-- toc:end -->

Planned 1 Dec 2026 at the owner's request; nothing built yet. A device user asks IT for help from
the tray (beside **Request admin rights…**), or a helpdesk admin offers it from the device page, and
the admin then sees or controls the desktop in the web console through Apache Guacamole's `guacd`,
over RDP, VNC or SSH. Contract: `docs/contracts/v1.md` §22 (to be written and approved before code);
settings `desktop.remote_assistance@1` and `android.remote_assistance@1`.

Owner's answers (1 Dec 2026): remote assistance is a **plugin** (`remote-assist`), shipped by default
in a **layered `mdm` image** that already contains `guacd`; **Tailscale or Headscale** is a second
route to devices, and the MDM stores and associates every device's mesh details ("Private mesh
network" → "Tailscale and Headscale details in the MDM"); **recording is optional** and is kept
either locally or on a mapped container storage path chosen in the admin UI. The other
recommendations stand unless the owner says otherwise (see Decisions at the end of this section).

## Plugin and image layers

- **Plugin `remote-assist`** (see Plugin modules). Server half: the routes `/api/v1/remote/*` and
  `/device/v1/remote/*`, tables prefixed `remote_`, the permissions `remote.*`, the server settings
  `remote.*`, the recording clean-up job and the console page, all registered from the plugin
  manifest. Agent half: the cargo feature `remote-assist` in `mdm-agent` (tunnel, consent, one-time
  accounts, protocol servers) with its session helper, and an Android module in the offline flavour.
  Manifest dependencies (Dependency checks and automatic setup): on the server, `guacd` answering on
  `127.0.0.1:4822`; on devices, an RDP server (Windows Pro and up), OpenSSH server, `x11vnc` or
  `xrdp` (installed from the MDM's own mirror only when the policy sets `install_servers`). The
  plugin is off until an Owner or Admin turns on `remote.enabled` in **Settings**; while it is off
  its routes answer `404 {"error":{"code":"plugin_disabled"}}`, the supervisor doesn't start `guacd`
  and agents report the setting types `unsupported`.
- **Layered image** (`deploy/Containerfile` stages; every stage `FROM` the one before, so the
  layers below are shared and pulled once):

  | Stage and tag | Adds | Started by the supervisor |
  | --- | --- | --- |
  | `base`, `mydm/mdm:<version>-base` | Today's image: supervisor, Rust services, console | always |
  | `remote` | `guacd` built in a `guacd-build` stage from the Apache Guacamole server release tarball (pinned by SHA-256) on the same Debian release, with only its runtime libraries: FreeRDP, libvncclient, libssh2, Pango and Cairo for the SSH terminal, libwebp | `guacd`, as Unix user `guacd`, only while `remote.enabled` is on |
  | `mesh`, `mydm/mdm:<version>` and `latest` (**default**) | `tailscaled` / `tailscale` and `headscale` static binaries (BSD-3), pinned by hash | `headscale` when `mesh.mode` is `headscale_builtin`; `tailscaled` when the server joins the mesh |

  The default tag carries everything, so remote assistance and the mesh are a setting away; the
  `-base` tag is for sites that want the smallest image and none of the C code. Compose stays one
  `mdm` container plus PostgreSQL (no `guacd` container). CI builds and tests both tags; the image
  test checks that `guacd -v` reports the pinned version. Upgrading `guacd` is a new image release
  in the signed offline bundle, like every other component.
- **`guacd` inside the container:** listens only on `127.0.0.1:4822`, never published. `guacd` only
  speaks TCP, so other services in the container could reach it, but it holds no credentials of its
  own: every connection needs the credentials `mdm-api` hands it for one session. Recording files
  go to the recording store (see Recording and audit).

## Rust instead of `guacd` (owner, 1 Dec 2026)

The owner asked for a Rust port of Guacamole or a Rust Guacamole library instead of the C `guacd`.
What exists (checked 1 Dec 2026; licences and activity to be confirmed again at the spike):

| Project | What it is | Fit |
| --- | --- | --- |
| `rustguac` (sol1, Apache-2.0) | A Rust web front end that relays the Guacamole protocol between browsers and `guacd` | Not a `guacd` replacement: it still needs the C `guacd` behind it. Useful as a reference for the relay `mdm-api` does |
| `guacamole-client` crate | Client for the Guacamole web application's REST API | Not relevant (we don't run the web application) |
| IronRDP (Devolutions, MIT/Apache-2.0) | RDP client and server libraries in Rust, including NLA/CredSSP and a WebAssembly web client | The RDP back end |
| `russh` (Apache-2.0) | SSH client and server in Rust | The SSH back end; certificates through `ssh-key` |
| VNC (RFB) | Small, documented protocol (RFC 6143); Rust client crates exist but are young | Write our own RFB client; we write an RFB server for the Windows helper anyway (D3) |

**There is no Rust port of `guacd`.** The Guacamole protocol itself is documented and simple (text
instructions over one stream: handshake, `size`, `img`/`blob` for screen updates, `key`, `mouse`,
`clipboard`, file streams), so the plan is our own Rust service **`mdm-guac`** that speaks it to
`guacamole-common-js` in the console, with one back end per protocol:

- **VNC** first (own RFB client; screen updates encoded as PNG or WebP tiles for the browser),
- **SSH** next (`russh` with the session certificate, a terminal emulator crate such as `vt100` or
  `alacritty_terminal`, glyphs drawn with a pure-Rust font rasteriser),
- **RDP** last (IronRDP's client, its bitmap updates re-encoded as image tiles; clipboard and file
  transfer through IronRDP's virtual channels).

`mdm-guac` writes recordings in the Guacamole format itself (the instruction stream it sends), so
playback in the console is unchanged. It runs under the supervisor as its own Unix user on a Unix
socket that only `mdm-api` may connect to (peer-UID check, which the TCP-only C `guacd` can't offer),
and it holds credentials only for the session it serves.

**How we get there:** `mdm-api` talks to a `GuacEngine` interface with two implementations, the C
`guacd` in the `remote` image layer and `mdm-guac`, chosen per protocol by the server setting
`remote.engine.<vnc|ssh|rdp>` (`guacd` or `rust`). Phase 16 ships on `guacd` so the feature exists;
phase 17 builds `mdm-guac` protocol by protocol, each switched to `rust` once it passes the same lab
tests (Windows UAC session, Linux X11 and Wayland, SSH with certificates, recording and playback).
When all three run on Rust, the `remote` layer drops `guacd` and its C libraries and the image is
Rust-only again. If the owner prefers Rust from the start instead, phase 16 waits for phase 17's VNC
and SSH back ends (about 4–6 weeks more) and RDP follows later.

## How the pieces fit

```
browser (console)                 mdm container                          device
guacamole-common-js  --WSS-->  mdm-api /api/v1/remote/sessions/{id}/tunnel
                                  |  Guacamole protocol, 127.0.0.1:4822
                               guacd (remote layer of the mdm image, own Unix user)
                                  |  RDP / VNC / SSH to 127.0.0.1:<session port>
                               mdm-remote (tunnel endpoint)  <==WSS, mTLS==  mdm-agent
                                                                          |  127.0.0.1:3389 / :5900 / :22
                                                                       RDP, VNC or SSH server on the device
```

- **The console is the Guacamole client.** It embeds `guacamole-common-js` (Apache 2.0, bundled
  with the console, no CDN) for the display, keyboard, mouse, clipboard and file transfer. We do
  **not** run the Guacamole web application (Java, Tomcat, its own users and database): `mdm-api`
  speaks the Guacamole protocol to `guacd` itself, so sign-in, RBAC, scopes, approvals and the audit
  log stay the MDM's, and no second user database exists. The browser never learns a device
  credential: `mdm-api` passes it to `guacd` in the connect handshake.
- **Devices are reached through a reverse tunnel the agent opens**, never by the server connecting
  in. Devices sit behind NAT, at home or on networks the MDM can't route to, and the agent already
  holds a pinned mTLS connection to the server. On a signed `remote_session` command (pushed over
  MQTT, or picked up at the next poll) the agent opens one WebSocket to
  `/device/v1/remote/tunnel/{session_id}` with its device certificate and the session's single-use
  tunnel token, and splices it to one loopback port on the device. `mdm-remote` (interim inside
  `mdm-device`, like netboot, until the gateway exists) gives that stream a loopback port on the
  server for the session, and `guacd` connects there. No inbound firewall rule, port forward or VPN
  is needed on the device, and the RDP, VNC or SSH server on the device listens on loopback only
  where it can.
- **No pivoting:** the tunnel carries only one TCP stream to `127.0.0.1` and the one port the signed
  command names, checked against the protocols the device's policy allows. The agent never connects
  to another host for the server, so a compromised server can't use devices to reach the LAN
  behind them.
- **Mesh route (Tailscale or Headscale):** where the mesh is on and both the server and the device
  are nodes on it, a session can use it instead of the tunnel (`route`: `tunnel`, `mesh` or `auto`,
  per session, limited by the policy's `routes`). `guacd` connects to the device's mesh address,
  taken from the device's mesh record in the MDM ("Tailscale and Headscale details in the MDM"),
  never from the request. The agent starts the protocol server for that session only and binds it
  to its own mesh address, never to every interface, and the ACL the MDM writes lets only the
  server's node (`tag:mdm-server`) reach devices (`tag:mdm-device`) on the remote assistance ports.
  `auto` uses the mesh when the device's node was seen online in the last minutes and its record
  matches what the agent reports, otherwise the tunnel. The mesh gives direct WireGuard paths (less
  latency for screen traffic) and works where a site blocks the device's HTTPS to the MDM but lets
  the mesh through its relays. Plain LAN connections without the mesh stay out of scope.
- **Clusters:** a tunnel ends on one node. `remote_sessions.node` records which, and the API on any
  other node forwards the browser's WebSocket there (phase 10 work).

## Asking for help and consent

- **The user asks:** tray **Get help from IT…** (Windows, Linux; Android status screen **Get help**):
  what's wrong, how to reach them, and whether IT may only watch or also control. The tray sends it
  over `agent_local@1` (new action `request_assistance`, additive); the agent names the user from
  the socket connection (peer uid, pipe client token), never from a request field, as for admin
  rights, and forwards it to `POST /device/v1/remote/requests`. Requests queue on a new console page
  **Remote assistance** and on the device page, with a notification to the helpdesk (webhook or
  e-mail once phase 8 lands). The user sees "waiting for IT" in the tray and can cancel.
- **The admin connects:** from the request, or from the device page without a request (admin
  initiated). The admin picks the protocol and view or control, gives a reason (required, kept in the
  audit) and passes a fresh second-factor check (step-up, as for vault views). `mdm-api` creates the
  session and queues a signed `remote_session` command.
- **The device decides** (`ARCHITECTURE.md` §2): the agent checks the command against the held,
  verified `desktop.remote_assistance@1` setting (protocol allowed, control allowed, hours, unattended
  rules) and refuses with a reason otherwise.
- **Consent on the device:** with someone signed in, the tray shows "*Name* from IT wants to see
  your screen / control your computer: Allow, Deny", with the reason, for `consent_timeout_seconds`
  (default 60). Deny or no answer ends the session. A request the user made themselves still asks
  once, so they know the moment it starts. While a session runs the user sees a banner or coloured
  frame with the admin's name, **End now**, and on Android a persistent notification. The user can
  end it at any time; the agent closes the tunnel at once and reports it.
- **Unattended** (no one signed in, the screen locked, kiosks, servers): only if the policy says
  `unattended: when_nobody_signed_in` or `always`, and the admin holds `remote.connect_unattended`.
  The user still gets a notice at the next sign-in ("IT connected on … for … minutes").
- **Limits on every session:** `max_session_minutes` (policy, default 120), idle timeout (default
  15), an expiry on the command (default 10 minutes to be accepted), one session per device at a
  time, and the agent ends a session when its policy changes to disallow it or the device unenrolls.

## Per platform

| | Attended help (the user's own screen) | Separate session | Shell |
| --- | --- | --- | --- |
| Windows 10/11 Pro, Enterprise, Education | VNC from the agent's session helper (below) | RDP to the machine with a one-time account; on client Windows this locks out the console user, so only when nobody is signed in or they agree | SSH where OpenSSH Server is installed (optional feature) |
| Windows Home | VNC from the session helper | none (Windows Home has no RDP server) | as above |
| Linux, X11 | `x11vnc` on the user's display, loopback, one session | `xrdp` (separate session) | OpenSSH with short-lived certificates |
| Linux, Wayland (GNOME, KDE) | Desktop portal RemoteDesktop/ScreenCast (the desktop asks the user itself) through `gnome-remote-desktop` or KDE `krdp`/`krfb`, VNC or RDP on loopback | `xrdp` or GNOME's headless RDP | as above |
| Android, device owner | View: screen capture through MediaProjection (the system asks the user every session) into a small RFB server in the agent; control: through an accessibility service the user turns on (the DPC can allow it but can't turn it on) | none | none |
| Android, work profile; AMAPI mode | not offered (reported `unsupported`) | none | none |

- **Windows attended help:** Guacamole can't shadow a Windows console session (shadowing and
  Windows Remote Assistance use their own protocol extensions that FreeRDP doesn't drive), and
  connecting over RDP as the signed-in user takes their session over. So attended help needs a VNC
  (RFB) server on the user's desktop. The agent service starts a helper in the user's session for
  the length of the session only, on `127.0.0.1` with a one-time password. To see and answer UAC
  prompts (the secure desktop) the helper has to run as SYSTEM on the user's session's
  `WinSta0`, switching between the `Default` and `Winlogon` desktops; a helper started as the user
  sees a black screen during the prompt. Either we build this helper in Rust (DXGI Desktop
  Duplication for capture, `SendInput` for input, RFB with the usual encodings) or we ship an
  existing VNC server for the session only (D3).
- **Windows RDP:** the agent turns RDP on for the session only (`fDenyTSConnections`, NLA required),
  without any firewall rule since the tunnel arrives on loopback, and puts the values back
  afterwards. The account is a one-time local account `mdm-assist-<n>` made by the agent with a
  random password (in Remote Desktop Users, or Administrators when the admin asked for it and holds
  `remote.connect_admin`), written down before it is created and removed when the session ends,
  after a crash or a reboot, like a temporary admin grant. Its password goes to the server sealed to
  the session's one-time X25519 key, is held only in `mdm-api`'s memory to hand to `guacd`, and is
  never stored, logged or shown. Domain admins may instead type their own credentials into the RDP
  sign-in screen.
- **Linux SSH:** short-lived OpenSSH user certificates from a new **SSH user CA** key (role
  `ssh_user_ca`, Ed25519, `kid`, listed in the key manifest; rule 2). The policy writes
  `TrustedUserCAKeys` (current and next CA) and an `AuthorizedPrincipalsFile` mapping the session
  principal `mdm-session-<id>` to an account the policy names (or a one-time account, as on Windows).
  `mdm-api` makes a key pair per session in memory, has `mdm-signer` sign a certificate valid for
  5 minutes with that principal and the options `no-port-forwarding`, `no-agent-forwarding` and
  `no-X11-forwarding`, and hands it to `guacd`. The device never accepts a certificate whose principal
  doesn't match an open session it agreed to (`AuthorizedPrincipalsCommand` asks the agent).
- **Linux VNC and xrdp:** started by the agent for the session only, bound to loopback, with a
  one-time password; packages come from the MDM's own mirror, never the internet, and are only
  installed where the policy asks for them (`install_servers: true`).
- **Android:** last phase. MediaProjection consent can't be skipped, and control without an
  accessibility service isn't possible, so start with view-only plus the admin's pointer drawn on
  the user's screen as a guide.

## Recording and audit

- **Recording is optional** (owner, 1 Dec 2026). The server setting `remote.recording` is `off`
  (default), `per_policy` (the device's `desktop.remote_assistance@1` `record` decides) or `always`;
  an admin connecting may also tick **Record this session** where the setting allows it. `guacd`
  writes the session in the Guacamole protocol format, and SSH sessions also as a typescript; the
  user is told on the consent prompt and the session banner when a session is recorded.
- **Where recordings are kept**, chosen on the **Settings** page (`remote.recording_storage`):
  - `local` (default): `mdm-api` encrypts the finished file with a new data key wrapped under the
    KEK (versioned, `kid`, re-wrapped by the background job like every secret at rest), stores it in
    the content store by SHA-256 and deletes the plain file.
  - `path`: a directory inside the container that the admin maps to host or network storage
    (`volumes:` in Compose, `-v` in Podman, e.g. a NAS share mounted on the host), entered as
    `remote.recording_path`. To keep the admin UI from writing anywhere the service can, the path
    must sit under one of the roots in the environment variable `MDM_RECORDING_ROOTS` (default
    `/recordings`, the mount point the Compose file documents), must be a directory that exists,
    isn't a symlink out of the root and is writable by `mdm-api`; the Settings page shows the
    check, free space and the recordings it holds. Files are encrypted the same way by default
    (`remote.recording_encrypt`, Owner only, can turn this off for sites whose storage is encrypted
    and that want to play recordings with other tools), named by session ID, and listed in
    `remote_sessions` with their path and SHA-256 so a changed or missing file is reported.
  - Changing the storage applies to new recordings; existing ones stay where they are and keep
    playing back.
- **Playback and retention:** the console plays recordings back with guacamole-common-js's
  session-recording player from either store. Watching or downloading one needs
  `remote.recording_view`, a reason and a step-up, and is audited. Retention is
  `remote.recording_retention_days` (default 90, `0` = keep); the nightly cleanup deletes older
  recordings in both stores (audited). A recording that failed to write never stops the session; the
  console marks it and the audit says why.
- **Audit:** every request, cancel, decision, consent or refusal, start, end (who ended it and why),
  failed tunnel, account created and removed, certificate issued (with its serial), recording stored,
  viewed and deleted, in the hash-chained audit log with the admin, device, protocol, mode and
  reason. The agent also keeps its own record and reports it (`POST /device/v1/remote/events`), so a
  session the server lost track of still shows up.

## RBAC and settings

| Permission | Default roles | Allows |
| --- | --- | --- |
| `remote.view` | every role except Read-only | See requests, sessions and their audit |
| `remote.connect` | Owner, Admin, Helpdesk | Attended sessions (view, control) with the user's consent |
| `remote.connect_unattended` | Owner, Admin | Sessions with nobody signed in, per policy |
| `remote.connect_admin` | Owner, Admin | RDP or SSH with administrator rights on the device |
| `remote.recording_view` | Owner, Auditor | Play back and download recordings |
| `remote.manage` | Owner, Admin | End anyone's session, change the remote assistance server settings |

Device-group scopes apply as on every device route. Optional four-eyes for unattended or admin
sessions (`remote.approval: off|unattended|always`, Owner-only setting). Server settings in the
registry: `remote.enabled`, `remote.recording`, `remote.recording_storage`, `remote.recording_path`,
`remote.recording_encrypt`, `remote.recording_retention_days`, `remote.max_session_minutes`,
`remote.step_up`, `remote.approval`, `remote.default_route`.

`desktop.remote_assistance@1` (Windows and Linux): `enabled`, `user_can_request`, `protocols`
(`screen`, `rdp`, `ssh`, `session` for xrdp), `allow_control`, `consent` (`ask`, or `notify` for
shared kiosks), `consent_timeout_seconds`, `unattended` (`never` default, `when_nobody_signed_in`,
`always`), `max_session_minutes`, `idle_minutes`, `hours` (when connections are allowed),
`ssh_accounts`, `install_servers`, `routes` (`tunnel`, `mesh`), `record` (used when the server setting
is `per_policy`). `android.remote_assistance@1`: `enabled`, `user_can_request`,
`allow_control`, `max_session_minutes` (`x-amapi`: none). Neither is in `KEEP_ON_UNENROLL`: unenroll
turns everything it opened off again.

## Versions, keys and older agents

- New device API routes `/device/v1/remote/requests|tunnel/{id}|events`, new command types
  `remote_session` and `remote_session_end`, new local socket action `request_assistance`, new setting
  types: all additive in v1 (rule 1). The console offers remote assistance only for devices whose `mdm`
  inventory lists the capability `remote_assistance` (like `unenroll_keep_settings`); older agents
  show "agent too old for remote assistance" and are never counted as non-compliant (rule 5). An older
  agent that gets the setting anyway reports it `unsupported`.
- Keys and secrets with a `kid` and a rotation procedure, in the key inventory and the phase 9 drill:
  the SSH user CA (staged next/active with both in `TrustedUserCAKeys`), the recording data keys
  under the KEK, and the per-session X25519 keys and tunnel tokens (single use, minutes long, nothing
  to rotate, hashed at rest).
- The `guacd` image is versioned and upgraded in the offline bundle; `mdm-api` checks the Guacamole
  protocol version `guacd` reports and refuses an untested major.

## Database

`remote_requests` (device, user, text, mode wanted, state, created/decided), `remote_sessions`
(device, admin, request, protocol, mode, route (`tunnel` or `mesh`, and the mesh node used), state,
node, reason, started/ended, ended_by, recording store, path or SHA-256, and `kid`), `remote_session_events` (insert-only, from the server and the agent).
One row of current state per session, updated by upsert; events insert-only.

## Delivery

1. **Spike (about 1 week, lab):** the `remote` image layer with `guacd`, a console page with
   guacamole-common-js, `mdm-api` relaying the Guacamole protocol, RDP to the Windows 11 VM and SSH to
   the Ubuntu VM over the LAN. Checks: RDP and NLA over a loopback connection on Windows client SKUs,
   recording to the content store and to a mapped path, playback, image size of each layer.
2. **Tunnel and SSH (about 2 weeks):** contract §22, `remote_session` command, the agent's tunnel,
   `mdm-remote` in `mdm-device`, the SSH user CA and the policy pieces on Linux, consent in the tray,
   requests from the tray, console page and device section, RBAC, audit, recordings. Lab: Ubuntu and
   Rocky VMs behind NAT.
3. **Windows (about 2–3 weeks):** session helper with VNC (D3) including the secure desktop; RDP
   with the one-time account; lab on the Windows 11 VM (attended with a signed-in user, UAC prompt,
   unattended at the sign-in screen, crash and reboot cleanup).
4. **Linux desktops (about 1–2 weeks):** X11 `x11vnc`, Wayland through the portal on GNOME and KDE,
   `xrdp`; lab on a desktop VM.
5. **Android (about 2 weeks):** view-only MediaProjection RFB in the offline flavour, request and
   consent screens, then control through the accessibility service; emulator lab.
6. **Mesh route (about 2 weeks, with the `mesh-vpn` plugin):** the `mesh` layer, Headscale built in
   or external and Tailscale, device mesh records and matching, the server as a node, ACLs, the
   `mesh` and `auto` routes; lab with the Ubuntu VM on the mesh.
7. **Later:** file transfer limits per policy, clustering, four-eyes.

**Exit (phases 2–4):** a user on a NAT-ed Windows 11 VM asks for help from the tray, a Helpdesk admin
connects from the console after the user allows it, works through a UAC prompt, the user ends the
session from the banner, and the recording plays back for an Auditor; an Admin opens an SSH session
on a Rocky VM with a 5-minute certificate; every step is in the audit log; an older agent shows "too
old" and stays compliant.

## Decisions

- **D1, decided (owner, 1 Dec 2026):** a plugin, with `guacd` inside the default `mdm` image as a
  layer (no second container); a `-base` tag without it.
- **D2 (recommended, taken unless the owner says otherwise):** the console is the Guacamole client
  through `mdm-api`; no Guacamole web application.
- **D3 (recommended, taken unless the owner says otherwise):** our own Rust VNC helper on Windows,
  including the secure desktop, rather than a bundled TightVNC or UltraVNC.
- **D4 (recommended, taken unless the owner says otherwise):** consent always asked when someone is
  signed in; unattended only when nobody is and the policy allows it.
- **D5, decided (owner, 1 Dec 2026):** recording optional (off by default), kept in the content
  store or on a mapped storage path chosen in the admin UI.
- **D6 (recommended, taken unless the owner says otherwise):** Android in scope, view-only first.
- **Mesh, decided (owner, 1 Dec 2026):** Tailscale or Headscale as a second route, with the MDM
  storing and associating each device's mesh details.
- **Rust engines, decided (owner, 1 Dec 2026):** own Rust `mdm-guac` and `mdm-mesh` ("Rust instead
  of `guacd`", "Rust instead of Headscale"), built in a later phase (17); `guacd` and Headscale are
  the interim engines and the fallback. Open: ship phase 16 on `guacd` first (recommended), or wait
  for the Rust back ends.
