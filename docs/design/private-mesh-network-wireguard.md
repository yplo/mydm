# Private mesh network (WireGuard)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Tailscale and Headscale details in the MDM (owner, 1 Dec 2026)](#tailscale-and-headscale-details-in-the-mdm-owner-1-dec-2026)
- [Rust instead of Headscale (owner, 1 Dec 2026)](#rust-instead-of-headscale-owner-1-dec-2026)
<!-- toc:end -->

Yes, this is feasible without writing a VPN from scratch. Run [Headscale](https://github.com/juanfont/headscale) (open-source Tailscale control server) next to the MDM, use the open-source Tailscale clients, and let the MDM own every setting.

| Option | What you build | Effort | Verdict |
| --- | --- | --- | --- |
| Headscale + Tailscale clients | MDM integration only: keys, ACLs, DERP map, client config | 3–4 weeks | Recommended |
| NetBird self-hosted | Same integration against NetBird's API | 3–5 weeks | Good alternative, own relay instead of DERP |
| Own mesh in Rust (boringtun + custom coordination and relay) | Key exchange, NAT traversal, relay, clients for 3 OSes | 4–6+ months | Only if you must own everything |

**How the MDM drives it:**

1. **Enrollment:** the MDM creates a matching Headscale user for the device owner and a one-time pre-auth key tagged with the device's groups.
2. **Client config:** the MDM installs the Tailscale client from its own app catalog and writes its system policies: `LoginURL` points at your Headscale, `AuthKey` joins the device with no user action. Windows reads these from the registry under HKLM\\SOFTWARE\\Policies\\Tailscale; Android reads them from a managed configuration, which the device-owner agent can set; Linux uses a policy file. [Tailscale system policies](https://tailscale.com/docs/features/tailscale-system-policies)
3. **Access rules:** the MDM turns user groups and device groups into Headscale ACLs, so moving a user between groups changes network access too. ACLs are versioned and signed like any other policy.
4. **Removal:** retiring or wiping a device in the MDM expires its Headscale node immediately.

**DERP relays, two modes, set in the console:**

- **Built into the MDM:** turn on Headscale's embedded DERP server, served from the MDM host. It needs HTTPS and a UDP port for STUN. [Headscale DERP docs](https://github.com/juanfont/headscale/blob/main/docs/ref/derp.md)
- **Additional DERP hosts:** admins add relay hosts (name, region, hostname, ports) in the MDM console. The MDM serves the merged DERP map as JSON at its own URL, and Headscale loads it from there, so the MDM stays the single source of truth. Tailscale's public relays are left out by default for a closed network.
- **Relay security:** keep client verification on, so only your own devices can use the relays.

**Fits the offline design:** on the local network, devices connect directly and no relay is used. Relays only matter for devices off-site. Remote devices can also reach the MDM itself over the mesh, so the server never needs a public port except DERP.

**Additions to the rest of the plan:**

- Docker: `headscale` and `tailscaled` ship in the `mesh` layer of the default `mdm` image (see "Remote assistance (Apache Guacamole)" → "Plugin and image layers") and are started by the supervisor when the mesh is on; an external Headscale or Tailscale's own service works too. The embedded DERP relay covers most sites, and extra relay hosts run a small `derper` only where needed.
- Database: `mesh_controls`, `mesh_nodes`, `mesh_preauth_keys`, `mesh_acl_versions` (below) and `derp_relays` (region\_id, hostname, ports, enabled).
- Test early: whether the Tailscale client applies system policies the same way against Headscale as against Tailscale's own service. Tailscale documents system policies as a paid-plan feature on its service; behavior with Headscale needs checking.

## Tailscale and Headscale details in the MDM (owner, 1 Dec 2026)

The MDM keeps, for every tenant, which mesh it uses and, for every device, which node on it belongs
to that device, so remote assistance, the console and retirement can rely on it.

- **Control server, per tenant** (`mesh.mode` on the Settings page): `off` (default);
  `headscale_builtin` (the supervisor runs `headscale` from the image, data in the `headscale`
  volume, embedded DERP); `headscale_external` (its URL and an API key); `tailscale` (Tailscale's own
  service: tailnet name and an OAuth client). Tailscale's service is on the internet, so its API is
  called only from `mdm-staging` in connected mode (like feeds), never from the server role;
  offline-only installs use Headscale. API keys and OAuth secrets are KEK-sealed secret settings with
  a `kid`, two valid during a change (rule 2), in the key inventory; the Headscale API key is rolled by
  making a new one through the API and expiring the old one after the overlap.
- **Per device: `mesh_nodes`**: device, control server, node ID, node name and hostname, node key
  and machine key (public keys only; private keys never leave the device), mesh IPv4 and IPv6, tags,
  mesh user, client version and OS, online, last seen, direct or relayed (and through which DERP
  region), key expiry, the pre-auth key that registered it, and a state (`pending`, `joined`,
  `mismatch`, `expired`, `removed`). One row of current state per node, updated by upsert; changes go
  to the inventory change history like other inventory.
- **How a node is tied to a device**, checked from both sides:
  1. **Joining:** the agent fetches a one-time pre-auth key over its mTLS device API
     (`GET /device/v1/mesh/join`; single use, 1 hour, tagged with `tag:mdm-device` and the device's
     group tags, bound to this device). It is never put in a policy (policies are signed, not
     encrypted), never logged, and stored only as a hash with the control server's key ID
     (`mesh_preauth_keys`). The client's login server and options still come from the signed policy.
  2. **The agent reports** a new optional inventory section `mesh` (from `tailscale status --json`:
     node key, IPs, login server, tailnet, online, current path), so the device itself says which node
     it is.
  3. **The server reconciles** with the control server's API (Headscale node list; Tailscale devices
     API through staging) every few minutes: a node whose key matches a device's report is `joined`;
     a key mismatch, a node registered with a device's pre-auth key that the device doesn't report,
     or a node with `tag:mdm-device` that no device claims is flagged on the console **Mesh** page and
     audited, and remote assistance won't use the mesh route to it.
  4. **Android:** the Tailscale app gets its settings as a managed configuration; the DPC can't read
     its status, so Android nodes are tied by their pre-auth key and hostname only and marked so.
- **Lifecycle:** group changes update the node's tags through the API; retiring, wiping or
  unenrolling a device deletes its node on the control server and marks the row `removed` (audited);
  tagged nodes don't expire on Headscale, and on Tailscale the MDM re-keys before expiry with a new
  pre-auth key.
- **The server as a node:** with the mesh on, the supervisor runs `tailscaled` in the container as
  `tag:mdm-server`, recorded in `mesh_nodes` with role `server`. It needs `/dev/net/tun` and the
  `NET_ADMIN` capability (documented in the Compose file) for `guacd` to reach mesh addresses; without
  them `tailscaled` runs in userspace mode, the Settings page says the mesh route is unavailable and
  sessions use the tunnel.
- **ACLs:** generated from device groups and stored as insert-only versions (`mesh_acl_versions`,
  hash, who pushed it), pushed to Headscale (policy API, or the policy file for the built-in one) or
  to Tailscale's ACL API; always including the rule that only `tag:mdm-server` reaches
  `tag:mdm-device` on the remote assistance ports.
- **Console:** a **Mesh** page (control server status, nodes with their devices, unmatched nodes,
  DERP relays, ACL versions) and a mesh section on each device page (IPs, online, direct or relayed,
  client version, expiry).
- **Older agents** (rule 5): the `mesh` inventory section is optional; a device without it shows
  "not reported", is never non-compliant, and gets only the tunnel route.
- **RBAC and audit:** `mesh.view` (all roles except Read-only), `mesh.manage` (Owner, Admin);
  control server credentials are Owner-only (`setting.edit_security`). Node created, matched, flagged
  and removed, tags changed, pre-auth key issued, ACL pushed and credentials rotated are all audited.

## Rust instead of Headscale (owner, 1 Dec 2026)

The owner asked for a Rust Headscale as well. What exists (checked 1 Dec 2026; to be confirmed
again before the work starts):

- **No Rust implementation of a Tailscale-compatible control server is known.** Headscale (Go,
  BSD-3) is the only open one in wide use, and it follows Tailscale's control protocol by reading
  the open-source client, since Tailscale doesn't publish it as a stable specification (Noise-based
  "ts2021" transport, map requests and responses, capability versions that change with client
  releases).
- Rust building blocks exist for the data plane: `boringtun` (Cloudflare, BSD-3, WireGuard in
  userspace) and other Rust WireGuard projects (their control protocols aren't Tailscale's).
- Devices keep the official Tailscale clients either way (Go, BSD-3; the Android app is Tailscale's
  own). Only the control server and the DERP relay could be Rust.

**Plan:** phase 16 uses Headscale from the `mesh` layer (or an external Headscale or Tailscale),
driven only through its API, behind a `MeshControl` interface in the `mesh-vpn` plugin, so
nothing else in the MDM depends on Headscale. Phase 17 adds **`mdm-mesh`**, our own Rust control
server, with Headscale's source as the reference: Noise transport, node registration with pre-auth
keys, map responses (peers, DNS, DERP map, packet filter from the ACLs), key expiry, and a Rust DERP
relay (the DERP protocol is small). Because `mdm-mesh` lives inside the MDM, node records, tags and
ACLs come straight from the database, with no API sync and no second store. Exit test: current
Tailscale clients on Windows, Linux and Android join, find each other directly and through the
relay, the remote assistance mesh route works, and a CI job tests against every Tailscale client
release the MDM supports (current and two older), so a new client release that changes the protocol
is caught before devices update. `mesh.mode` gains `builtin` (Rust); `headscale_builtin` stays until
`builtin` has passed a pilot. Risk: Tailscale can change its protocol at any time; Headscale absorbs
that work today, and with `mdm-mesh` we would. That is why Headscale stays the fallback.
