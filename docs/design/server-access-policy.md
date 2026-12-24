# Keeping devices able to reach MyDM

Spec, 21 Dec 2026, asked for by the owner with the untrusted device template ("create a policy that always allows the device to connect to mydm, via unhardened firewall rule, route, dns setting and certificate setting. Add this to default policies"). **Approved by the owner on 21 Dec 2026 ("Approve all"), with the recommended defaults; built on branch `feature/untrusted-template`.** It builds on [Built-in default policy per platform](default-agent-policies.md) and [Policy stacking and exceptions](policy-stacking.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [The setting `mdm.server_access@1`](#the-setting-mdmserver_access1)
  - [Dynamic or pinned addresses](#dynamic-or-pinned-addresses)
- [What the agent does, per platform](#what-the-agent-does-per-platform)
- [The built-in policy "MyDM connection"](#the-built-in-policy-mydm-connection)
- [Safety rules](#safety-rules)
- [Older agents and servers](#older-agents-and-servers)
- [Failure cases](#failure-cases)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions (recommended in bold)](#decisions-recommended-in-bold)
<!-- toc:end -->

## Why

A hardening policy, a firewall setting, a DNS change or a VPN can cut a device off from MyDM. After that, nothing can be fixed remotely, including the mistake that cut it off. The untrusted device template is the strictest policy MyDM has, so it needs a guarantee that the way back to MyDM stays open whatever else a policy does.

Today MyDM's root certificates already reach every device through the built-in **MyDM roots** policy, which is on every group. The firewall, name resolution and routes have no such guarantee.

## The setting `mdm.server_access@1`

A new setting type, so older agents report it `unsupported` (rule 5). The server fills every address at publish, never from the request, the same way it fills `approved_at`:

| Field | Filled from | Meaning |
| --- | --- | --- |
| `endpoints` | `MDM_PUBLIC_URL`, the device TLS listener, the broker (`MDM_BROKER_LISTEN` as devices reach it), the branch sites' edges, `MDM_SSO_DEVICE_URL` | Host names, ports and protocols the agent must reach (HTTPS and MQTT over TLS) |
| `addresses` | Per endpoint: its mode (`dynamic`, `pinned`, `both`), the addresses the server resolved, and the addresses an admin pinned | The IPv4 and IPv6 addresses behind each name (see below) |
| `hosts_entries` | Off unless an admin turns it on (see decisions) | Name to address pins for the agent's names |
| `routes` | Empty unless an admin enters them | Network, gateway and optional interface the agent's traffic must take |

### Dynamic or pinned addresses

(Owner, 21 Dec 2026: "This may need to be dynamically determined and or pinned".) Each endpoint has an address mode, set on the Settings page:

| Mode | Where the addresses come from | When they change |
| --- | --- | --- |
| `dynamic` (default) | The server resolves the endpoint's name, and the agent resolves it again on the device | The server checks every 15 minutes and republishes the policy when the set changes. The agent resolves before every round and after a failed connection, and updates its rules at once, without waiting for a new policy |
| `pinned` | Addresses an admin enters | Only when an admin changes them |
| `both` | Pinned addresses always, plus what resolves | As both of the above |

- The agent's own resolution only **adds** to what the signed policy names, and only addresses its name resolves to over the device's normal resolver. A resolved address is kept for the record's TTL and at least 24 hours after it was last seen, so a short DNS outage or a round-robin answer doesn't close the rule. Pinned addresses never expire.
- Where the platform can follow a name itself, the agent uses that too: Windows 11's firewall dynamic keywords (FQDN, with Microsoft Defender's network protection), and an nftables named set that the agent refills.
- Hosts entries, when turned on, use pinned addresses only, since a hosts entry for a dynamic address would freeze it.
- A name that resolves to a private address on one network and a public one on another works with `dynamic`. A server reached only by address (no name) is `pinned`.
- Choosing `pinned` for an endpoint whose address then changes cuts devices off until an admin fixes it. The Settings page warns when a pinned address no longer matches what the name resolves to on the server.

It carries no certificate: MyDM's roots stay in the **MyDM roots** policy, which already keeps them current on every device.

## What the agent does, per platform

| | Windows | Linux | FreeBSD | Android |
| --- | --- | --- | --- | --- |
| Firewall | Outbound allow rules for the agent's program to the endpoints, written to the **group policy store**, which Windows applies even where a policy turns local rules off (the untrusted device template turns them off on public networks) | An accept rule for the endpoints at the top of every `inet mydm_*` table that MyDM's own firewall setting writes. A drop in any nftables table wins over an accept in another, so the rule has to go in each of them. firewalld and ufw get a rich rule or `ufw allow out` through their own tools | A `pass out quick` rule in its own pf anchor, loaded before the `mydm` anchor | Nothing to open: Android has no firewall a device owner controls. An always-on VPN in lockdown mode gets the agent added to its allow list |
| Name resolution | Hosts file entries in a marked block, only when `hosts_entries` is on | The same, in `/etc/hosts` | The same | Private DNS that can't resolve the endpoints is reported, and the agent falls back to the addresses it learnt |
| Routes | `route add -p` for the entered routes | A NetworkManager route, or `ip route` with a systemd-networkd drop-in | `route add` and `static_routes` in rc.conf | Not supported (reported `unsupported` for that field) |

The agent also keeps the addresses from the last signed policy. When a name stops resolving it tries those addresses with the server's name for TLS, so a broken DNS server never cuts the device off on its own. Certificate pinning is unchanged.

## The built-in policy "MyDM connection"

- One more built-in policy per tenant, kept by the server like **MyDM roots**. It is put on **every group**, the default groups included, and on **Devices without a group**, at the **highest** priority (`+1000000`), so no policy an admin assigns can replace it. It also goes in the default policy of every platform, as asked.
- The server republishes it when an address changes (a new public URL, a new edge or a changed broker port), the same way `sync_roots` does for roots.
- Admins can't edit, unassign, archive or stack an exception on it (`policy::refuse_managed`). What they can change is on the Settings page: extra addresses, hosts entries on or off, and routes.
- Other firewall settings can't take precedence over it: the agent applies `mdm.server_access@1` first in every round and again after any firewall, network, VPN or group policy setting has applied (`plugins::apply_all` order), and checks the result.

## Safety rules

- The rules open **outbound** traffic only, only to MyDM's own endpoints, and on Windows only for the agent's own program. Nothing inbound is ever opened.
- A hosts entry or route is written only inside a block marked as MyDM's, and removed again on unenroll. Entries that someone else wrote are never touched.
- A route is applied only if the endpoint can still be reached afterwards. Otherwise it is undone and reported `failed`.
- Addresses come only from the signed policy and the server's own configuration, never from a device report.
- This is a security path (firewall and name resolution on every device) and needs the owner's review before merging.

## Older agents and servers

Older agents report the type `unsupported` and keep working as today (compliant). An older server never sends it.

**Before the policy is held.** A new server makes the policy only once its roots policy exists, and checks for it every minute until it has published it (`server_trust::spawn`). An older server never sends it. A device can therefore get a firewall setting before it holds this policy. To cover that, the agent notes the address and port of the server it enrolled with before each round (`server_access::note_own_server`): the address itself, or what the name resolves to on the device, keeping the last list when the name doesn't resolve. MyDM's nftables and pf rules keep that open until the policy's list arrives (`held_allow`), and again after undo. Windows needs nothing here: MyDM's firewall setting changes only the inbound default there, so outbound traffic to the server stays allowed. The policy's existence doesn't change the merge or the contract: it is an ordinary signed policy.

## Failure cases

- **No firewall tool** (no nftables, pf off): reported `not_applicable` with the reason, not `failed`.
- **A third-party firewall** (an EDR's own filter) blocks the agent: the agent can't override it. It reports `failed` with the product it found (`security_tools` inventory), and the console shows a warning on the device.
- **The server's names resolve differently inside and outside the LAN**: the admin adds both sets of addresses on the Settings page.

## Build steps and exit tests

1. Schema `mdm.server_access@1` (with `x-platforms` and `x-impact`), `mdm_core::server_access` (address checks and the marked blocks), the server-side stamp at publish, and the built-in policy with its sync. Tests in `mdm-device/tests/server_access_flow.rs`.
2. Agent plugins per platform, with the order in `apply_all`, and Android in `DpcBackend`. Unit tests with `FakeSys`.
3. Lab: the untrusted device template on the Windows 11 VM with outbound blocked by default, an Ubuntu VM with an `inet mydm_*` drop table and ufw, FreeBSD with a blocking pf rule, and the emulator with a lockdown VPN. Each one must still sync and take a command.
4. Settings page fields, guide (`docs/WEB-ADMIN.md` "Built-in policies"), `docs/os-support.json`, `docs/UPGRADING.md` (existing installs get the policy at the next start, nothing to do by hand).

## Decisions (recommended in bold)

1. Where it lives: **a built-in policy on every group at the highest priority, which includes the default groups** / only in the four default policies.
2. Address mode: **`dynamic` by default, `pinned` or `both` per endpoint** / pinned only.
3. Hosts entries: **off by default, turned on per installation** (a pinned address goes stale when the server moves) / on by default.
4. DNS: **no change to the device's DNS servers; the agent falls back to known addresses** / point the device at given DNS servers (this affects all its traffic).
5. Routes: **only routes an admin enters** / none.
