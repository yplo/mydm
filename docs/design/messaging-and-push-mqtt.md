# Messaging and push (MQTT)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


MQTT replaces cloud push services such as Firebase, so commands, messages and update signals reach devices with no internet. MQTT only carries small signals; policies and files are still pulled over HTTPS and signature-checked.

| Topic | Direction | Carries | QoS |
| --- | --- | --- | --- |
| `mdm/v1/{tenant}/dev/{device_id}/cmd` | Server → device | Signed commands: lock, wipe, sync now, reboot | 1 |
| `mdm/v1/{tenant}/dev/{device_id}/msg` | Server → device | Messages for the user, shown as a notification | 1 |
| `mdm/v1/{tenant}/grp/{group_id}/notify` | Server → group | "Policy v42 ready", "Update approved": device then pulls | 1 |
| `mdm/v1/{tenant}/dev/{device_id}/ack` | Device → server | Command results, message read receipts | 1 |
| `mdm/v1/{tenant}/dev/{device_id}/status` | Device → server | Online/offline, kept by the broker; offline set by last-will message | 1, retained |

- **Broker:** the `mdm-broker` service: a small MQTT 3.1.1 server of our own on the `rumqttc` packet codec (the ACLs are the point), with certificate auth and ACLs in our code. Load-tested at 2× the per-node target (see "Load spike" below); Mosquitto stays the fallback if a later load falls short.
- **Topic names:** every topic starts with a protocol version and the tenant (`mdm/v1/{tenant}/…`); see Versioned APIs and backward compatibility.
- **Auth:** devices connect with the same client certificate used for HTTPS. The broker ACL lets each device read and write only its own topics and its groups' notify topics.
- **Missed messages:** persistent sessions keep QoS 1 messages for offline devices. Every message also lands in the database, so a device catching up after days still gets it on its next sync, over MQTT or HTTPS.
- **Updates via MQTT:** when an app or OS update is approved for a ring, the server publishes to that ring's groups. Agents download from the edge cache, install in the maintenance window and report on `ack`.
- **Android:** the agent keeps the MQTT connection in a foreground service with a 5–15 minute keep-alive. Test battery impact on your models; Doze mode can delay delivery on idle phones.

**HTTPS fallback polling (all agents):**

MQTT is the fast path, not a requirement. Windows, Linux and Android agents all fall back to polling over HTTPS (same mTLS certificate) whenever MQTT is down, so firewalls that block port 8883 or a failed broker never cut a device off.

- **When it starts:** after MQTT has been disconnected for 2 minutes, or if MQTT never connects after enrollment.
- **What it calls:** `GET /device/v1/sync?cursor=…`, which returns the current policy revision, the current key manifest version, pending commands, pending messages and a new cursor. The agent pulls the policy only if the revision changed. Commands and messages are the same signed items MQTT would carry, so nothing is lost and nothing runs twice; the device acknowledges each by ID.
- **Healthy interval:** every 5 minutes while the server answers but MQTT stays down. Admins can set this per device group.
- **Back to MQTT:** the agent keeps retrying MQTT in the background and stops polling once it reconnects, after one final sync to close any gap.

**Exponential backoff, capped at 3 days:**

When the server can't be reached at all, both MQTT reconnects and HTTPS polls back off: the wait starts at 1 minute and doubles after each failure, with ±20% random jitter so a site's devices don't all retry together.

| Failed attempts in a row | Wait before next try |
| --- | --- |
| 1 | 1 minute |
| 4 | 8 minutes |
| 7 | about 1 hour |
| 10 | about 8.5 hours |
| 12 | about 34 hours |
| 13 and after | 3 days (cap) |

- **Reset:** one successful sync resets the wait to 1 minute.
- **Retry early:** a network change (new Wi-Fi, cable plugged in, VPN or mesh up) triggers an immediate attempt instead of waiting out the backoff. Agents listen for this through Windows network notifications, the kernel's own messages on Linux (netlink) and FreeBSD (routing socket), and ConnectivityManager on Android.
  - Built on Windows, Linux and FreeBSD on 22 Dec 2026 (`agent/mdm-agent/src/network.rs`); Android had it. The kernel is asked directly on Linux because servers often run without NetworkManager.
  - Addresses change all day on a container host, so only a new way to the server counts: the local address the system would use towards it is another one, or there was none before. The agent looks 2, 7 and 22 seconds after an event, waits up to 5 more seconds so a whole site doesn't come back at once, and passes on one change per 30 seconds at most.
  - A change ends the wait after a failed round, but not the wait a busy server asked for (`Retry-After`). The MQTT connection is always made again, since the old one would look alive for minutes.
  - Lab run on Linux, 28 Dec 2026 (`server/deploy/lab-linux-netchange-test.py`, agent as a systemd service in Ubuntu 24.04 and Rocky 10 containers): 15 of 15 checks. With the link down the waits grew (48 s then 100 s, 61 s then 122 s), an extra loopback address ended no wait, and with the link back the agent logged the change after 6 s and synced after 7 and 9 s, where its wait had about 109 and 146 s left. Not run there: moving the MQTT connection (no broker in that lab).
  - Lab run on Windows 11, 28 Dec 2026 (`server/deploy/lab-win-netchange-test.py`, server in mdm-labhost so the VM reaches it over its own adapter, agent run as SYSTEM): 5 of 5. With the adapter off for five minutes the waits grew (65 s then 108 s); once it was on again the agent logged the change after 5 s and synced after 7 s, where its wait had about 46 s left. FreeBSD is not run.
- **Policy keeps working:** during backoff the agent still enforces its last policy and fixes drift on its local timer. Reports and acknowledgements queue on the device and upload on the next success.
- **Android:** the poll runs as a scheduled background job, which Android may delay further in battery-saving modes. The foreground MQTT service is not needed while polling.
- **Server side:** the console shows each device's last check-in, its channel (MQTT or HTTPS) and current backoff. Devices silent for more than 3 days plus a margin are flagged as offline.

## Load spike

Phase 0 spike (5 Dec 2026, branch `feature/mqtt-load-spike`): **passed**. `server/deploy/lab-mqtt-load.sh [devices] [groups]` builds `mdm-api`, `mdm-broker` and the load tool (`server/services/mdm-broker/examples/load.rs`) in a rust container in Podman's WSL machine, bootstraps the lab PKI on its own database (`mdm_mqtt_lab`), starts the broker with a server TLS certificate and connects every simulated device over TLS with its own P-256 client certificate (looked up by SHA-256 in `issued_certs`, as for agents), subscribes it to its own `cmd` topic and its group's `notify`, keeps it alive with pings (60 s keep-alive, pings spread over 45 s), then sends a policy nudge to every group and 1,000 per-device commands in one commit. `… clean` drops the database, build volume and secrets.

The design target is 10,000 devices per node (Scalability), so the spike ran **20,000 devices** in 20 groups, release build, broker and load tool on the same 16-thread WSL machine over loopback:

| Measure | Result |
| --- | --- |
| Connections (mTLS, CONNECT, SUBSCRIBE) | 20,000 of 20,000, none failed, none dropped in a 120 s hold |
| Connect storm (500 handshakes in flight) | 28.9 s for all, 693 per second; latency p50 710 ms, p99 894 ms, max 1.8 s |
| Broker CPU during the storm | 33 s (about one core) |
| Broker memory | 7.7 MB idle, 409 MB with 20,000 connections: **20.6 KB per connection** |
| Idle with keep-alive pings | 4.5 % of one core |
| Policy nudge to all 20,000 (20 `NOTIFY`s) | every device had it within 92 ms (p50 54 ms) |
| 1,000 commands in one commit | all delivered within 377 ms (p50 218 ms; one envelope read per command) |

A 1,000-device run: 31 MB, 610 connects per second, nudge 26 ms, commands 339 ms. What this means: a node at the 10,000-device target needs about 200 MB for the broker and reconnects its whole fleet in about 15 s after a restart; push is not the bottleneck. Not measured here: real networks (latency, lost packets), the broker's database pool under a storm mixed with HTTPS syncs (it holds 10 connections), and many tenants. Possible later work if a node grows: answer the connect with one query (certificate and device together) and batch the per-command envelope reads.
