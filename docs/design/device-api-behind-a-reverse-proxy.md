# Device API behind a reverse proxy on 443

Many sites have one public address and one reverse proxy that owns port 443. This lets devices use that port too, so only 443 and the push port 8883 need to be open (owner's request, 12 Dec 2026).

<!-- toc:begin -->
**Contents**

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [One DNS name](#one-dns-name)
- [Failure cases](#failure-cases)
- [Keys](#keys)
- [Compatibility](#compatibility)
<!-- toc:end -->

## The problem

Devices sign in with a client certificate and trust only the tenant's root CA ([built-in CA](built-in-certificate-authority.md)). A proxy that ends TLS shows its own certificate, which devices refuse, and the device's certificate never reaches `mdm-device`. Once a device has a certificate it no longer sends its bearer credential, so there is nothing to fall back to.

## How it works

```mermaid
sequenceDiagram
    participant D as Device
    participant P as Reverse proxy (443)
    participant M as mdm-device (8081)
    M->>P: certificate files for the device name (shared folder)
    D->>P: TLS handshake with the device certificate
    P->>D: certificate issued by MyDM's server TLS CA
    P->>M: request with Mdm-Client-Cert and Mdm-Proxy-Key
    M->>M: check proxy address and key, then the certificate's SHA-256
    M->>D: answer
```

- **Own host name.** Devices use a name of their own (e.g. `mydm-device.mdm.example.org`), because browsers need a public certificate on the console's name.
- **The proxy's certificate.** `mdm-device` writes `<name>.crt` (chain with the root, which first contact needs) and `<name>.key` for each name in `MDM_TLS_NAMES` to `MDM_DEVICE_PROXY_CERT_DIR` (`mdm-device/src/proxy_tls.rs`). They last 90 days and are replaced 30 days before the end, or when the server TLS CA changes. Until a CA exists it tries again every minute.
- **The device's certificate.** The proxy asks for a client certificate without judging its issuer. The handshake proves the device holds the key, exactly what MyDM's own TLS listener relies on. The proxy passes the certificate on as URL-encoded PEM in `Mdm-Client-Cert` (`mdm-http/src/proxy_cert.rs`).
- **Who is believed.** The header counts only when the connection comes from `MDM_TRUSTED_PROXIES` and carries a key from `MDM_DEVICE_PROXY_KEYS` in `Mdm-Proxy-Key`. A certificate is public, so anyone able to send this header could speak for a device: the address alone is not enough (containers on one network, published ports). Headers sent twice are refused, both are removed from every request, and a certificate from MyDM's own handshake always wins.
- **After that nothing differs.** The certificate is looked up by SHA-256 among the issued ones, so revocation, renewal and the recovery of expired certificates work as on the direct listener.

## One DNS name

Owner's request, 13 Dec 2026: optionally, only the console's name needs a DNS record.

- **Why not the same name for both:** a TLS server picks its certificate by the server name the client sends, and browsers and devices need different certificates. Letting devices trust public certificates would weaken the pinning, and asking for client certificates on the console's name would make some browsers show a certificate prompt.
- **What agents do:** the DNS name and the TLS server name don't have to match. If the device address starts with `mydm-device.` and can't be resolved, the agent connects to the rest of the name. TLS server name, certificate check, `Host` header and pin stay those of the full name, so a wrong DNS answer gains an attacker nothing it couldn't do before. Applies to the device API, enrollment's first contact and MQTT (`mdm_core::device_address`, `net.rs` `resolve`; Android `core/DeviceAddress`, `net/DeviceRoute`).
- **The option is the name.** There is no setting or API field: an admin chooses it by putting that name in `MDM_PUBLIC_URL`. A DNS record for the full name, when there is one, always wins. It is looked up as a complete name (with a final dot): a network's search domain with a wildcard record would otherwise answer for it (found in the lab, 13 Dec 2026). A missing record is remembered in the agent's memory for the server setting `agent.dns_memory_minutes` (default 60, 0 = look it up for every connection; owner's request, 13 Dec 2026), sent as `mdm.agent_config@1` `dns_memory_minutes` (Rust `net::resolve`, Android `DeviceRoute.connectHost`), so a record added later is used once that time has passed, and after a restart.
- **What people see** (owner, 24 Dec 2026: "Do not mislead with a dns name that is not resolvable"): the console's name. `device_address::shown` and `shown_in` (Java `DeviceAddress`) put it into the agent's status, windows and error messages. `install_commands` writes `--server <console address>` and fetches `/mdm/v2/install.*`, the same scripts with one line that puts `mydm-device.` back before they enroll (`Scripts::for_device_name`; the older paths and scripts stay as they are, so commands copied before keep working), so agents need no change, the pin is checked as before, and a wrong DNS answer still gains nothing. The personal phones' link does the same with `d=1` and `byod.html`. The devices' name stays where only software reads it or an admin needs it: the QR code for company phones (older apps read it), the policy **MyDM connection** (hosts files and firewalls need the exact name), `MDM_PUBLIC_URL` on the Settings page, and logs.
- **Not covered:** branch-site edges, whose `/edge/v1` the proxy doesn't pass on.

## Failure cases

| Case | Result |
| --- | --- |
| No key, wrong key, or not from a trusted proxy | Treated as a caller without a certificate: the quiet answer |
| Certificate not issued by this server, or revoked | `401`, as on the direct listener |
| Expired certificate | Only the recovery path. The proxy must let it through (nginx: `error_page 495`) |
| Neither name resolves | The agent reports the device address as unreachable and tries again |
| A key shorter than 32 characters | `mdm-device` refuses to start |
| The folder can't be written | Logged, tried again every minute; the old files stay |

## Keys

`MDM_DEVICE_PROXY_KEYS` takes several keys: add the new one in front, give it to the proxy, then remove the old one ([key inventory](key-inventory-and-rotation.md)). The private key of the proxy's certificate lies in the shared folder, readable by its owner only. Whoever runs the proxy sees device traffic in clear, so use this only with a proxy you run yourself.

## Compatibility

No change to the device API or the database. Agents from before "One DNS name" need a DNS record for the devices' name; everything else works with every agent. Both variables are optional; without them the direct listener (`MDM_DEVICE_TLS_LISTEN`) works as before, and both ways can run side by side. MQTT push keeps its own port and TLS; where 8883 is closed, devices poll.
