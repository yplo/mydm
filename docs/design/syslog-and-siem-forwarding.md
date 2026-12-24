# Syslog and SIEM forwarding

**Status: approved by the owner and built, 22 Dec 2026** (`mdm-api/src/syslog.rs`, `mdm_db::syslog`, migration `20261222001000`, console `syslogPanel.tsx`; guide [Log forwarding](../WEB-ADMIN.md#log-forwarding)). Phase 8 ("Syslog/SIEM forwarding") and the "Forwarding" line of [storage limits and logging controls](storage-limits-and-logging-controls.md).

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [Settings](#settings)
- [The message](#the-message)
- [How it runs](#how-it-runs)
- [Security and network](#security-and-network)
- [Existing installations](#existing-installations)
- [Tests](#tests)
- [Decisions of the owner](#decisions-of-the-owner)
<!-- toc:end -->

## What it does

MyDM sends its audit log, as it is written, to a log server on the organization's network: a syslog server, or a SIEM that takes syslog (Splunk, Elastic, Wazuh, Microsoft Sentinel's forwarder, Graylog). Every entry goes out: who did what to which device, from admins, devices and MyDM itself.

It doesn't need the events outbox that webhooks wait for: `audit_log` is already complete, in order and append-only, so the forwarder only has to remember how far it got.

Not in the first version: service log lines, device logs, reports and inventory. Those are larger, and most devices already have a log agent of their own.

## Settings

Under **Settings → Log forwarding**, all Owner-only, since they decide where the audit trail goes. They follow the two-admin approval of Owner-only settings where that is on.

| Setting | Default | Meaning |
| --- | --- | --- |
| `syslog.enabled` | off | |
| `syslog.address` | empty | `host:port` |
| `syslog.transport` | `tls` | `tls` (RFC 5425), `tcp` (RFC 6587) or `udp` (RFC 5426). The console warns with `tcp` and `udp`: anyone on the path can read the entries, and `udp` also loses them without notice |
| `syslog.ca` | empty | PEM roots for `tls`; empty means the system's own |
| `syslog.format` | `rfc5424_json` | The message as JSON, or `rfc5424_cef` for products that parse CEF |
| `syslog.facility` | 13 | RFC 5424's "log audit" |
| `syslog.include_address` | on | Whether IP addresses in an entry are sent |

## The message

RFC 5424, one message per entry: host name of the server, application `mydm`, the action as message ID (`policy.publish`), and the entry as JSON (or CEF). There is no structured data, since its names need a number registered with IANA for the maker; the entry's number and hash are in the body:

```json
{"v": 1, "id": 48211, "at": "2026-12-22T10:17:20.123456Z", "actor": "local:…", "action": "policy.publish",
 "target": "policy:…", "detail": {}, "hash": "…", "hash_version": 1}
```

- **The number and hash** let the SIEM notice a gap or a changed entry, even if someone later altered MyDM's own database.
- **Severity:** `notice`, and `warning` for failed sign-ins, viewed secrets, wipes, revoked keys, bans, the emergency account and changes to the forwarding itself (`is_warning`).
- **Length:** 64 KB over TLS and TCP, 8 KB over UDP. A longer entry goes without its detail and says `detail_left_out`; the whole entry stays in MyDM.
- **Without IP addresses** (`syslog.include_address` off) a message that lost one says `addresses_left_out`, since its hash covers the entry with them.
- **Secrets:** the audit log never holds any, so nothing has to be filtered.
- **Versioned** like every interface: `v` in the message, new fields only within a version.

## How it runs

- A task in `mdm-api` that looks every 5 seconds. The row in `syslog_forwarding` names the process that sends, for a minute at a time, so that several API processes send each entry once and another takes over when one stops.
- The same row holds the last entry handed over, the last error and since when. Entries are read in order after it, 500 at a time.
- **Server unreachable:** retries with the shared backoff, at most every 5 minutes. Nothing is lost, because the entries stay in the audit log. After an hour the console's dashboard and `mydmctl` show a warning.
- **Delivery is at least once.** Syslog has no acknowledgements, so after a broken connection the entries of the last two minutes are sent again: a connection can take entries for that long before it is known to be dead. The number tells duplicates apart.
- **Turning it on** starts with new entries. **Send older entries** starts at a date.
- **Test** sends one marked message and shows the result.

```mermaid
stateDiagram-v2
  [*] --> Off
  Off --> Sending: turned on
  Sending --> Retrying: connection refused or broken
  Retrying --> Sending: connected again
  Retrying --> Retrying: next try with backoff
  Sending --> Off: turned off
  Retrying --> Off: turned off
```

## Security and network

- `mdm-api` opens the connection. Today only staging and `mdm-amapi` may call the internet, so the address must resolve to a private or loopback address. A public one is refused.
- Turning it on, off or changing the address is itself audited, and the entry about turning it off is sent before the connection closes.
- Reading the state needs `setting.view`, changing it `setting.edit_security`.
- Multi-tenancy: per tenant, with row-level security on the new table.

## Existing installations

Off by default. One new table, no new environment variable, port or secret. Devices aren't involved.

## Tests

- A syslog receiver in the test process, for each transport: order, framing, reconnect in the middle of a batch, no lost entry, a certificate from another CA refused.
- Two API processes send each entry once.
- Lab run against rsyslog in a container (`server/deploy/lab-syslog-test.py`): TLS with right and wrong authorities, stops and kills of rsyslog, a 10 KB entry, TCP, UDP and CEF: 22/22 (22 Dec 2026). Left: the Wazuh manager's syslog input.

## Decisions of the owner

Approved on 22 Dec 2026 as recommended: only the audit log at first, public addresses refused, and CEF beside JSON from the start.
