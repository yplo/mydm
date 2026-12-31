# Time synchronization (optional)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Offline networks can't reach public time servers, and certificates, logs and schedules all depend on correct clocks. The MDM can therefore act as the network's time source and configure devices to sync with it. It is off by default and turned on per group.

**Time service on the server:** an optional `mdm-time` service in the `mdm` container, built on ntpd-rs (an open-source NTP implementation in Rust), serves NTP (UDP 123) and secure NTS (TCP 4460 for key exchange). Its own time comes, in order of preference, from:

1. A GPS or PPS receiver attached to the server
2. An existing internal time source (a network time appliance or domain controllers)
3. Its own clock, kept in agreement across cluster nodes, with a console warning that drift isn't corrected

**How each platform is configured (`time_sync` setting):**

|  | Sync method | Secure NTS | Notes |
| --- | --- | --- | --- |
| Windows | Windows Time service pointed at the MDM's time servers | No (Windows Time doesn't support NTS) | Sync interval and max correction set by policy |
| Linux | chrony where installed, otherwise systemd-timesyncd | Yes with chrony | The agent writes the server list and restarts the service |
| Android (fully managed) | Automatic network time where the phone has cellular time; otherwise the agent sets the clock from the MDM's signed time | n/a | Android doesn't let management apps change its NTP server; setting the clock directly requires automatic time to be off, which the policy can choose |
| Android (work profile) | Not managed | n/a | The phone keeps its own time settings |

- **Signed time fallback:** on every platform, if normal sync fails, the agent can still correct a badly wrong clock using the signed timestamp in MDM responses (see Expired certificates and reconnecting).
- **Time zone (optional):** the same setting can set the device time zone (Windows `tzutil`, Linux `timedatectl`, Android device-owner API).
- **Monitoring:** each device reports its clock offset and sync source; "clock within N seconds" can be a compliance condition (default 5 minutes), and large offsets raise an alert.
- **Configurable:** time servers, NTS on/off, poll interval, maximum allowed offset, whether Android automatic time is turned off, time zone.

## What is built (owner approved the spec on 30 Dec 2026)

- **Server:** `mdm-device` answers NTP in server mode (RFC 5905) when `MDM_NTP_LISTEN` names where to
  listen (`mdm-device/src/ntp.rs`). It serves the server's own clock at stratum 3 with reference ID
  `MYDM`, which the host keeps in sync. ntpd-rs was the plan, but it serves nothing until it has
  synchronized with an upstream source, and an offline MyDM often has none; NTS can still come from it
  later. Only client requests (mode 3) are answered, with one packet no larger than the request:
  control and private queries (modes 6 and 7) are dropped, so the service can't be used to amplify.
- **Devices:** `desktop.time@1` already names any time servers, MyDM's address included.
- **Time server names** (owner, 30 Dec 2026: point `pool.ntp.org` and `time.windows.com` at MyDM where
  needed): `desktop.hosts_entries@1` writes those names into the hosts file of Windows and Linux devices
  with MyDM's current address. Hosts files hold only addresses, not aliases, so the agent looks MyDM's
  address up every round (`net::resolve_blocking`, the way it reaches the server) and rewrites its block
  only when it differs. Offline, the block stays. MyDM's own server name can never be an entry.
  Machines without the agent use the same names in the network's own DNS; MyDM runs no DNS server (one
  container, AGENTS.md).
- **Wrong clocks in the console:** each agent already reports its offset from MyDM's signed time and
  its time source (`os.clock`, contract §33). `mdm_db::dashboard::clock_sql` sorts Windows, Linux and
  FreeBSD devices into `off`, `right` and `not_reported` against the setting `devices.clock_off_secs`
  (default 300): the home page's `clocks` and the device list's `?clock=` use it alike, so a tile's
  number is the list's total. No offset (older agents, none checked yet) is `not_reported`, never
  `off`.
- **Still to build:** NTS; Android stays on signed time.
