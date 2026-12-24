# FreeBSD devices

**Status: lab-tested** (phase 18). The agent, its settings and the one-line install ran on
FreeBSD 14.3 (5 Dec 2026) and 14.5 (13 Dec 2026, with self-update and rollback, scripts, signed time,
business hours and packages from FreeBSD repositories); CI builds the packages for x86_64 and
aarch64. There are no screenshots, since FreeBSD devices have no tray. How it works inside: [`docs/design/freebsd-agent.md`](design/freebsd-agent.md).

<!-- toc:begin -->
**Contents**

- [What is supported](#what-is-supported)
- [Enrolling (one-line install)](#enrolling-one-line-install)
- [On the device](#on-the-device)
- [Settings](#settings)
  - [Kernel parameters](#kernel-parameters)
  - [rc.conf and services](#rcconf-and-services)
  - [Firewall (pf)](#firewall-pf)
  - [Packages](#packages)
  - [System updates](#system-updates)
  - [Settings shared with Windows and Linux](#settings-shared-with-windows-and-linux)
- [Ready-made policies](#ready-made-policies)
- [Commands](#commands)
- [Inventory](#inventory)
- [Unenrolling](#unenrolling)
<!-- toc:end -->

## What is supported

FreeBSD 14 and 15 on x86_64 (amd64) and aarch64 (arm64). The agent is the same Rust agent as on
Windows and Linux: it holds the signed policy and keeps applying it with the server unreachable,
puts back values changed by hand, and gives the machine back as it was when a setting is dropped.
Scripts, signed server time and branch-site download sources work as on Linux. There is no tray,
App Store, app allow list, kiosk or MyDM sign-in on FreeBSD yet; settings for
those report `unsupported`, which counts as compliant.

## Enrolling (one-line install)

1. Upload the FreeBSD agent package (`mydm-agent-<version>-freebsd-<arch>.pkg`; `i686` is for FreeBSD 14 on i386) under **Apps,
   Agent releases**, or let the server download it from the publisher's agent index.
2. On **Enroll**, choose **Generate commands**. Besides the Linux and Windows lines there is a
   **FreeBSD sh** line.
3. Run it as root on the FreeBSD machine (`su -`; it works in `sh` and `csh`). It uses only the
   base system: `fetch` downloads the script, `sha256 -c` checks it against the hash in the
   command, and the script checks the package's SHA-256 before `pkg add` installs it.

The log is `/var/log/mydm/enroll.log`. Running the line again repairs an install; `--reenroll` at
the end replaces an existing enrollment. A one-liner copied before a server upgrade fails with
"hash mismatch": generate a new one.

## On the device

| What | Where |
| --- | --- |
| Agent | `/usr/local/sbin/mydm-agent` (package `mydm-agent`) |
| Service | rc.d script `mydm_agent`, enabled with `mydm_agent_enable=YES`; `service mydm_agent status`. It runs under `daemon(8)`, which restarts it if it stops |
| State | `/var/db/mydm` (root only) |
| Logs | `/var/log/mydm/agent.log` (rolled by newsyslog at 10 MB, three copies kept, through the package's `/usr/local/etc/newsyslog.conf.d/mydm-agent.conf`), `/var/log/mydm/enroll.log` |
| Local socket | `/var/run/mdm/agent.sock` |

`mydm-agent status` shows the enrollment, the last sync and each setting's state.

## Settings

### Kernel parameters

`freebsd.sysctl@1` sets kernel parameters at once and keeps them in
`/etc/sysctl.conf.d/mydm-<id>.conf`. FreeBSD 14 and 15 don't read that folder at boot, so the
agent's rc.d script loads it before the agent starts. Parameters that can only be set at boot
(loader tunables) report `failed`: set those in `/boot/loader.conf`.

### rc.conf and services

`freebsd.rc_conf@1` sets variables in `/etc/rc.conf` with `sysrc` (`true` and `false` become `YES`
and `NO`) and turns services on or off: an enabled service is started, a disabled one stopped, and
changed flags restart it. Dropping the setting puts every variable back and leaves each service
running or stopped as it was before.

### Firewall (pf)

`freebsd.pf@1` loads rules into the pf anchor `mydm`. The rules are kept in `/etc/pf.mydm.conf` and
checked with `pfctl -n` before they load, so a mistake never leaves half a ruleset. The agent adds
the anchor lines to `/etc/pf.conf` in a marked block (and creates the file if there was none), so
the rules also load at boot; the site's own rules stay as they are. **Enable pf** sets
`pf_enable=YES` and starts pf. Test a new rule set on one machine first: a rule that blocks the
MyDM server cuts the device off until the setting is changed by hand.

### Packages

`freebsd.pkg_package@1` installs one package from the content store with `pkg add` and locks it,
so `pkg upgrade` doesn't replace it; the version the policy names is the one installed.
Dependencies come from the machine's own repositories (the `pkg` configuration it has), so a
package that needs others installs only where those repositories can be reached. With **Remove**, or when the setting is
dropped with **Remove when the setting is dropped**, the agent unlocks and deletes it.

The packages can come from a FreeBSD repository: add one as a feed (FreeBSD's own are ready as
presets), pick the packages and approve their versions as for any app
([Searching a FreeBSD repository](APP-STORE.md#searching-a-freebsd-repository)). Or upload a `.pkg`
file under **Apps**. A package from a feed is marked with the release and processor it was built
for (its ABI, such as `FreeBSD:14:amd64`); machines with another one report the setting as not
supported instead of failed. To serve FreeBSD 14 and 15 machines, add one feed for each and give
each its own setting.

### System updates

`freebsd.updates@1` checks the base system (`freebsd-update`, or `pkg` on pkgbase installs) and
the packages (`pkg upgrade`) every **Check every** hours. **Notify** reports waiting updates as
`pending`; **Install** installs them inside the maintenance window (local time). With
**Restart: when needed**, a machine whose new kernel waits restarts in the window, with five
minutes' notice to signed-in users. **Business hours and update timing**
(`mdm.update_schedule@1`) holds both back as well: during business hours, outside its maintenance
windows and, on a laptop, while it runs on its battery, up to the deadline set there.

### Settings shared with Windows and Linux

| Setting | On FreeBSD |
| --- | --- |
| Passwords (`desktop.password@1`) | Maximum age in the `default` class of `/etc/login.conf`; minimum length and mixed characters as a `pam_passwdqc` line in `/etc/pam.d/passwd`, which `passwd` checks (root can still set any password). A `pam_passwdqc` line of your own is switched off meanwhile and comes back when the setting goes. FreeBSD has no password history, minimum age or lockout: a policy that asks for one reports `failed` with the reason |
| Time (`desktop.time@1`) | `server` lines in `/etc/ntp.conf`, `ntpd` enabled and restarted, the time zone with `tzsetup` |
| Trusted CA certificates (`desktop.ca_certificates@1`) | One `.crt` file per certificate in `/usr/local/share/certs`, then `certctl rehash`, which links it into `/etc/ssl/certs` (and, on FreeBSD 15, adds it to the bundle `/etc/ssl/cert.pem`). A file deleted by hand is written again at the next sync; undo deletes the files and rehashes. The built-in policy **MyDM roots** puts MyDM's roots there, so OpenSSL, `fetch` and `pkg` trust the server |
| Local admin passwords (`desktop.credential_rotation@1`) | `pw` creates the account (in group `wheel`) if needed and sets the password from standard input, after it is escrowed in the vault |
| Compliance profiles (`desktop.compliance_profile@1`) | File, rc.d service, `sysctl`, `pkg`, mount (`mount -p`) and kernel module (`kldstat`) checks |

## Ready-made policies

**Policies → Start from a template**, tab **FreeBSD**. Using one makes a normal policy that you can
change; no device changes until you assign it to a group.

| Template | What it does |
| --- | --- |
| Basic hardening | The hardening options of FreeBSD's installer: people see only their own processes, only root reads kernel messages or debugs programs, `/tmp` is emptied at boot, and closed ports don't answer. No service is turned off |
| Firewall (pf) | Blocks connections from outside except SSH, ping, and what DHCP and IPv6 need. Add a line for each service the device offers before you assign it |
| Automatic updates | Installs base system and package updates between 02:00 and 06:00, without restarting |
| Compliance baseline | 35 checks with their CIS, PCI DSS and NIST numbers. Changes nothing |
| CIS Level 1 and Level 2, NIST SP 800-53, PCI DSS | Full hardening that also turns services off. Read [FreeBSD templates](CIS-HARDENING.md#freebsd-templates) first |

## Commands

**Sync**, **Message** (`wall` and the system console; the MyDM tray isn't built for FreeBSD yet), **Restart** (`shutdown -r +1`),
and **Unenroll** work. **Lock** and **Unlock account** report `failed` with the reason: FreeBSD
has no session manager to lock screens through and no failed-login lockout. **Wipe** is not
available on Windows, Linux or FreeBSD desktops.

## Inventory

Besides the usual sections: the FreeBSD kernel and userland versions (`freebsd-version -ku`),
hardware strings from SMBIOS (`kenv`), installed packages (`pkg query`), `securelevel`, GELI and
ZFS-on-GELI encryption, and jails (`jls`) in a section of their own, which older servers ignore.

## Unenrolling

Where a policy has the setting **Removal requests**, a person can ask for it with `mydm-agent
request-removal --reason "…"`; an admin decides in the [console](WEB-ADMIN.md#removal-requests).

Unenroll removes every setting (giving the machine back as it was), then the agent removes its
own package with `pkg delete` a few seconds later, retrying for up to an hour while `pkg` is busy.
