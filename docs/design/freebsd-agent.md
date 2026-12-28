# FreeBSD agent

Design of one part of MyDM (added 4 Dec 2026, asked for by the owner). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). **Status: built and lab-run** (phase 18; branch `feature/freebsd` merged 5 Dec 2026, follow-ups on `feature/freebsd-next`; started 5 Dec 2026 with the recommended answer to each decision below; the owner may still change them).

<!-- toc:begin -->
**Contents**

- [What it covers](#what-it-covers)
- [Platform and compatibility](#platform-and-compatibility)
- [Settings and plugins](#settings-and-plugins)
- [Enrollment, packaging and updates](#enrollment-packaging-and-updates)
- [Inventory](#inventory)
- [pkg repositories as app feeds](#pkg-repositories-as-app-feeds)
- [Build and CI](#build-and-ci)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What it covers

FreeBSD servers, appliances and desktops managed like Linux machines: enrolled with the one-line install, holding the signed policy offline, applying settings with undo, reporting inventory and compliance. The agent is the same Rust agent as on Windows and Linux (`agent/mdm-agent`), built for `x86_64-unknown-freebsd`, `aarch64-unknown-freebsd` and `i686-unknown-freebsd` (FreeBSD 14 only, since 15 has no i386 release; built, not lab-run), with one more `Applier` for FreeBSD. FreeBSD 14.x and 15.x (the supported releases) are the targets.

## Platform and compatibility

- **New platform value `freebsd`** in `mdm_core::Platform` and the device API. Additive: an older server refuses a FreeBSD enrollment with `400`, which is correct, since it has nothing to send such a device. Wire readers that don't know the value map it to `unknown` (rule 1).
- **Setting types:** a type applies to FreeBSD only when its schema lists `freebsd` in `x-platforms`. The `desktop.` namespace stays Windows and Linux; FreeBSD reuses a `desktop.` type only where the meaning is the same (`desktop.password@1`, `desktop.time@1`, `desktop.ca_certificates@1`, `desktop.credential_rotation@1`, `desktop.compliance_profile@1`), by adding `freebsd` to that schema's `x-platforms` (an annotation, not a contract change). FreeBSD-only behaviour gets new `freebsd.` types, never new values in an existing type (rule 5).
- **Older agents and servers:** nothing changes for them. A policy with FreeBSD settings is filtered out for other platforms at the merge, as for any platform.

## Settings and plugins

| Setting type | What the agent does on FreeBSD |
| --- | --- |
| `desktop.password@1` | Password rules in the `default` class of `/etc/login.conf` (`minpasswordlen`, `mixpasswordcase`, `passwordtime`), `cap_mkdb` after a change; FreeBSD 14 reads only the age there, so length and mix are also a marked `pam_passwdqc` line in `/etc/pam.d/passwd` (`passwdqc_set`; a line of the site's own is commented out and given back); history, minimum age and lockout have no FreeBSD equivalent and make the setting `failed` with a reason |
| `desktop.time@1` | `server` lines in a marked block of `/etc/ntp.conf` (the stock `pool` lines turned off), `ntpd_enable` through `sysrc`, time zone with `tzsetup` |
| `desktop.ca_certificates@1` | Certificates into `/usr/local/share/certs` and `certctl rehash`. That is the local trust folder both `certctl` versions read: 14's shell script also reads `/usr/local/etc/ssl/certs`, 15's rewrite in C doesn't. The built-in **MyDM roots** policy puts MyDM's roots here too (16 Dec 2026) |
| `desktop.credential_rotation@1` | Local admin password rotated with `pw usermod -h 0` (password on standard input), escrowed first as on Linux |
| `desktop.compliance_profile@1` | Probes: `sysctl`, file, service (rc.d `status`), package (`pkg info`), mount (`mount -p`), kernel module (`kldstat`) |
| `freebsd.sysctl@1` (new) | Values into `/etc/sysctl.conf.d/mydm-<id>.conf` and applied with `sysctl`; old values kept for undo. FreeBSD 14 and 15 don't read that folder at boot (only a pending change, D56898, would), so the agent's rc.d script loads `mydm-*.conf` before the agent starts |
| `freebsd.rc_conf@1` (new) | rc.conf variables and service enable (the variable `service <name> rcvar` names, such as `nfs_server_enable` for `nfsd`) and flags through `sysrc` in `/etc/rc.conf` (where admins and `bsdinstall` look; `/etc/rc.conf.d/` is read only for some services); services started, stopped or restarted to match, old values and run states put back on drop |
| `freebsd.pf@1` (new) | Firewall rules in `/etc/pf.mydm.conf`, checked with `pfctl -n` and loaded into the anchor `mydm` (`pfctl -a mydm -f`); a marked block in `/etc/pf.conf` holds the anchor lines so the rules load at boot; the site's own rules stay as they are |
| `freebsd.pkg_package@1` (new) | Packages from the content store installed with `pkg add` (hash checked), removed on drop; `pkg lock` keeps `pkg upgrade` from moving them |
| `freebsd.updates@1` (new) | Base system updates with `freebsd-update fetch install` (or `pkgbase` on 15.x) and `pkg upgrade` in a maintenance window; reports pending updates |

Not on FreeBSD at first: the tray and App Store (servers first; a desktop tray later with the Linux StatusNotifierItem code), app allow and block lists (no fanotify; a later design may use `mac_veriexec`), disk encryption enforcement (GELI status is reported in the inventory, not changed), kiosks and user sign-in.

## Enrollment, packaging and updates

- **Package:** a FreeBSD package `mydm-agent-<version>-freebsd-<arch>.pkg` made with `pkg create` on FreeBSD (`agent/packaging/build-freebsd.sh`: `/usr/local/sbin/mydm-agent`, `LICENSE`, `LICENSE.GPL-3.0`, `NOTICE`; its post-install runs `mydm-agent install-service`, which writes the rc.d script `mydm_agent` (run under `daemon(8)`, restarted when it exits), and enables it; pkg kills whatever its scripts leave running, so the install script and the self-update script start the service after `pkg add`), package key `pkg-<x86_64|aarch64|i686>` in agent releases and the signed agent index.
- **One-line install:** `/mdm/install.sh` detects FreeBSD (`uname -s`), downloads `/mdm/agent/{sha256}` for `pkg-<arch>` and installs it with `pkg add`, hash-checked as on Linux; `/var/log/mydm/enroll.log`. The one-liner (`freebsd_sh` beside `linux_bash` in `POST /api/v1/enrollment/one-liners`) uses only the base system: `fetch`, `sha256 -c` and `sh`, run as root (works in `sh` and `csh`).
- **Local socket:** `/var/run/mdm/agent.sock` (FreeBSD has no `/run`; `mdm_core::local::default_socket_path`).
- **Commands:** `message` through `wall` and the console, `reboot` through `shutdown -r +1`; `lock` and `unlock_account` report `failed` with a reason (no session manager to lock through, no failed-login lockout).
- **Unenroll:** the agent removes itself with `pkg delete` from a process `daemon(8)` detaches.
- **State and logs:** `/var/db/mydm` (FreeBSD's place for program state) and `/var/log/mydm`, through `state::machine_dir` / `state::log_dir`.
- **Self-update:** signed `agent_release@1` with `os` requirements (`freebsd` and a version range), installed with `pkg add -f` and rolled back by the same watchdog script as on Linux. `/device/v1/agent-release` offers a release only when it has a package for the device's platform (`mdm_core::updates::flavour_platform`).
- **Database:** migration `20261205000300_freebsd_platform` widens the platform checks of `devices`, `enrollment_tokens`, `agent_releases`, `apps` and `app_lists` to allow `freebsd` (expand only).
- **Feeds:** FreeBSD pkg repositories as app feeds on staging: [pkg repositories as app feeds](#pkg-repositories-as-app-feeds).

The enrollment flow, drawn from `server/crates/mdm-core/scripts/install.sh` (its FreeBSD branch) and `agent/mdm-agent/src/agent.rs` `enroll`: the script and the package are checked by SHA-256 before anything runs, the agent checks the key manifest against the trust roots before it stores anything, and the service is started only after enrollment (pkg kills what its scripts leave running).

```mermaid
sequenceDiagram
    participant Admin
    participant Sh as root shell
    participant Srv as MyDM server
    participant Pkg as pkg
    participant Agent as mydm-agent
    Admin->>Sh: paste the freebsd_sh one-liner
    Sh->>Srv: fetch /mdm/install.sh
    Sh->>Sh: sha256 -c against the one-liner
    Sh->>Srv: fetch /mdm/agent/sha256 for pkg-arch
    Sh->>Sh: compare with the hash the script carries
    Sh->>Pkg: pkg add -f the package
    Pkg->>Agent: post-install runs install-service
    Sh->>Agent: enroll with server, token and CA hash
    Agent->>Srv: POST /device/v1/enroll with a CSR
    Srv-->>Agent: device ID, certificate, roots, key manifest
    Agent->>Agent: verify the manifest, then save state
    Sh->>Agent: service mydm_agent restart
    Agent->>Srv: first sync over mTLS
```

## Inventory

`os` (from `freebsd-version -ku`, `uname`), `hardware` (`sysctl hw.model`, `hw.physmem`, `hw.ncpu`, `kern.hostuuid`, `smbios.*` through `kenv`), `apps` (`pkg query`), `disks` (`geom`, GELI providers), `network` (`ifconfig`), `security_tools` (packages and rc.d services from the catalog), `containers` (Podman on FreeBSD, read-only as on Linux; jails listed under a new optional section `jails` that older servers ignore). Built so far: `os` gains `freebsd_version` (kernel and userland), hardware strings from `kenv smbios.*`, `apps` from `pkg query`, `security` with `securelevel` and GELI or ZFS-on-GELI encryption, and `jails` from `jls --libxo json` (left out of enrollment and dropped on an older server's `400`).

## pkg repositories as app feeds

Feed kind `freebsd` (`mdm_feeds::freebsd`; branch `feature/freebsd-next`, 12 Dec 2026): one repository for one ABI (`options.abi`, default `FreeBSD:14:amd64`), addressed as its configuration names it (`https://pkg.freebsd.org/${ABI}/quarterly`, without the `pkg+` prefix).

- **Trust.** Staging reads `packagesite.pkg` (a tar compressed with zstd, xz or gzip) only when the signature in it checks out: RSA PKCS#1 v1.5 with SHA-256 over the hexadecimal SHA-256 of `packagesite.yaml`. The key is accepted by its fingerprint (`options.fingerprints`, SHA-256 of the public key as the archive carries it; what `signature_type: fingerprints` uses) or is given (`options.signed_by`, PEM; `signature_type: pubkey`). `options.trusted` reads an unsigned repository and puts every version in review. The presets pin the fingerprint of the key that signs pkg.freebsd.org, as FreeBSD ships it in `/usr/share/keys/pkg/trusted`: **a trust anchor, so changing it needs the owner's review**.
- **Packages.** A downloaded `.pkg` must have the checksum the signed catalogue gives (SHA-256, or pkg's `2$` form, BLAKE2b-512), so a package needs no signature of its own. Staging also reads its manifest; a name or version other than the catalogue's puts the version in review.
- **Setting.** A tracked package converts to `freebsd.pkg_package@1`, with the ABI it was built for in `mdm.abi` (new optional field). The agent compares it with its own (`pkg config abi`) and reports a package for another release or processor `unsupported`, not `failed`; an older agent ignores the field and lets `pkg` refuse it. Only *install* is offered (no App Store on FreeBSD).
- **Dependencies.** The agent installs with `pkg add`; when that fails because a dependency is missing, it runs `pkg install` on the same checked file, and `pkg` takes the dependencies from the repositories the device itself is set up with.
- **Order of versions.** pkg's own: the epoch after the comma first, then the version, then the port revision after the underscore (`mdm_feeds::version`).

```mermaid
flowchart TD
    A[Staging downloads packagesite.pkg] --> B{Signed by a pinned key?}
    B -- no --> C{Feed marked trusted?}
    C -- no --> D[Refused, error on the feed]
    C -- yes --> E[Read, every version in review]
    B -- yes --> F[Package list stored]
    F --> G[Tracked package downloaded]
    E --> G
    G --> H{Checksum as in the catalogue?}
    H -- no --> I[Refused]
    H -- yes --> J[freebsd.pkg_package@1 with the ABI]
```

## Build and CI

`agent/packaging/build-freebsd-cross.sh` builds the package for x86_64 and aarch64 in a Debian container (`sh agent/packaging/build.sh freebsd`): Rust's FreeBSD targets with clang and lld against FreeBSD 14.0's base system, downloaded from FreeBSD's archive and checked against a pinned SHA-256. When the archive doesn't answer, the script takes FreeBSD 14.4's base system from the download servers instead, also with a pinned SHA-256, and stops unless the agent needs only functions that 14.0 has. FreeBSD keeps old symbols, so a binary linked against 14.0 runs on every later 14.x and 15.x. `make-freebsd-pkg.py` then writes the `.pkg` with Python alone, in the layout `pkg create` gives it, with the ABI `FreeBSD:*:<arch>`. GitLab runs it as `agent-packages-freebsd`, one job per architecture; GitHub in its `packages` job, so releases, the signed agent index and the offline bundles carry the FreeBSD packages too. `build-freebsd.sh` still builds natively on a FreeBSD machine. The agent's tests run in CI on Linux (FakeSys); the lab run below is the gate for FreeBSD itself.

## Tests

FakeSys unit tests for every plugin (commands and files they would change, undo); `tests/e2e.rs` against the real server code with platform `freebsd`; lab: a FreeBSD 14 VM in VMware (`server/deploy/lab-vm.sh` gains a `freebsd` flavour using the official cloud image with `nuageinit`) running enrollment by one-liner, every setting with drift and undo, a package from the content store, credential rotation checked against `master.passwd`, unenroll and self-removal. First run 5 Dec 2026 on FreeBSD 14.3: 49/49 (`server/deploy/lab-freebsd-run.sh up`, then `python server/deploy/lab-freebsd-test.py <ip> <pkg> <version>`; the agent's package is built on the VM by `agent/packaging/build-freebsd.sh`). The test enables `ftpd` rather than `ntpd` for the rc.conf check, because the lab clock is far from real time and `ntpd` stops at its panic threshold. Second run 13 Dec 2026 on FreeBSD 14.5 with the cross-built packages: also GELI and network inventory, a package whose dependency comes from the VM's own repositories, a package for another ABI (`unsupported`), scripts with a time limit, signed time with the clock in 2000, business hours, self-update 0.9.1 to 0.9.2 and the rollback of a broken 0.9.3 (`lab-freebsd-test.py <ip> <pkg> <v> <newer pkg> <v> <broken pkg> <v>`). The clock check stops `ntpd` first: right after the jump `ntpq` still lists its peer, and an agent that sees a synchronised time source leaves the clock to it (contract §33.3). Every `mydm-agent sync` is a new process that asks for signed time once, so the test raises `time.max_per_device_hour` to 60 first. Rerun 15 Dec 2026 on a rebuilt 14.5 VM: 68/68.

## Decisions for the owner

1. FreeBSD 14 and 15 on x86_64 and aarch64 (recommended), or x86_64 only at first.
2. Reuse the `desktop.` types listed above by adding `freebsd` to their platforms (recommended), or a separate `freebsd.` copy of each.
3. Servers first without a tray (recommended), or tray and App Store from the start.
4. A FreeBSD CI runner (a VM on the build host, like the Windows runner) for the agent's integration tests (recommended), or lab runs only.
