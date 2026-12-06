# One-line enrollment scripts for Windows and Linux

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The console's Enroll page gives admins a single command to paste into an elevated PowerShell window or a root shell. It installs the agent that fits the machine and enrolls it into the chosen device group, with no installer to copy around.

**In the console:**

1. The admin picks a device group, the enrollment method (token, or OIDC sign-in by the user) and the token's lifetime and use limit (default 1 hour, 1 use; up to 7 days and many uses for bulk rollouts).
2. The page detects the admin's own browser platform (User-Agent Client Hints, with the user-agent string as fallback) and opens the matching tab first: **Windows (PowerShell)** or **Linux (bash)**. The admin can switch tabs, since the target machine is often not the one in front of them.
3. On the Linux tab, the distribution is detected on the target machine by the script itself (a browser can't tell Ubuntu from Rocky). The tab shows which distributions and architectures are supported and lets the admin force a package type if needed.
4. A copy button puts the one-liner on the clipboard. The token is masked on screen, and the command is marked as a secret.
5. The same page has an Android tab with the enrollment QR, so all three platforms are enrolled from one place.

**What the commands look like:**

Linux (bash, as root or with sudo):

```bash
curl -fsSL http://mdm.lan/mdm/install.sh -o /tmp/mdm-install.sh && echo "<sha256>  /tmp/mdm-install.sh" | sha256sum -c - && sudo sh /tmp/mdm-install.sh --server https://mdm.lan --ca-sha256 <root-hash> --token <token>
```

Windows (PowerShell 5.1 or 7, run as administrator):

```powershell
$f="$env:TEMP\mdm-install.ps1"; iwr http://mdm.lan/mdm/install.ps1 -UseBasicParsing -OutFile $f; if((Get-FileHash $f -Algorithm SHA256).Hash -eq '<SHA256>'){ powershell -NoProfile -ExecutionPolicy Bypass -File $f -Server https://mdm.lan -CaSha256 <root-hash> -Token <token> } else { Write-Error 'MDM bootstrap hash mismatch' }
```

With OIDC enrollment, `--token` / `-Token` is replaced by `--oidc` / `-Oidc`: the agent then opens the browser (PKCE), or shows a device code on headless Linux.

**Trust without trust-on-first-use:**

- A new machine doesn't trust the MDM's CA yet. So the bootstrap script is fetched over plain HTTP on the LAN (or HTTPS when the server has a publicly or corporately trusted certificate), and its SHA-256 hash is written into the one-liner by the console the admin already trusts. A changed script fails the hash check and nothing runs.
- The bootstrap script for each agent release contains the SHA-256 of every agent package it can install. It is signed with the release key when built, and the console only offers hashes of scripts whose signature verified.
- The enrollment token and the root CA hash are passed only as arguments. The token is never in a URL, so it isn't in web server or proxy logs; the agent sends it only over TLS pinned to the root hash, exactly as an MDM-built installer would.
- When the server's certificate pinning mode is "system trust", the console offers HTTPS URLs and keeps the hash check.
- **Why not `curl --pinnedpubkey … | bash`:** pinning the server's TLS public key breaks every time ACME renews the certificate (every 90 days) or a cluster node answers with its own key, and a piped script runs before it can be checked. A hash of the script itself is stable for the whole agent release and is checked before anything runs.

**What the bootstrap script does:**

| Step | Linux (`/mdm/install.sh`, POSIX sh) | Windows (`/mdm/install.ps1`) |
| --- | --- | --- |
| Check privileges | Must run as root | Must run elevated; otherwise stops with a clear message |
| Detect the platform | `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`), `uname -m` (x86\_64, aarch64, i686; on Debian-family systems `dpkg --print-architecture`), init system (systemd required), package manager | Edition, build, architecture (x64, arm64, x86; the OS's, also from a 32-bit PowerShell), PowerShell version, TPM presence |
| Pick the package | Debian, Ubuntu and derivatives → .deb with `apt`; RHEL, Rocky, AlmaLinux, Fedora, Oracle Linux → .rpm with `dnf`; openSUSE and SLES → .rpm with `zypper`, from the MDM's mirror repo when enabled; the headless `mdm-agent` package everywhere, plus the desktop add-on `mdm-agent-desktop` (tray, status window) only where a graphical desktop is found (`--desktop yes|no` overrides); any other systemd distribution → static agent binary with a systemd unit (no desktop UI); no systemd → stops and names the supported list | MSI for the architecture (includes the WinUI 3 portal) |
| Download | Package by hash from the content store (server or edge), verified against the hash in the script | Same, plus the MSI's Authenticode signature checked before install |
| Install | Local package install; desktop UI packages added for the desktops present; MDM mirror added as a package source when the mirror is enabled | `msiexec /qn` with logging |
| Enroll | `mdm-agent enroll --server … --ca-sha256 … --token …` (or `--oidc`) | `mdm-agent.exe enroll …` |
| Report | Prints the device ID, group and status, then exits non-zero on any failure with the reason; a log is kept under `/var/log/mdm/enroll.log` | Same, log under `%ProgramData%\MDM\enroll.log` |

- **Idempotent and repairing:** running the command again on an enrolled machine never enrolls it twice: it reports its status and repairs a broken install (missing service, damaged binary, wrong version) in place. `--reenroll` re-enrolls into the existing device record, as in Expired certificates and reconnecting.
- **Offline-friendly:** the script uses only tools present on a minimal install (`curl` or `wget` on Linux, built-in cmdlets on Windows) and never reaches the internet.
- **Mass rollout:** the same command works from Ansible, SSH loops, Intune or Group Policy startup scripts, and remote PowerShell, with a multi-use token scoped to one group.

**Server side:**

- **Readable, fixed URLs:** the scripts are always at `/mdm/install.sh` and `/mdm/install.ps1`, the same file for every tenant and group; tenant, group and token come only from the arguments. These paths serve the current release. Versioned copies stay at `/mdm/v1/install.sh` and `/mdm/v1/install.ps1` (and so on) for every supported agent release, for automation that must not change, following Versioned APIs and backward compatibility.
- After a server upgrade, an old copied command fails its hash check with "bootstrap hash mismatch, get a new command from the console" rather than running a script it didn't expect.
- The console builds the one-liner through `POST /api/v1/enrollment/one-liners` (device group, method, platform, token lifetime and uses), which creates the token and returns both commands. It needs the `enrollment.create` permission and is audited.
- Each token use records the platform and distribution the script detected (stored in `devices.enrollment_detected`), so the console shows which machines enrolled with which command.
