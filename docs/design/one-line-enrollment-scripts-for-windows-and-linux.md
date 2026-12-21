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
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){ Write-Error 'mydm: run this in an elevated PowerShell (Run as administrator)'; $global:LASTEXITCODE=1 } else { try { $mydm=(iwr http://mdm.lan/mdm/install.ps1 -UseBasicParsing).RawContentStream.ToArray(); if(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($mydm)) -replace '-','') -eq '<SHA256>'){ & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString($mydm).TrimStart([char]0xFEFF))) -From http://mdm.lan -Server https://mdm.lan -CaSha256 <root-hash> -Token <token>; $global:LASTEXITCODE=0 } else { Write-Error 'MDM install script hash mismatch'; $global:LASTEXITCODE=1 } } catch { Write-Error $_; $global:LASTEXITCODE=1 } }
```

How the Windows line runs (branch `feature/ps-oneliner`, 6 Dec 2026): it checks for an elevated window before downloading anything; it downloads the script into memory, hashes those bytes and runs the same bytes as a script block, so there is no file another process of the same user could swap between the check and the run (an admin's unelevated processes can write to the elevated window's `%TEMP%`) and no execution policy is involved (it applies to script files only; `-ExecutionPolicy Bypass` on a command line loses to a policy set by Group Policy, such as AllSigned). The script keeps the agent MSI and the token file in a new folder under ProgramData that only SYSTEM and Administrators can open, finds the agent under the 64-bit Program Files also from a 32-bit PowerShell, and hands the token to the agent with `--token-file` (never on a command line). `$LASTEXITCODE` is 0 after a successful run and 1 otherwise. Windows PowerShell 5.1 still saves the pasted line, token included, in PSReadLine's history file (PowerShell 7.2 and later skip lines that mention a token); one-liner tokens are single-use and expire after an hour by default. Where AppLocker or App Control puts PowerShell into Constrained Language Mode the script can't run (it uses .NET types); install the MSI and run `mydm-agent enroll --token-file` instead.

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
| Pick the package | Debian, Ubuntu and derivatives → .deb with `apt`; RHEL, Rocky, AlmaLinux, Fedora, Oracle Linux → .rpm with `dnf`; openSUSE and SLES → .rpm with `zypper`, from the MDM's mirror repo when enabled; the headless `mdm-agent` package everywhere, plus the desktop add-on `mdm-agent-desktop` (tray, status window) only where a graphical desktop is found (`--desktop yes|no` overrides; `no` is remembered, otherwise an update adds it once the machine has a desktop); any other systemd distribution → static agent binary with a systemd unit (no desktop UI); no systemd → stops and names the supported list | MSI for the architecture (includes the WinUI 3 portal) |
| Download | Package by hash from the content store (server or edge), verified against the hash in the script | Same, plus the MSI's Authenticode signature checked before install ([unsigned packages](#unsigned-agent-packages)) |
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

## Unsigned agent packages

Built 17 Dec 2026 on `feature/unsigned-agent-msi` (security path: enrollment and signature checks, owner's review needed). A public code-signing certificate is optional for a release (`docs/design/key-inventory-and-rotation.md`, "Release signing"), and release 26.12.18 has none, while `install.ps1` took only an MSI whose signature is `Valid`. So no Windows computer could be enrolled with the console's command, and nobody learnt it before the command had run.

**What the signature adds.** The signature is part of the file, and the script carries the file's SHA-256, itself inside a script whose hash is in the command the admin copied. An MSI that passes the hash check is therefore byte for byte the one this server names, signed or not. The signature says something else: who built the package, which protects an organization whose server was given a wrong package. Whether to insist on it is a policy, so it is a setting, and insisting stays the default.

| `Get-AuthenticodeSignature` says | Setting off (default) | `enrollment.allow_unsigned_windows_agent` on |
| --- | --- | --- |
| `Valid` | installs | installs |
| `NotSigned` | stops, names the setting | warns in the window and in `enroll.log`, installs |
| anything else (`HashMismatch`, `UnknownError`, `NotTrusted`, …) | stops | stops |

- The setting is Owner-only (a security path) and audited like every setting. It is written into the script (`$AllowUnsigned`), never asked for by the device, so a changed setting changes the script's hash and commands copied before stop with a hash mismatch, as after a new release.
- `mdm_db::apps::install_scripts` is the one place that renders the scripts for the one-liners (`mdm-api`), the served files and network boot's first boot (`mdm-device`). It reads the setting from the database, not from the 10-second settings cache: two processes with different answers would hand out a command whose hash doesn't match the served script.
- **Said before the command runs:** `POST /api/v1/enrollment/one-liners` and the commands of Replace device answer with `windows_agent` (`unsigned`: package keys, `unsigned_allowed`, `refused`), from the MSIs this server holds (content store or the `-agents` image's bundle). A package it hasn't downloaded yet isn't mentioned. The console shows an error in place of a command that would stop, `mydmctl enroll` prints a note, and the upgrade wizard lists it (`windows_agent_signed`). A release tag built without a certificate warns in CI.
- **Agents already installed are not affected:** self-update trusts the tenant's offline-signed `agent_release@1`, not Authenticode. The script is fetched by new computers only, so nothing changes for older agents.
- MyDM's own code signing ([code-signing.md](code-signing.md)) can't replace the certificate here: a computer that isn't enrolled yet doesn't trust MyDM's root, and a signed copy has another SHA-256 than the one the publisher's signed release names.

Tests: `mdm-core` `install.rs`, `mdm-api` `windows_agent.rs`, `mdm-device/tests/apps_flow.rs` `desktop_agent_releases`; lab run `server/deploy/lab-win-unsigned-msi-test.py` on Windows 11, 14/14 on 18 Dec 2026 with release 26.12.18's own MSI: refused by default; installed with the warning and enrolled once allowed; an untrusted publisher and a changed signed file refused although unsigned ones were allowed; a signed MSI installed without a warning.
