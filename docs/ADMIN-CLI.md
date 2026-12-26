# The admin command line (`mydmctl`)

`mydmctl` manages a MyDM server from a terminal or a script. It talks only to the public admin API
(`/api/v1`), exactly like the [web console](WEB-ADMIN.md), so it can do what your account may do
there and nothing more: the server checks your role and device-group scope on every call and writes
every change to the audit log under your name.

It is one program for Windows, Linux and macOS with no runtime to install.

<!-- toc:begin -->
**Contents**

- [Getting it](#getting-it)
- [Signing in](#signing-in)
  - [Several servers](#several-servers)
- [Output](#output)
- [What it covers](#what-it-covers)
- [Offline keys (`mydmctl keytool`)](#offline-keys-mydmctl-keytool)
- [Examples](#examples)
- [Remote staging: regular sync](#remote-staging-regular-sync)
- [Notes](#notes)
- [App control](#app-control)
<!-- toc:end -->

## Getting it

Build it from the repository (Rust, from `server/`):

```sh
cargo build --release -p mdmctl          # target/release/mydmctl(.exe)
```

Copy the binary anywhere on your `PATH`. Its settings are read from the environment variables
`MYDMCTL_SERVER`, `MYDMCTL_TOKEN`, `MYDMCTL_PROFILE`, `MYDMCTL_CA_CERT` and `MYDMCTL_CONFIG`.

## Signing in

```sh
mydmctl login --server https://mdm.example.com
```

It asks for your console username, password and the 6-digit code from your authenticator app (or
`--factor recovery` for a recovery code, `--factor hotp` for a hardware token code), like the
console's sign-in page. You get a console session (12 hours by default, the server setting
`auth.session_hours`) saved in your profile, so later commands need no password.

Other ways in:

| Way | Command | When |
| --- | --- | --- |
| API token | `mydmctl login --server … --token-stdin` and paste the `mdmapi_…` token | Scripts and CI; accounts that sign in only with a security key (mydmctl can't use one). Create the token on the console's **Settings → API tokens** page or with `mydmctl tokens create` |
| Environment | `MYDMCTL_SERVER=… MYDMCTL_TOKEN=… mydmctl devices list` | One-off scripts; nothing is saved |
| Token file | `mydmctl --token-file /run/secrets/mdm devices list` | Containers and services (`-` reads stdin) |
| Single sign-on | not yet: sign in to the console and create an API token | |

A token is never accepted as a command-line argument, because other users of the machine could
read it from the process list. Passwords are read without echo, or from stdin with
`--password-stdin`.

`mydmctl whoami` shows your account, role, permissions and group scope. `mydmctl logout` ends the
session on the server and removes the token from the profile.

**Servers with a private certificate:** a lab or air-gapped server whose TLS certificate comes from
the MyDM root CA needs that root: `mydmctl login --server https://mdm.lan --ca-cert root.pem` (saved
in the profile). Plain `http://` works for `localhost` and lab networks only; use HTTPS everywhere
else.

### Several servers

Each sign-in is saved as a **profile** (`default` unless you pass `--profile <name>`):

```sh
mydmctl --profile lab login --server http://localhost:8080
mydmctl profiles list
mydmctl profiles use lab           # make it the default
mydmctl --profile prod devices list
```

Profiles are kept in `%APPDATA%\MyDM\mydmctl.json` on Windows and `~/.config/mydm/mydmctl.json`
elsewhere (`MYDMCTL_CONFIG` overrides it), readable only by you.

## Output

Lists print as tables; `-o wide` doesn't shorten long values, `-o json` prints the server's answer
unchanged for scripts and `jq`. `--columns hostname,os_version,last_seen` picks the columns (dotted
paths reach nested fields) and `--no-headers` leaves the header out.

```sh
mydmctl devices list --platform windows --columns id,hostname --no-headers
mydmctl -o json devices get 0193… | jq .compliance
```

Paged lists (devices, device users) show the first page and print the cursor for the next one;
`--all` fetches every page.

Exit codes: `0` done, `1` failed, `2` wrong usage, `3` not signed in or not allowed, `4` not found.

## What it covers

Wherever a command takes a device group, policy or install profile you can give its name or ID;
device users take a username or ID.

| Area | Commands |
| --- | --- |
| Devices | `devices list` (`-q` search, `--platform`, `--status`, `--group`, `--user`, `--unassigned`, `--hide-retired`, and the home page's figures: `--compliance compliant\|non_compliant\|pending\|not_reporting`, `--seen recent\|not_seen\|never`, which leave out retired devices; the Compliance and Security tools pages' figures: `--profile-results none`, `--reconnect waiting` (asking to come back), `--services reporting\|finding\|failed\|rolled_back\|pending_reboot`, `--security reporting\|stale\|with_<kind>\|without_<kind>` with `--stale-days`), `get`, `inventory <id> [section]`, `changes`, `apps`, `app-origins` (how each app got onto the device: feed, policy, installer, programs), `reports`, `commands`, `failed-commands` (commands that failed recently across your devices, `--type`, `--limit`, `--offset`), `credentials`, `password-resets` (their state; resetting needs the console's second factor), `set <id> --asset-tag … --user …/--no-user`, `rename <id> "New name" [--hostname [--restart]]` (`--hostname` renames the computer too; `rename <id> --reset` shows the reported name again), `unlock-code`, `reconnect <id> [--allow \| --withdraw]` (a device whose certificate ended too long ago); naming rules: `devices naming list`, `templates`, `preview "{initials}-{model}" [--rule …]`, `set "{initials}-{model}" [--hostname [--restart]]` and `off` (the default rule), `apply <rule>` |
| Remote actions | `devices sync`, `lock`, `reboot [--when-allowed]` (wait for the device's update schedule), `message <id> "text"`, `wipe --yes`, `unenroll [--keep-settings] --yes`, `replace <id> [--serial …] [--retire-old wipe_on_contact|wipe_now|overlap|retire] [--overlap-days n] [--yes]` (new hardware takes over the device's group, user and mode), `replace-preview`, `replacements [--status …]`, `replace-cancel <replacement>`, `locations <id> [--from --to --limit]` (audited), `locate <id>`, `netcheck <id>` (the network troubleshooter's reports), `lost-mode start <id> --message … [--phone …] [--play-sound] [--wipe-after-hours n --yes]`, `lost-mode stop <id>`, and any command type with `devices command <id> <type> --params '{…}'` |
| Removal requests | `removal-requests list [--state all] [--device <id>]`, `approve <id> [--keep-settings] [--keep-agent] [--note "…"]`, `decline <id> [--note "…"]`, `cancel <id>` |
| Location sites | `location-sites list`, `create -d '{"name":"Depot","ssids":["Depot-WiFi"],"subnets":["10.20.0.0/16"]}'`, `update <id> -d …`, `delete <id> --yes` |
| Groups | `groups list`, `create`, `delete`, `policies <group>`, `assign <group> --policy Baseline --policy "Wi-Fi@3:10"` (policy, optional version, optional priority; replaces the group's list), `unassign`, `settings`, `pacing <group> [--downloads-at-once 3 \| --default]` (how many of its devices download packages at once) |
| Policies | `policies list`, `get`, `version <policy> [n]`, `create`, `update`, `publish <policy> -f settings.json`, `draft <policy> [-f settings.json]` (show or save the unpublished draft), `draft-publish`, `draft-discard`, `templates`, `from-template <id>`, `setting-types`; stacked policies ([design](design/policy-stacking.md)): `publish <policy> -f stack.json` (a file with `stack` and `settings`), `resolve -f stack.json [--policy p]` (preview: where each setting comes from, relaxed compliance rules, problems), `deps <policy> [--template]` (what it is built from and what is built from it), `refresh-dependents <policy> [--template] [--dry-run] [--publish] [--move-pins]` |
| Remote staging | `staging list` (state, version, last bundles), `add <name> [--setup-file f]` (writes the setup file with the one-time join token; never overwrites a file), `join-token <machine>` (a new setup file while it hasn't joined), `join <machine> <request.json>` (an air-gapped machine's join request), `keys`, `revoke --yes`, `revoke-key <machine> <kid> --yes`, `export-work <machine> [--out file or folder]`, `import <machine> <results.tar or .parts.json> [--part-mb 1-4096]` (in fixed-size parts, streamed from disk, up to 4 GiB each; run it again after a break to send only the missing parts), `uploads`, `discard-upload`, `bundles`, `sync <machine> --dir <folder> [--every minutes] [--part-mb …]` (see below); offline, no server needed: `split <bundle> [--part-mb 1024] [--out folder]` (up to 4096; 4095 for FAT32), `join-parts <bundle.parts.json> [--out file]` |
| Sites and edges | `sites list`, `create <name> --group …`, `groups <site> --group …` (replaces the list; a group moves from another site), `rename`, `delete --yes` (revokes its edges), `edges`, `add-edge <site> <name> --url http://edge1.branch.lan:8081` (prints the one-time join token), `join-token <edge>`, `revoke-edge <edge> --yes` |
| Enrollment | `enroll tokens`, `create-token`, `revoke-token`, `one-liner` (Linux and Windows install commands), `android-qr [--svg qr.svg] [--wifi-ssid …] [--mode cope_work_profile]`, `android-byod [--svg qr.svg]` (link and QR code for personal phones with a work profile) |
| Waiting devices | `devices waiting list [--paired]`, `add <name> --platform … [--group …] [--user …] [--mode …] [--svg qr.svg]` (shows the pairing code once, with the command for the device), `code <id>` (a new code; the old one stops working), `delete <id>` |
| Apps | `apps list`, `get`, `origins <app>` (how the app got onto each device), `usual-origin <app>` (the installs that came from somewhere unusual), `waiting [--app <app>]` (packages still to be read for their icon, and why each waits) and `read-now <package>` (its SHA-256, the start of it, or its file name), `upload-android <apk>`, `upload-desktop <msi/exe/deb/rpm>`, `upload-archive <zip/exe>` (an app without an installer), `upload <file>` (content store), `content`, `installed [--not-in-catalog] [--matches]` (`--matches`: the tracked app or feed package each one is), `add-from-device <platform> <app key>` (an app devices report, into the catalog without a feed), `releases`, `feeds` (with each list's app count and refresh state), `refresh-feed <feed>`, `packages [--feed <feed>] [-q …]` (every feed's packages), `add-to-policy <app> <policy> [--mode install\|upgrade\|store] [--when-approved]`, `block <app> [--list <id>]` and `unblock <app>`, `allow <app> [--list <id>]` and `unallow <app> [--list <id>]` (the app's approval on allow lists), `edit <app> [--name …] [--category …] [--publisher …] [--description …]` (the app's details; policies take them at their next publish), `sources`, `matches <feed> <package>` (the same app in your other feeds), `untrack <source>` (stop tracking; devices and policies keep what they have), `group <app> [--with <app>] [--separate]` (which apps the catalog shows as one), `versions`, `approve`/`reject <source> <version>` |
| Apps | `apps list`, `get`, `origins <app>` (how the app got onto each device), `usual-origin <app>` (the installs that came from somewhere unusual), `waiting [--app <app>]` (packages still to be read for their icon, and why each waits) and `read-now <package>` (its SHA-256, the start of it, or its file name), `upload-android <apk>`, `upload-desktop <msi/exe/deb/rpm>`, `upload <file>` (content store), `content`, `installed [--not-in-catalog] [--matches]` (`--matches`: the tracked app or feed package each one is), `add-from-device <platform> <app key>` (an app devices report, into the catalog without a feed), `remove-installed <platform> <app key> <policy> [--other-versions] [--replace] [--move-groups] [--dry-run]` (uninstall it through a policy), `releases`, `feeds` (with each list's app count and refresh state), `refresh-feed <feed>`, `feed-order <feed>… [--platform windows\|android]` or `feed-order --reset` (which feed goes first when several have the same app), `packages [--feed <feed>] [-q …]` (every feed's packages), `add-to-policy <app> <policy> [--mode install\|upgrade\|store] [--when-approved]`, `cancel-add <app> <policy>` (an app that still waits to go in), several at once ([guide](WEB-ADMIN.md#several-apps-at-once)): `add-many <policy> <app>… [--mode …] [--when-approved] [--move-groups]`, `remove-from-policies <app>… [--policy <policy>]… [--move-groups] [--dry-run]`, `approval-rule default\|manual\|after-quarantine\|immediate <app>…` and `urgent-many <app>… --reason "…" [--dry-run]`, `block <app> [--list <id>]` and `unblock <app>`, `allow <app> [--list <id>]` and `unallow <app> [--list <id>]` (the app's approval on allow lists), `edit <app> [--name …] [--category …] [--publisher …] [--description …]` (the app's details; policies take them at their next publish), `sources`, `matches <feed> <package>` (the same app in your other feeds), `untrack <source>` (stop tracking; devices and policies keep what they have), `group <app> [--with <app>] [--separate]` (which apps the catalog shows as one), `versions`, `approve`/`reject <source> <version>` |
| Games | `games list [-q …] [--platform …] [--launcher …] [--group …]` (games devices report, with how many devices report at all), `games devices <launcher> <id> [--platform …]` (who has one) |
| Windows updates | `updates list`, `get`, `catalogs`, `import <wsusscn2.cab>`, `download [--start]` (the server downloads the catalog itself), `approvals`, `approve <update> --group … [--action optional] [--deadline …]`, `revoke` |
| Firmware of Linux devices | `firmware list [--group …] [--needed]`, `show <release>`, `add <file.cab>`, `approve <release> --group … [--action optional]`, `approve <release> --group … --action downgrade --from-version <version>`, `revoke <approval ID>` |
| Driver updates | `drivers list [--group …] [--needed]`, `add <file.cab> [--title …] [--version …] [--hardware-id …] [--dry-run]` (name, version and hardware IDs are read from the package), `approve <update ID> --group … [--action optional]`, `remove`, `blocks`, `block <update ID> --group …` or `block [--class Display] [--provider NVIDIA] --group …` or `block --all-drivers --all-groups`, `unblock <block ID>` |
| Network boot | `boot images`, `folder` (ISOs in the server's boot image folder), `add-from-folder <path> [--name …] [--os-family …]`, `add-image`, `retire-image`, `profiles`, `add-profile -f`, `update-profile`, `retire-profile`, `hosts`, `add-host`, `import-hosts <file.csv> [--profile <p>] [--dry-run]` (many machines at once), `assign-profile --profile <p> --host <id> --device <id>` (`--clear` takes it away), `delete-host`, `pairings`, `approve <id> --number …`, `reject`, `codes`, `add-code`, `revoke-code`, `sessions`, `session`, `cancel-session`; arm a reinstall with `devices reinstall <id>` |
| Device administrator | `company-admin review [--name …]` (what the default policies, devices, users and boot profiles would get; changes nothing), `company-admin publish [--name …] [--admin windows,linux,freebsd] [--signin windows,linux] [--disable-builtin] [--accept-old-agents …] [--boot-profile <id>]… --yes` (every part optional), `company-admin not-now` ([guide](WINDOWS-LINUX.md)) |
| Helm apps on a device | `devices helm-apps <id>` (versions, updates, the tracked chart), `devices manage-helm-app <id> <name> --cluster … --namespace … --policy … --source …`: puts the app into a policy on the version it runs, so approved versions update it and keep its settings |
| Device users | `users list`, `get`, `create --username …`, `update`, `delete`, `import users.csv` |
| User groups | `user-groups list`, `show <group>`, `create <name>`, `members <group> <user>… [--dry-run]`, `map <group> <identity provider group>… [--dry-run]` (both replace the list), `identity-groups` (seen at sign-ins), `policies <group>`, `assign <group> <policy>…`, `delete <group>` ([guide](WEB-ADMIN.md#user-groups)) |
| Hardware tokens | `signin-tokens list [--q …] [--retired]`, `import <file.xml or .csv> [--dry-run] [--preshared-key \| --password]` (the key or password is asked for, or read from standard input), `assign <serial> <user>`, `unassign <serial>`, `retire <serial> --reason …` |
| Settings sync | `user-sync list`, `get <user>`, `limit <user> --mb n`/`--clear`, `group-limit <group> --mb n`/`--clear`, `link-code <user>`, `links <device>`, `link <device> --account … --user …`, `unlink <device> --account …`, `reset <user> --yes`, `apps`, `app <id>`, `app-upload <file>`, `app-remove <id>` (names and sizes only: the data is encrypted; [guide](USER-SYNC.md)) |
| Administrators | `admins list`, `create <name> --role admin`, `reset <id> --password/--disabled true` |
| Roles | `roles list`, `show <key>`, `create <name> [--copy helpdesk] [--add …] [--remove …]`, `edit <key> --add …/--remove …`, `delete <key>`, `history <key>`; `permissions` lists every permission; `rights` says what each role may do, for every account and without who holds it. Give a custom role with `--role custom:<key>` |
| API tokens | `tokens list`, `create <name> --role helpdesk [--group …] [--ttl-days …]`, `revoke` |
| Single sign-on to web apps | `sso status`, `templates`, `apps list`, `apps get <app>` (ID, client ID or name; its secrets without their values), `apps create <name> --client-type confidential --auth-method client_secret_basic --redirect-uri https://… [--template …] [--group …] [--scope …] [--json …]` (a new client secret is printed once), `apps update <app> [--paused true] [--group …] …` (options not given keep their value), `apps add-secret <app>` (the next secret, printed once), `apps revoke-secret <app> <secret ID> --yes`, `apps revoke-tokens <app> --yes`, `apps delete <app> --yes`, `sessions [--user …]`, `end-session <id> --yes`, `signout <user> --yes`, `keys list`, `keys next <RS256\|ES256>`, `keys activate <kid>`, `keys retire <kid> --yes`, `keys emergency <alg> --yes` (ends every SSO session and token) ([guide](WEB-ADMIN.md#single-sign-on-for-web-apps)) |
| SAML sign-in to the console | `saml show`, `saml set --metadata-url https://… \| --metadata-file idp.xml [--role-mapping GROUP=ROLE …] [--role-mappings-json @file] [--sp-entity-id …] [--acs-url …] [--groups-attribute …] [--subject-mode sub\|entra_oid] [--certificate-file next.pem] [--clear-certificates]` (options not given keep their saved value; pasted metadata isn't returned by the server, so give `--metadata-file` again), `saml refresh`, `saml keys list`, `keys next`, `keys activate <kid>`, `keys retire <kid> --yes` (Owner) |
| Admin rights | `admin-access list`, `approve`, `deny`, `revoke`, `grant <device> --account … --minutes 30` |
| Server settings | `settings list [--category …]`, `get <key>`, `set key=value …`, `reset <key>`, `history`, `export`, `import <file>`, `requests` |
| Waiting reports | `ingest show` (device reports that arrived while the server was busy: how many wait, since when, and the ones that could not be applied), `ingest retry <id>` |
| Storage | `storage show` (content store against its budget, when the budget is expected to be reached, use per category, unused files, the database's largest tables), `storage check` (check now; deletes unused files when `storage.mode` is `prune`), `storage devices [--group G] [--limit N]` (what each agent holds on its device as it last reported it, low space and over budget first) |
| Storage | `storage show` (content store against its budget, use per category, unused files, the database's largest tables), `storage check` (check now; deletes unused files when `storage.mode` is `prune`), `storage devices [--group G] [--limit N]` (what each agent holds on its device as it last reported it, low space and over budget first) |
| Log forwarding | `syslog show` (whether the audit log reaches the log server, how many entries wait), `syslog test` (one marked message with the saved settings), `syslog resend --since 2026-12-01T00:00:00Z` (send entries again). The settings: `settings list --category syslog` |
| Pass-through downloads | `pass-through show` (whether new files are passed through and why, how many live only at their source), `pass-through changed` (those whose source changed or failed, with their feed by name), `pass-through store <file>… \| --all` (keep a copy in the content store again; a file by its SHA-256, the start of it, or its file name) |
| Emergency account | `break-glass show` (its password's age and the sign-ins with it), `break-glass confirm <id> --reason "…"` (signed in with your own Owner account, not a token). It is made and its password replaced only in the console |
| Certificate authorities | `pki list` (and how many devices know the newest list of roots), `pki health` (when each CA ends, issued certificates ending soon or ended; warns before a CA or an active signing key ends), `add-root <file or ->` (the line `keytool ca-root-next` printed), `activate-root <id> [--confirm-missing n]`, `retire-root <id> [--compromised --confirm-missing n] --yes`, `new-intermediate <role> [--out file.csr]`, `upload-intermediate <id> <file>` ([replacing the root](WEB-ADMIN.md#certificate-authorities)) |
| Banned clients | `bans list [--limit n]`, `bans unban <address>` (addresses banned for failed sign-ins or enrollments, or probing) |
| Compliance and audit | `compliance summary`, `results [--device] [--profile] [--platform] [--state compliant\|non_compliant\|unknown] [--limit]` (the Compliance page's results; `total` counts them all), `failing-rules [--profile] [--group] [--platform]` (rules failing on the most devices; devices that report nothing are counted apart), `failing-devices <rule> [--profile] [--group] [--platform]` (the devices behind a rule and what each found); `compliance trend [--days 90] [--group] [--platform] [--profile ID | --policy-report]` (compliant share per day, with devices in another state as `unknown`; devices not reporting counted apart; `-o json` names the policy report `""` as the API does); `compliance import-baseline <zip>` (a Microsoft security baseline into a policy: preview, `--gpo`, `--release`, `--out`, `--create-policy`); `compliance frameworks [framework] [--release] [--device] [--all]` (devices passing, failing and not reporting per framework, failing controls); `compliance evidence -f report.zip [--group ID] [--profile ID] [--framework cis]` (a signed evidence report for auditors) and `compliance verify-evidence report.zip --root <kid>:<public key>` (checks one offline, needs no server or sign-in); `compliance actions`, `run-actions`, `plan <group> [-d plan.json | --remove]`, `quarantine <device> [--vlan] [--reason]`, `release <device>`, `nac-lookup --mac|--cert-sha256|--serial` (compliance actions and network quarantine); `audit [--limit n]` (warns if the hash chain is broken) |
| Offline keys | `keytool root-new`, `manifest-show`, `manifest-sign`, `release-key-new`, `release-sign` (from package files or `--from-index`), `index-key-new`, `index-make`, `index-sign`, `ca-root-new`, `ca-root-next` (the next root, signed by the one in use), `ca-sign-intermediate` (see below) |
| About and licence | `about` (version, copyright, licence, link to the source), `notices` (the NOTICE file: copyright, LGPL-3.0-only and the attribution terms); no sign-in needed |
| Anything else | `mydmctl api <METHOD> <path> [-d JSON or @file] [-q key=value]`, e.g. `mydmctl api GET security-tools/gaps` |

`mydmctl <command> --help` lists every option.

Viewing escrowed passwords and BitLocker keys needs the console's fresh second step and a reason,
so `mydmctl` lists only their metadata (`devices credentials`); use the console to view one.

## Offline keys (`mydmctl keytool`)

The keys that must never be on the server (the trust root, release keys, the X.509 root CA and
the agent index key) are made and used with `mydmctl keytool <command>`, on an offline machine.
It needs no sign-in and sends nothing. `mydmctl keytool help` lists the commands; their options are
the same as the older `mdm-keytool` program's, which is still installed as an alias so existing
scripts keep working.

```sh
mydmctl keytool root-new --version 1 --out root-1.json
mydmctl keytool manifest-sign --key root-1.json --in draft.json --out signed.json
mydmctl keytool release-sign --key release-1.json --tenant <uuid> --version 0.5.0     --from-index agent-index.json --index-keys index-1:<public key> --out release.json
# Post-quantum dual signing (docs/contracts/v1.md §29): an ML-DSA-65 root and release key beside
# the Ed25519 ones; pass --key once per algorithm, the Ed25519 key makes the primary signature.
mydmctl keytool root-new --version 2 --alg ml-dsa-65 --out root-2-mldsa.json
mydmctl keytool manifest-sign --key root-1.json --key root-2-mldsa.json --in draft.json --out signed.json
```

## Examples

Enroll Linux PCs into a group:

```sh
mydmctl groups create Laptops
mydmctl enroll one-liner --platform linux --group Laptops --max-uses 20 --ttl-hours 48
```

Start from a template, check it, and roll it out:

```sh
mydmctl policies from-template windows-disable-telemetry
mydmctl policies version "Turn off telemetry (Windows)"
mydmctl groups assign Laptops --policy "Turn off telemetry (Windows)"
```

Edit a policy as JSON and publish the next version:

```sh
mydmctl -o json policies version Baseline > baseline.json
# edit baseline.json
mydmctl policies publish Baseline -f baseline.json
```

Delete a policy no group uses any more (refused while it is assigned; its signed versions stay
readable and its name is free again):

```sh
mydmctl policies delete "Old baseline"
```

Add a web site as an app for devices (contract §28), give it an icon and check its manifest; then
add a `desktop.web_app@1` or `android.web_app@1` setting with `mdm.app_id` set to its ID to a policy:

```sh
mydmctl web-apps create Intranet --url https://intra.example.com/ --theme-color "#0a7d5c"
mydmctl web-apps icon Intranet -f intranet.svg
mydmctl web-apps detect-icon Intranet
mydmctl web-apps manifest Intranet
```

Malware scan results of an upstream version of a tracked app:

```sh
mydmctl apps refresh-feed "Debian 12"           # read the list again; `apps feeds` shows the progress
mydmctl apps packages -q htop                   # every feed's list
mydmctl apps add-to-policy <app id> Workstations --mode store
mydmctl apps add-many Workstations <app id> <app id> --when-approved --move-groups   # one new version for all
mydmctl apps remove-from-policies <app id> <app id> --dry-run   # which policies, groups and devices
mydmctl apps approval-rule after-quarantine <app id> <app id>
mydmctl apps urgent-many <app id> <app id> --reason "exploited flaw" --dry-run   # what it would deploy
mydmctl apps block <app id>                     # stop it running on its devices; `unblock` undoes it
mydmctl apps remove-installed windows "win:WinMerge_is1" Clean-up --dry-run   # what it would remove
mydmctl apps edit <app id> --category Utilities --publisher "Igor Pavlov"
mydmctl apps matches "Debian 12" firefox-esr     # the same app for other platforms
mydmctl apps needs <source id>                  # what it needs, and whether devices get it
mydmctl apps track-needs <source id>            # track what is missing
mydmctl apps approve <source id> 1.2.0 --with-needs   # the version and what it needs
mydmctl apps rework-packages <source id> 1.0-1   # apt and dnf: work out its packages again
mydmctl apps follow-approval --all              # tracked apps use the server's approval setting, not a rule of their own
mydmctl apps untrack <source id>                # no new versions; nothing is uninstalled
mydmctl apps scans <source id> 1.2.0
mydmctl apps rescan <source id> 1.1.0 1.2.0   # again, with the current signatures
mydmctl apps force-install <app id> --group <group id>   # Android: install now, also while roaming; `--end` stops it
mydmctl apps urgent <source id> 1.2.1 --reason "fixes an exploited flaw"   # approve and roll out now
mydmctl apps outdated                          # groups with an older version than the newest approved one
mydmctl apps update --all --group <group id>   # move them all; without --group every group
mydmctl apps update <source id> <source id>    # only these apps
mydmctl app-templates list                     # ready-made sets of free apps
mydmctl app-templates apply development-oss --group Developers --dry-run
mydmctl app-templates apply development-oss --group "Windows devices" --app notepadpp --app winmerge \n    --platform windows --quarantine-days 0 --min-watch-hours 0   # only the Windows packages, no wait
mydmctl app-templates status Developers        # waiting, offered or failed per app
```

Windows services across the fleet ([Windows service hardening](SERVICE-HARDENING.md)):

```sh
mydmctl services list --finding unquoted_path    # services with an unquoted path with spaces
mydmctl services devices Spooler --state running # the PCs where Print Spooler runs
mydmctl services catalog                         # every service MyDM knows and what breaks without it
mydmctl services list --platform linux           # the same for systemd units: boot, blocked, running, failed
mydmctl services devices cups.service --platform linux
```

Import device users and assign a device:

```sh
mydmctl users import people.csv           # header: username,display_name,email,department,employee_id
mydmctl devices set 0193… --user alice
```

A device's history: what changed, its hardware, and its inventory on a past date:

```sh
mdmctl devices timeline 0193… --kinds apps,hardware
mdmctl devices hardware 0193… --removed
mdmctl devices inventory 0193… hardware --as-of 2026-11-01T00:00:00Z
```

Upload an app and use the setting it returns:

```sh
mydmctl -o json apps upload-desktop 7z2409-x64.msi | jq .setting
```

Add a web app that signs people in with MyDM, and roll its client secret later:

```sh
mydmctl sso apps create Grafana --template grafana --client-type confidential \n  --auth-method client_secret_basic --redirect-uri https://grafana.example.com/login/generic_oauth \n  --group Office
mydmctl sso apps add-secret Grafana        # give the new secret to Grafana, then:
mydmctl sso apps get Grafana               # the old secret's ID
mydmctl sso apps revoke-secret Grafana <old secret ID> --yes
```

Sign in to the console with SAML (Entra ID, AD FS, Keycloak):

```sh
mydmctl saml set --metadata-url https://idp.example.com/metadata --role-mapping it-admins=admin
mydmctl saml set --metadata-url https://idp.example.com/metadata --email-attribute mail
mydmctl saml keys next && mydmctl saml keys list
```

A script with an API token (read-only role):

```sh
export MYDMCTL_SERVER=https://mdm.example.com
export MYDMCTL_TOKEN="$(cat /run/secrets/mdm-readonly)"
mydmctl -o json devices list --all | jq -r '.items[] | select(.compliance != "compliant") | .hostname'
# The same devices the home page counts as not seen for a while
mydmctl devices list --seen not_seen --all --columns hostname,last_seen
```

## Remote staging: regular sync

A remote staging machine fetches apps, updates and drivers away from the server
(`docs/design/network-edge-and-staging-sites.md`, "Remote staging"). Connected over HTTPS it
syncs by itself; an air-gapped one exchanges bundles through a transfer folder (a USB station,
a share both sides see through a one-way transfer device). One command does the server's side
of a pass, so it can run on a schedule:

```sh
mydmctl staging add vault-1                       # writes mydm-staging-vault-1.json (secret)
# on the staging machine: mdm-staging setup mydm-staging-vault-1.json
mydmctl staging join vault-1 join-request.json    # air-gapped: the request it wrote
mydmctl staging sync vault-1 --dir /srv/transfer  # once; or --every 30 to keep running
```

`sync` imports every results bundle in `<dir>/inbox` in bundle-number order (whole `.tar` files
and split ones through their `.parts.json`), moves each to `done/` (also one the server already
had) or to `failed/` with a `.error.txt` beside it, and writes a new work bundle to `<dir>/outbox`
once the staging side has taken the previous one away (a work bundle is written under a temporary
name first, so a copier never takes half a file). Schedule it with cron
(`*/30 * * * * mydmctl staging sync vault-1 --dir /srv/transfer`) or Task Scheduler; it signs in
like any other command (`MYDMCTL_TOKEN` with an API token of role Admin, or a saved profile).

On the staging machine, the same image run with `MDM_ROLE=staging`, a PostgreSQL database of its
own (`MDM_DATABASE_URL`), its content store and a volume for `MDM_STAGING_STATE_DIR` (default
`/var/lib/mdm/staging`; it holds the machine's private keys):

```sh
mdm-staging setup mydm-staging-vault-1.json            # over HTTPS: paired, done
mdm-staging setup mydm-staging-vault-1.json --offline  # air-gapped: writes join-request.json
mdm-staging sync-folder /srv/transfer [--part-mb 1024] # air-gapped: takes outbox/, fills inbox/
mdm-staging sync                                       # over HTTPS, now instead of on the timer
mdm-staging status                                     # paired with whom, how far it got
mdm-staging rotate-key                                 # replace the key that signs results
```

The running service exchanges by itself every `MDM_STAGING_SYNC_SECS` (default 600): over HTTPS when
it is paired that way, and through `MDM_STAGING_TRANSFER_DIR` when that is set. A container can be
set up without a shell: mount the setup file and name it in `MDM_STAGING_SETUP_FILE`; it is used
once. The setup file and `join-request.json` hold the one-time join token: delete them afterwards.
Feeds with credentials also need the private feed key, `MDM_FEED_KEYS`, on the staging machine.

For media with a file size limit (FAT32: 4 GB), `split` and `join-parts` cut a bundle into parts
of a fixed size and put it back together, naming a missing or damaged part.

## Notes

- `mydmctl` uses API version 1 (`/api/v1`). A later server keeps serving `/api/v1` beside any newer
  version, so an older `mydmctl` keeps working, and fields a newer server adds show up in `-o json`
  and `--columns` without an update.
- Destructive commands (`devices wipe`, `devices unenroll`, `groups delete`, `policies delete`, `users delete`) ask
  you to type a confirmation word, or need `--yes` in scripts.
- Secrets the server shows once (new enrollment tokens, API tokens, boot codes, one-liners, the
  Android QR code) are printed once and never saved by `mydmctl`.

## App control

Allow and block lists (`PLAN.md` "Application allow and block lists (app control)", guide `docs/APP-CONTROL.md`):

```sh
mydmctl app-lists create "Office PCs" --platform windows --kind allow
mydmctl app-lists list
mydmctl app-control catalog --platform windows --q firefox       # apps devices reported
mydmctl app-lists add-from-inventory <list> --app <app key>
mydmctl app-lists add <list> --match '{"kind":"path","path":"C:\\Tools\\"}'
mydmctl app-control suggest <list> --days 14                       # what training saw
mydmctl app-lists decide <list> --state approved <key> <key>
mydmctl app-lists files <list>                                     # file paths per app, and what approves each
mydmctl app-lists files-decide <list> --app <app id> --state approved <sha256>
mydmctl app-lists learn <list> --devices 5 --percent 80 --days 3   # learn app updates from devices
mydmctl app-lists learn <list> --platform-percent 10               # 10 % of all the platform's devices instead of a number
mydmctl app-lists learn <list> --scan-days 7                        # also after 7 days in quarantine with clean malware scans
mydmctl app-lists learn <list> --train-group <group-id>             # install the list's tracked apps there and learn their files
mydmctl app-lists self-update <list> --app <app-id>                 # the app stays allowed when it updates itself
mydmctl app-lists learnt <list>                                    # learned versions, and why one waits
mydmctl app-lists learnt-decide <list> <version id> --state approved
mydmctl app-lists publish <list> --note "first version"
mydmctl app-control replay <list> --days 14                        # what it would block
mydmctl app-control train <device> --for 7d                        # one device, a while
mydmctl app-control train <device> --stop
mydmctl app-control suspend <device> --for 1h                      # emergency: audit only
mydmctl app-control events --kind blocked
mydmctl app-control requests
mydmctl app-control approve <request> --minutes 1440               # or --add-to-list <list>
mydmctl app-control deny <request> --note "use the approved editor"
```
