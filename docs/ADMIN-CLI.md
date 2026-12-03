# The admin command line (`mydmctl`)

`mydmctl` manages a MyDM server from a terminal or a script. It talks only to the public admin API
(`/api/v1`), exactly like the [web console](WEB-ADMIN.md), so it can do what your account may do
there and nothing more: the server checks your role and device-group scope on every call and writes
every change to the audit log under your name.

It is one program for Windows, Linux and macOS with no runtime to install.

## Getting it

Build it from the repository (Rust, from `server/`):

```sh
cargo build --release -p mdmctl          # target/release/mydmctl(.exe)
```

Copy the binary anywhere on your `PATH`.

### Upgrading from `mdmctl`

Up to 2 Dec 2026 the command was called `mdmctl`. It is now `mydmctl`; nothing else about it
changed, and your saved sign-ins come along:

- **Saved sign-ins:** the first time `mydmctl` runs and finds only the old file
  (`%APPDATA%\MyDM\mdmctl.json`, `~/.config/mydm/mdmctl.json`), it reads it and saves a copy as
  `mydmctl.json` next to it. The old file stays, so an old copy of the tool keeps working; delete
  it once you no longer need it (it holds tokens).
- **Environment variables:** `MYDMCTL_SERVER`, `MYDMCTL_TOKEN`, `MYDMCTL_PROFILE`,
  `MYDMCTL_CA_CERT` and `MYDMCTL_CONFIG`. The old `MDMCTL_*` names still work when the new one
  isn't set; switch scripts and CI secrets to the new names at your own pace.
- **By hand:** replace the old binary with `mydmctl` and change scripts that call `mdmctl` (or keep
  a link or alias named `mdmctl` to `mydmctl` while you change them). The cargo package is still
  `mdmctl` (`cargo build -p mdmctl`).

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
| API token | `mydmctl login --server … --token-stdin` and paste the `mdmapi_…` token | Scripts and CI; accounts that sign in only with a security key (mydmctl can't use one). Create the token on the console's **Access → API tokens** page or with `mydmctl tokens create` |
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
| Devices | `devices list` (`-q` search, `--platform`, `--status`, `--group`, `--user`, `--unassigned`, `--hide-retired`), `get`, `inventory <id> [section]`, `changes`, `apps`, `reports`, `commands`, `credentials`, `set <id> --asset-tag … --user …/--no-user`, `unlock-code` |
| Remote actions | `devices sync`, `lock`, `reboot`, `message <id> "text"`, `wipe --yes`, `unenroll [--keep-settings] --yes`, and any command type with `devices command <id> <type> --params '{…}'` |
| Groups | `groups list`, `create`, `delete`, `policies <group>`, `assign <group> --policy Baseline --policy "Wi-Fi@3:10"` (policy, optional version, optional priority; replaces the group's list), `unassign`, `settings` |
| Policies | `policies list`, `get`, `version <policy> [n]`, `create`, `update`, `publish <policy> -f settings.json`, `templates`, `from-template <id>`, `setting-types` |
| Enrollment | `enroll tokens`, `create-token`, `revoke-token`, `one-liner` (Linux and Windows install commands), `android-qr [--svg qr.svg] [--wifi-ssid …]` |
| Apps | `apps list`, `get`, `upload-android <apk>`, `upload-desktop <msi/exe/deb/rpm>`, `upload <file>` (content store), `content`, `installed`, `releases`, `feeds`, `sources`, `versions`, `approve`/`reject <source> <version>` |
| Windows updates | `updates list`, `get`, `catalogs`, `approvals`, `approve <update> --group … [--action optional] [--deadline …]`, `revoke` |
| Network boot | `boot images`, `add-image`, `retire-image`, `profiles`, `add-profile -f`, `update-profile`, `retire-profile`, `hosts`, `add-host`, `delete-host`, `pairings`, `approve <id> --number …`, `reject`, `codes`, `add-code`, `revoke-code`, `sessions`, `session`, `cancel-session`; arm a reinstall with `devices reinstall <id>` |
| Device users | `users list`, `get`, `create --username …`, `update`, `delete`, `import users.csv` |
| Administrators | `admins list`, `create <name> --role admin`, `reset <id> --password/--disabled true` |
| API tokens | `tokens list`, `create <name> --role helpdesk [--group …] [--ttl-days …]`, `revoke` |
| Admin rights | `admin-access list`, `approve`, `deny`, `revoke`, `grant <device> --account … --minutes 30` |
| Server settings | `settings list [--category …]`, `get <key>`, `set key=value …`, `reset <key>`, `history`, `export`, `import <file>`, `requests` |
| Banned clients | `bans list [--limit n]`, `bans unban <address>` (addresses banned for failed sign-ins or enrollments, or probing) |
| Compliance and audit | `compliance summary`, `results`, `failing-rules`; `audit [--limit n]` (warns if the hash chain is broken) |
| Offline keys | `keytool root-new`, `manifest-show`, `manifest-sign`, `release-key-new`, `release-sign` (from package files or `--from-index`), `index-key-new`, `index-make`, `index-sign`, `ca-root-new`, `ca-sign-intermediate` (see below) |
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
mydmctl web-apps manifest Intranet
```

Malware scan results of an upstream version of a tracked app:

```sh
mydmctl apps scans <source id> 1.2.0
mydmctl apps rescan <source id> 1.1.0 1.2.0   # again, with the current signatures
```

Import device users and assign a device:

```sh
mydmctl users import people.csv           # header: username,display_name,email,department,employee_id
mydmctl devices set 0193… --user alice
```

Upload an app and use the setting it returns:

```sh
mydmctl -o json apps upload-desktop 7z2409-x64.msi | jq .setting
```

A script with an API token (read-only role):

```sh
export MYDMCTL_SERVER=https://mdm.example.com
export MYDMCTL_TOKEN="$(cat /run/secrets/mdm-readonly)"
mydmctl -o json devices list --all | jq -r '.items[] | select(.compliance != "compliant") | .hostname'
```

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
