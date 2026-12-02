# The admin command line (`mdmctl`)

`mdmctl` manages a MyDM server from a terminal or a script. It talks only to the public admin API
(`/api/v1`), exactly like the [web console](WEB-ADMIN.md), so it can do what your account may do
there and nothing more: the server checks your role and device-group scope on every call and writes
every change to the audit log under your name.

It is one program for Windows, Linux and macOS with no runtime to install.

## Getting it

Build it from the repository (Rust, from `server/`):

```sh
cargo build --release -p mdmctl          # target/release/mdmctl(.exe)
```

Copy the binary anywhere on your `PATH`.

## Signing in

```sh
mdmctl login --server https://mdm.example.com
```

It asks for your console username, password and the 6-digit code from your authenticator app (or
`--factor recovery` for a recovery code, `--factor hotp` for a hardware token code), like the
console's sign-in page. You get a console session (12 hours by default, the server setting
`auth.session_hours`) saved in your profile, so later commands need no password.

Other ways in:

| Way | Command | When |
| --- | --- | --- |
| API token | `mdmctl login --server … --token-stdin` and paste the `mdmapi_…` token | Scripts and CI; accounts that sign in only with a security key (mdmctl can't use one). Create the token on the console's **Access → API tokens** page or with `mdmctl tokens create` |
| Environment | `MDMCTL_SERVER=… MDMCTL_TOKEN=… mdmctl devices list` | One-off scripts; nothing is saved |
| Token file | `mdmctl --token-file /run/secrets/mdm devices list` | Containers and services (`-` reads stdin) |
| Single sign-on | not yet: sign in to the console and create an API token | |

A token is never accepted as a command-line argument, because other users of the machine could
read it from the process list. Passwords are read without echo, or from stdin with
`--password-stdin`.

`mdmctl whoami` shows your account, role, permissions and group scope. `mdmctl logout` ends the
session on the server and removes the token from the profile.

**Servers with a private certificate:** a lab or air-gapped server whose TLS certificate comes from
the MyDM root CA needs that root: `mdmctl login --server https://mdm.lan --ca-cert root.pem` (saved
in the profile). Plain `http://` works for `localhost` and lab networks only; use HTTPS everywhere
else.

### Several servers

Each sign-in is saved as a **profile** (`default` unless you pass `--profile <name>`):

```sh
mdmctl --profile lab login --server http://localhost:8080
mdmctl profiles list
mdmctl profiles use lab           # make it the default
mdmctl --profile prod devices list
```

Profiles are kept in `%APPDATA%\MyDM\mdmctl.json` on Windows and `~/.config/mydm/mdmctl.json`
elsewhere (`MDMCTL_CONFIG` overrides it), readable only by you.

## Output

Lists print as tables; `-o wide` doesn't shorten long values, `-o json` prints the server's answer
unchanged for scripts and `jq`. `--columns hostname,os_version,last_seen` picks the columns (dotted
paths reach nested fields) and `--no-headers` leaves the header out.

```sh
mdmctl devices list --platform windows --columns id,hostname --no-headers
mdmctl -o json devices get 0193… | jq .compliance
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
| Anything else | `mdmctl api <METHOD> <path> [-d JSON or @file] [-q key=value]`, e.g. `mdmctl api GET security-tools/gaps` |

`mdmctl <command> --help` lists every option.

Viewing escrowed passwords and BitLocker keys needs the console's fresh second step and a reason,
so `mdmctl` lists only their metadata (`devices credentials`); use the console to view one.

## Offline keys (`mdmctl keytool`)

The keys that must never be on the server (the trust root, release keys, the X.509 root CA and
the agent index key) are made and used with `mdmctl keytool <command>`, on an offline machine.
It needs no sign-in and sends nothing. `mdmctl keytool help` lists the commands; their options are
the same as the older `mdm-keytool` program's, which is still installed as an alias so existing
scripts keep working.

```sh
mdmctl keytool root-new --version 1 --out root-1.json
mdmctl keytool manifest-sign --key root-1.json --in draft.json --out signed.json
mdmctl keytool release-sign --key release-1.json --tenant <uuid> --version 0.5.0     --from-index agent-index.json --index-keys index-1:<public key> --out release.json
```

## Examples

Enroll Linux PCs into a group:

```sh
mdmctl groups create Laptops
mdmctl enroll one-liner --platform linux --group Laptops --max-uses 20 --ttl-hours 48
```

Start from a template, check it, and roll it out:

```sh
mdmctl policies from-template windows-disable-telemetry
mdmctl policies version "Turn off telemetry (Windows)"
mdmctl groups assign Laptops --policy "Turn off telemetry (Windows)"
```

Edit a policy as JSON and publish the next version:

```sh
mdmctl -o json policies version Baseline > baseline.json
# edit baseline.json
mdmctl policies publish Baseline -f baseline.json
```

Import device users and assign a device:

```sh
mdmctl users import people.csv           # header: username,display_name,email,department,employee_id
mdmctl devices set 0193… --user alice
```

Upload an app and use the setting it returns:

```sh
mdmctl -o json apps upload-desktop 7z2409-x64.msi | jq .setting
```

A script with an API token (read-only role):

```sh
export MDMCTL_SERVER=https://mdm.example.com
export MDMCTL_TOKEN="$(cat /run/secrets/mdm-readonly)"
mdmctl -o json devices list --all | jq -r '.items[] | select(.compliance != "compliant") | .hostname'
```

## Notes

- `mdmctl` uses API version 1 (`/api/v1`). A later server keeps serving `/api/v1` beside any newer
  version, so an older `mdmctl` keeps working, and fields a newer server adds show up in `-o json`
  and `--columns` without an update.
- Destructive commands (`devices wipe`, `devices unenroll`, `groups delete`, `users delete`) ask
  you to type a confirmation word, or need `--yes` in scripts.
- Secrets the server shows once (new enrollment tokens, API tokens, boot codes, one-liners, the
  Android QR code) are printed once and never saved by `mdmctl`.

## App control

Allow and block lists (`PLAN.md` "Application allow and block lists (app control)", guide `docs/APP-CONTROL.md`):

```sh
mdmctl app-lists create "Office PCs" --platform windows --kind allow
mdmctl app-lists list
mdmctl app-control catalog --platform windows --q firefox       # apps devices reported
mdmctl app-lists add-from-inventory <list> --app <app key>
mdmctl app-lists add <list> --match '{"kind":"path","path":"C:\\Tools\\"}'
mdmctl app-control suggest <list> --days 14                       # what training saw
mdmctl app-lists decide <list> --state approved <key> <key>
mdmctl app-lists publish <list> --note "first version"
mdmctl app-control replay <list> --days 14                        # what it would block
mdmctl app-control train <device> --for 7d                        # one device, a while
mdmctl app-control train <device> --stop
mdmctl app-control suspend <device> --for 1h                      # emergency: audit only
mdmctl app-control events --kind blocked
mdmctl app-control requests
mdmctl app-control approve <request> --minutes 1440               # or --add-to-list <list>
mdmctl app-control deny <request> --note "use the approved editor"
```
