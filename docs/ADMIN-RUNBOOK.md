# Admin runbook

For the person who runs a MyDM server: what to look at every day, week, month and year, and what to do when something goes wrong. It says what to do and links to the guide with the details.

The console is `https://mdm.example` in the examples. The command line is [`mydmctl`](ADMIN-CLI.md). Commands for the server itself are run on the container host, in the folder with your `compose.yml` and `mdm.env`; with Podman, write `podman compose` instead of `docker compose`. **Can't be undone** marks the steps to think about first.

<!-- toc:begin -->
**Contents**

- [Before you need it](#before-you-need-it)
- [Who needs which role](#who-needs-which-role)
- [Routine checks](#routine-checks)
  - [Every day](#every-day)
  - [Every week](#every-week)
  - [Every month](#every-month)
  - [Every year](#every-year)
- [Routine work](#routine-work)
  - [Backups](#backups)
  - [Test a restore](#test-a-restore)
  - [Update the server and agents](#update-the-server-and-agents)
  - [Key calendar](#key-calendar)
  - [Replace a signing key](#replace-a-signing-key)
- [When something goes wrong](#when-something-goes-wrong)
  - [The server doesn't start](#the-server-doesnt-start)
  - [The database is down or full](#the-database-is-down-or-full)
  - [A disk is full](#a-disk-is-full)
  - [Devices can't connect](#devices-cant-connect)
  - [A device doesn't get its policy](#a-device-doesnt-get-its-policy)
  - [A bad policy went out](#a-bad-policy-went-out)
  - [A bad agent or app version](#a-bad-agent-or-app-version)
  - [A lost or stolen device](#a-lost-or-stolen-device)
  - [Nobody can sign in, or an admin lost the second step](#nobody-can-sign-in-or-an-admin-lost-the-second-step)
  - [A leaked token or password](#a-leaked-token-or-password)
  - [A leaked signing key](#a-leaked-signing-key)
  - [Restore onto a new machine](#restore-onto-a-new-machine)
  - [An expired certificate](#an-expired-certificate)
  - [A banned address or too many requests](#a-banned-address-or-too-many-requests)
- [After an incident](#after-an-incident)
<!-- toc:end -->

## Before you need it

Have these ready. Most of the incidents below can't be solved without them.

| What | Where it comes from | Where to keep it |
| --- | --- | --- |
| `mdm.env` with `MDM_KEK` and the database password | You wrote it when you installed the server | A copy away from the server, such as a password manager. A backup holds only the names of the variables that are set, never their values. **Without the `MDM_KEK` a backup restores a database whose signing keys, stored passwords and recovery keys nobody can open** |
| The recovery kit, or the trust root and root CA files | [Key setup](FIRST-RUN.md#key-setup), or `mydmctl keytool` | Offline, in two places. Keep its passphrase apart from it |
| The private backup key | `mydmctl keytool backup-key-new --kid backup-1 --out backup-1.txt`, run away from the server | Offline. Nobody can read a backup without it, you included |
| The release key, if you sign agent releases | `mydmctl keytool release-key-new` ([updates](UPDATES.md#releasing-an-agent-version-to-devices)) | Offline |
| The sheet of the emergency account | **Settings → Console accounts → Emergency account** ([guide](WEB-ADMIN.md#the-emergency-account-owner)) | A safe |
| A second Owner | **Settings → Console accounts** | A person who can sign in while you are away |
| Recent backups on another machine | Copy the backup folder ([backups](#backups)) | Not only on the server's own disk |

## Who needs which role

Give people the smallest role that does their job, and limit it to device groups where you can. Custom roles are possible too ([roles](WEB-ADMIN.md#roles)).

| Task | Smallest built-in role |
| --- | --- |
| Look at devices, groups and compliance | Read-only |
| Read the audit log and see keys and certificates | Auditor |
| Sync, lock or message a device, show a stored password, give out offline codes, let a device back in | Helpdesk |
| Approve, reject, pause and roll back app versions | App manager (moving a single group also needs policy rights: Admin) |
| Write policy drafts | Policy author (can't publish) |
| Publish and assign policies, wipe and replace devices, lost mode, agent rollout, lift a ban, most settings | Admin |
| Signing keys and certificate authorities, console accounts, API tokens, roles, security settings, **Run now** for a backup, approving a server update | Owner |

Have at least two Owners who use their own accounts. Use the emergency account only when nobody else can sign in.

## Routine checks

### Every day

1. Open **Devices → Overview** (`#/dashboard`). **Needs attention** collects what waits for you: certificates and keys that end soon, approvals, failed commands and devices asking to come back. Each tile opens its list. **Nothing needs your attention** covers only the pages your role may open ([home page](WEB-ADMIN.md#home-page)).
2. On the same page, open the devices that are **not compliant**. On a device's page, **Settings on the device** names the setting that failed and why.
3. Look at **Settings → Backups**. The newest run must be **Done** and from last night. The page warns when the last good backup is more than 36 hours old.
4. If you use ransomware protection, look at **Security → Ransomware** for open incidents ([guide](RANSOMWARE-PROTECTION.md#incidents)).

From a terminal or a monitoring script:

```sh
mydmctl devices list --compliance non_compliant
mydmctl devices failed-commands
mydmctl backups list
mydmctl pki health
```

Your monitoring can also fetch `https://mdm.example/system/v1/status`, which needs no sign-in: it says whether the server is `starting`, `running`, `degraded` or `stopping`, and carries the backup warning.

### Every week

- **Devices not seen.** Open the figure on the home page, or run `mydmctl devices list --seen not_seen`. The limit is **Settings → Enrollment and devices → Not seen for** (7 days unless you changed it). Ask the person, [replace](REPLACE-AND-RESET.md) the device or [treat it as lost](#a-lost-or-stolen-device).
- **Disk space.** **Settings → Storage and cleanup** shows the free space on the content volume, the storage budget and when the budget is expected to be reached (`mydmctl storage show`). It measures only the volume with the content store. Check the disks of the database and of the backups on the host with `df -h`.
- **App updates.** **Apps → Updates** lists versions that need a review and halted rollouts. `mydmctl apps outdated` lists groups that are behind.
- **Windows update catalog.** **Settings → Windows and driver updates → Windows update catalog** shows **Last download** and **Next download**. With a schedule it is fetched every 7 days ([guide](WEB-ADMIN.md#the-windows-update-catalog)).
- **Agent rollout.** **Settings → MyDM updates → Agent and server updates** shows per release how many devices run it and how many rolled back.
- **Failing rules.** If you use compliance profiles, **Security → Compliance → Failing rules** shows the rules that fail on the most devices.

### Every month

- **Test that a backup restores.** See [below](#test-a-restore).
- **Install the new server and agent release**, if there is one ([updating](#update-the-server-and-agents)).
- **Look at the certificates and keys**: **Settings → Certificate authorities → Certificate health**, and **Signing keys** for the **Valid until** dates.
- **Look at who has access**: console accounts, API tokens and enrollment tokens. Revoke what nobody uses (`mydmctl admins list`, `mydmctl tokens list`, `mydmctl enroll tokens`).
- **Read the audit log** for actions you didn't expect, and check that it says the hash chain is intact (**Security → Audit log**, `mydmctl audit --limit 200`).
- **Read the cleanup report**: **Settings → Storage and cleanup → Cleanup**. **Preview** shows what a run would do.

### Every year

- Go through the [key calendar](#key-calendar).
- Check that you can still open the recovery kit and that the offline copies are readable.
- Replace the emergency account's password (**Replace password**) and print a new sheet. The console reminds you after `auth.break_glass_max_age_days` (365 days).
- Practice one incident from this page with the people who would have to handle it.

## Routine work

### Backups

Backups are off until `MDM_BACKUP_RECIPIENTS` and `MDM_BACKUP_DIR` are set. The shipped compose file sets the folder, so there you only add the public line that `backup-key-new` printed. From then on a backup runs every night at `backup.hour_utc` (2:00 UTC), and 7 daily, 4 weekly and 12 monthly ones are kept.

| Status in the list | What it means |
| --- | --- |
| **Done** | Written and complete. **Restore checked** says it was also restored into a scratch database, which happens once a week, or every night with `backup.verify_every_run` |
| **Not restorable** | The files were written but the test restore failed. Read the error, fix it and choose **Run now** |
| **Failed** | Nothing usable was written. Usual causes: the target folder is full, missing or not writable |
| **Skipped** | The run before it was still going |

Copy the **whole** backup folder to another machine. The dated folders (such as `20261201T020000Z`) hold the database, and the folder `content` beside them holds the files that all of them share.

While backups are on, PostgreSQL also keeps its write-ahead log in the volume `pgwal`, and each backup empties it. When backups keep failing that volume grows, so repair them soon.

### Test a restore

Do this on another machine that devices can't reach, never on the running server:

1. Copy the backup folder, `compose.yml`, the folder `postgres` beside it and your `mdm.env` there. In that copy of `mdm.env`, leave `MDM_BACKUP_RECIPIENTS` empty and set `MDM_STAGING=off`.
2. Follow [Restore onto a new machine](#restore-onto-a-new-machine) with the private backup key.
3. Sign in and check that your devices, policies and accounts are there, and that a file from the content store downloads.
4. Delete the test server with its volumes, the copied `mdm.env` and the key.

### Update the server and agents

1. Read the release's section in [UPGRADING.md](UPGRADING.md), above all the **By hand** items.
2. Make sure last night's backup is **Done**, or choose **Run now** and wait for it.
3. Update the server. With the [host updater](UPDATES.md#server-updates) installed, an Owner approves the version on **Settings → MyDM updates → Agent and server updates**; it saves the database, starts the new image and goes back to the old one if that doesn't start. Without it, set the new version in your compose file or `mdm.env` and run `docker compose --env-file mdm.env pull`, then `docker compose --env-file mdm.env up -d`.
4. Open the console. **After the upgrade** shows the release notes and checks what is left for you to do.
5. Sign and roll out the new agent release, to a trial group first ([how](UPDATES.md#rollout-of-agent-releases)).

Agents work with a newer server, so there is no hurry to update them on the same day.

### Key calendar

What has to be renewed, from the [key inventory](design/key-inventory-and-rotation.md). MyDM warns about certificate authorities 180 days ahead (`pki.ca_warn_days`) and about signing keys 60 days ahead (`pki.key_warn_days`). For the rows marked with a star it doesn't: put them in your own calendar.

| Key | Every | How |
| --- | --- | --- |
| Command key | 1 year (`signing.command_key_days`) | [Replace a signing key](#replace-a-signing-key) |
| Policy key | 2 years (`signing.policy_key_days`) | The same |
| Vault key | 1 year | The same, but made with `mydmctl api POST keys -d '{"role":"vault"}'`. Activating it seals the stored passwords again in the background |
| Release key | 3 years | Make it offline and register it ([updates](UPDATES.md#releasing-an-agent-version-to-devices)) |
| Trust root | 10 years | Register the next root while the old one still signs ([server README](../server/README.md#keys-and-secrets)) |
| Root CA | 15 years | [Certificate authorities](WEB-ADMIN.md#certificate-authorities) |
| Other certificate authorities | 5 years, start a year before | The same page, **New intermediate** |
| Backup key * | 3 years | Add the new public line to `MDM_BACKUP_RECIPIENTS`, separated by a comma, and remove the old line later. Every backup can be read with each key listed when it was made. Keep the old private key as long as you keep backups made with it |
| `MDM_KEK` * | 1 year | Put the new key **first** and keep the old one behind it, separated by a comma, then restart. **Never remove an old one**: the signing keys and other stored secrets stay wrapped with the key they were made under |
| Reverse proxy key `MDM_DEVICE_PROXY_KEYS` * | 1 year | List old and new, change the proxy, then remove the old one |
| Tokens in `MDM_ADMIN_TOKENS` * | When someone who knew one leaves | List old and new, restart, change what uses it, then remove the old one and restart |
| API tokens | They end by themselves | Make a new one before the old one ends |
| Server and device certificates | Renewed by themselves | Nothing to do. A device renews once 70 % of its certificate's life has passed |

### Replace a signing key

For the policy and command key, on **Settings → Signing keys** (Owner; [guide](WEB-ADMIN.md#keys)):

1. **New policy key** or **New command key**. It appears as *next* and signs nothing yet.
2. **Download draft manifest**.
3. On the offline machine: `mydmctl keytool manifest-sign --key root-1.json --in key-manifest-draft.json --out signed.json`. If your keys are in a recovery kit, `mydmctl keytool kit-open --in <kit> --out <folder>` writes the key files first. Delete that folder afterwards.
4. **Upload signed manifest**.
5. Wait until nearly all devices have synced; the design asks for 30 days or 95 % of them. A device learns the new key only from this manifest.
6. **Activate**. The old key becomes *retiring*: what it signed stays valid until the key's own end date.
7. After 90 days, and once no assigned policy was signed with it, **Retire** the old key. **Can't be undone.**

## When something goes wrong

Look at three things first: the home page, `https://mdm.example/system/v1/status`, and the log:

```sh
docker compose --env-file mdm.env ps
docker compose --env-file mdm.env logs --tail 200 mdm
docker compose --env-file mdm.env logs --tail 200 db
```

Devices keep enforcing the last policy they got while the server is away. An outage is rarely a reason to hurry a step that can't be undone.

### The server doesn't start

**Symptom:** instead of the console, the browser shows a status page: **The server is starting** or **The server isn't working properly**. It updates by itself.

**The server is busy. Still loading…** at the top of the console is something else: the server runs, but answers late. Pages go on by themselves. If you see it often, look at the memory and processor use of the machine; a full swap space is the usual cause.

**Check:** the service that is *failing*, and the error line below it. **Recent steps** shows what happened. A service counts as failing after 5 stops in 5 minutes and is then tried again up to once a minute.

| What it says | What to do |
| --- | --- |
| A step with progress | Wait. After an upgrade, database changes can take a while. Don't restart the server in the middle |
| `connecting to PostgreSQL` | See [the database](#the-database-is-down-or-full) |
| `running migrations` | Keep the log and don't try again by hand. Go back to the previous version ([UPGRADING.md](UPGRADING.md)) and report the error |
| `MDM_ADMIN_TOKENS (or MDM_ADMIN_TOKEN) is not set`, `every admin token must be at least 32 characters` | Set one in `mdm.env`. The server needs at least one, also when nobody uses it |
| `MDM_KEK is not set` (a warning in the log) | The server runs, but can't publish policies or send commands. Put the **original** value back; a new one can't open what is stored |

**No status page at all:** the container isn't running, or a proxy in front can't reach it. `docker compose logs mdm` says why the supervisor stopped, for example `MDM_STAGING must be` followed by the values it takes, or too few connections in `MDM_DB_CONNECTIONS`. If only the address behind your proxy fails, check the proxy and `MDM_TRUSTED_PROXIES` ([reverse proxy](REVERSE-PROXY.md)).

### The database is down or full

**Symptom:** the status page shows `connecting to PostgreSQL`, or the console answers with internal errors.

**Check:** `docker compose ps` and the log of `db`. `No space left on device` means a full disk, `too many clients` too many connections.

**Do:**

- **Stopped:** `docker compose --env-file mdm.env up -d db`, and wait until it is healthy.
- **Disk full:** go to [a full disk](#a-disk-is-full).
- **Too many connections:** lower `MDM_DB_CONNECTIONS` for MyDM or raise PostgreSQL's `max_connections` ([server README](../server/README.md)).
- **Damaged data:** stop both containers, copy the volume `pgdata` as it is, then [restore a backup](#restore-onto-a-new-machine) into a new volume.

Never delete files inside `pgdata` to make room, `pg_wal` included. That destroys the database.

### A disk is full

**Check:** `df -h` and `docker system df` on the host. Find out which volume grew: the content store (`mdmdata`), the database (`pgdata`), the write-ahead log (`pgwal`) or the backups (`mdmbackups`).

**Do:**

1. Make room outside MyDM first, for example with old container images or logs of other programs, or enlarge the disk.
2. **Content store:** **Settings → Storage and cleanup → Cleanup → Preview** lists the files nothing uses. Turn on **Delete unused files** (`cleanup.delete_files`, Owner) and choose **Run now**, or set `storage.mode` to delete them whenever the budget is reached. Files in use are never deleted. **Deleted files can't be brought back**, except from a backup.
3. **`pgwal`:** it grows because backups fail. Repair the cause and choose **Run now**: a finished backup empties it.
4. **Backups:** move them to a larger disk, or lower `backup.keep_daily`, `backup.keep_weekly` or `backup.keep_monthly` (Owner).
5. **Database:** `mydmctl storage show -o json` lists its largest tables. The settings `history.*` say how long reports and results are kept; the nightly cleanup applies them.

### Devices can't connect

**Symptom:** many devices aren't seen any more, or one device says it can't reach MyDM.

```mermaid
flowchart TD
  A["Devices can't connect"] --> B{"All devices<br/>or only some?"}
  B -->|"All"| C{"Does the console<br/>work?"}
  C -->|"No"| D["Server doesn't start<br/>or a full disk"]
  C -->|"Yes"| E{"Name, port and<br/>certificate right?"}
  E -->|"No"| F["Repair DNS, firewall,<br/>proxy or MDM_TLS_NAMES"]
  E -->|"Yes"| G["Look at bans<br/>and the server log"]
  B -->|"One site"| H["Look at its network,<br/>firewall and ban list"]
  B -->|"One device"| I{"What does the<br/>device say?"}
  I -->|"Re-enrollment needed"| J["Let it reconnect,<br/>if you know where it is"]
  I -->|"Wrong date"| K["Correct the clock"]
  I -->|"No connection"| L["Run the network<br/>troubleshooter"]
```

**The address.** Devices keep the server address they enrolled with (`MDM_PUBLIC_URL` at that time). Never let that name go: if it changes, keep the old one pointing at the server until every device has enrolled again. If you use the name `mydm-device.` followed by the console's name, a missing record is no problem ([one DNS name](REVERSE-PROXY.md#with-one-dns-name)).

**The certificate.** From another machine, look at the certificate the server presents:

```sh
openssl s_client -connect mdm.example:8443 -servername mdm.example </dev/null | openssl x509 -noout -subject -enddate -ext subjectAltName
```

It must carry the name devices use and must not have ended. It comes from MyDM's own certificate authority, so a browser warns about it and devices trust it. A proxy that puts its own certificate in front of the device address cuts devices off ([devices on 443](REVERSE-PROXY.md#devices-on-443)).

**The ports.** See [when a port is closed](PORTS.md#when-a-port-is-closed). Without 8883 devices still work and only react more slowly.

**One device.**

- On Windows, Linux and FreeBSD, `mydm-agent status` shows the last sync and its error. `mydm-agent netcheck` tests names, route, proxy, certificate and firewall, and `mydm-agent netcheck --recover` also relaxes MyDM's own settings for a while ([network troubleshooter](NETWORK-TROUBLESHOOTER.md)). The log is `agent.log` in `%ProgramData%\MyDM` on Windows; on Linux use `journalctl -u mydm-agent`, on FreeBSD read `/var/log/mydm/agent.log`.
- **Wrong clock:** a certificate looks expired or not yet valid. The agent can correct the clock from the server's signed time. If it doesn't, set it by hand.
- **Re-enrollment needed:** its certificate ended more than 180 days ago. If you know where the device is, choose **Let it reconnect** on its page ([guide](WEB-ADMIN.md#let-a-device-back-in)). Don't do it for a lost device.

After an outage devices come back spread out, some of them hours later. **Sync now** in the tray or app makes one try at once.

### A device doesn't get its policy

**Symptom:** the device is seen, but a setting isn't there.

**Check, in this order:**

1. **The group.** The device's page names its group. Under **Devices → Groups** the policy must be assigned, in the version you mean. Publishing a new version doesn't assign it.
2. **Effective policy** on the device's page shows which policy each setting comes from and what it overrode ([guide](WEB-ADMIN.md#effective-policy)).
3. **Settings on the device** shows what the device made of it: *pending* and *failed* say why. *Unsupported* means the device's system or agent can't do it.
4. **Readiness**, on the same part of the page as the effective policy, shows what a setting needs and the device lacks ([guide](WEB-ADMIN.md#readiness)).
5. **The keys.** If no device gets anything new, look at **Settings → Signing keys**: a policy key and a command key must be *active* and not past **Valid until**. After an emergency change of the policy key, see [step 5 there](#a-leaked-signing-key).

**Do:** correct the policy or the assignment, then choose **Sync now** on the device's page.

### A bad policy went out

**Do this first,** before you look for the cause:

1. Open the group under **Devices → Groups**, pick the older version of the policy and save. Devices get the change at their next sync and undo what the newer version added.
2. For the same from a terminal, look at the current list with `mydmctl groups policies "Office PCs"`, then give the **whole** list again with the older version: `mydmctl groups assign "Office PCs" --policy "Baseline@3" --policy "Wi-Fi@2:10"`. Policies you leave out are removed from the group.
3. Do it for every group that has the bad version.
4. If the policy cut devices off the network, they can't fetch the older version. The built-in **MyDM connection** policy keeps the way to the server open and the agent's [network troubleshooter](NETWORK-TROUBLESHOOTER.md) relaxes MyDM's own settings after an hour without contact. Locked kiosks: [offline codes](OFFLINE-CODES.md).

**A rollback doesn't bring back** what a policy removed, such as uninstalled apps, and a device that was wiped stays wiped. Correct the policy, publish it as a new version and try it on a small group first.

### A bad agent or app version

**Agent,** on **Settings → MyDM updates → Agent and server updates**:

1. **Halt** the release. No further device gets it.
2. An agent that can't sync after its update goes back to the version before by itself. When more devices than `agent_updates.max_failure_percent` (10 %) do that, the release halts by itself.
3. Hold a group back with **Stay at or below version** under **Rollout per group**.
4. MyDM never offers a device an older agent than it runs, so an agent that syncs but misbehaves is repaired by a **newer** release.

**App,** on the app's page under **Apps → Updates**:

1. **Roll back** on the bad version moves every group on it to the previous approved version, rejects the bad one and pauses the rollout. **Move to…** does it for one group.
2. **Pin** a group to keep it on a version. **Pause** stops approvals and rollouts of the app.
3. **Resume automatic rollout** once a good version is there.

Not every installer can go back to an older version. Test it on one device, and look for *failed* on the others.

### A lost or stolen device

Act at once: a command waits for the device, but only reaches it while it is online.

1. **Lock** it from its page (`mydmctl devices lock <id>`).
2. **A company phone:** **Start lost mode** shows your message and a phone number, and reports where it is. **Locate** asks for one position ([guide](ANDROID-MANAGEMENT.md#location-and-lost-mode)). Lost mode doesn't take over the screen of phones with a work profile.
3. **Wipe** a phone when you don't expect it back. It erases a company phone completely, and only the work profile of a personal phone. The command waits up to 90 days. **Can't be undone**, and after it the phone can't be located any more.
4. **A computer can't be wiped from MyDM.** What protects its files is disk encryption: see on its page whether the drive was encrypted. **Unenroll** doesn't erase it either.
5. Change what the person used on it: their passwords, sign-ins to web apps and Wi-Fi passwords. End their single sign-on sessions too.
6. If the device asks to come back later, leave it refused. A **Wipe** or **Unenroll** still reaches it.

Write down the serial number and the BitLocker recovery key first if the police or an insurer will ask.

### Nobody can sign in, or an admin lost the second step

- **One admin lost the phone or security key:** a **recovery code** replaces the second step at the sign-in. Without one, an Owner chooses **Reset** for the account under **Settings → Console accounts** and sets a new password; the person sets up a second step again. From a terminal: `mydmctl admins reset <id> --password`. Make sure you speak to the right person before you do it.
- **Account locked:** after 10 wrong tries it is locked for 15 minutes (`auth.lockout_failures`, `auth.lockout_minutes`). Wait.
- **Single sign-on is down:** sign in with a local account.
- **No Owner can sign in:** use the [emergency account](WEB-ADMIN.md#the-emergency-account-owner). Its session lasts one hour, so repair or make a normal Owner account first. Afterwards sign in with that one, enter why it was used and choose **Replace password**.
- **No emergency account either:** put a new random token (32 characters or more) into `MDM_ADMIN_TOKENS` on the host, restart, and sign in with it through **Use an admin or API token instead** on the sign-in page. Make an Owner account and the emergency account, then take the token out again and leave another one there that nobody knows.
- **The sign-in page doesn't answer at all:** your address may be [banned](#a-banned-address-or-too-many-requests).

### A leaked token or password

| What leaked | Do |
| --- | --- |
| API token | **Settings → API tokens → Revoke**, or `mydmctl tokens revoke <id>`. It stops at once. **Can't be undone**: make a new one for the script |
| Enrollment token, one-line command or QR code | Revoke it on **Devices → Enrollment**, or `mydmctl enroll revoke-token <id>`. Then look for devices you don't know under **All devices** |
| A token in `MDM_ADMIN_TOKENS` | Replace it in `mdm.env` and run `docker compose --env-file mdm.env up -d`. It works until the server has restarted, with an Owner's rights |
| A console account's password | **Reset** the account; its sessions end |
| The emergency account's sheet | **Replace password** |
| A device's admin password or recovery key | On the device's page, **Rotate now** |
| `mdm.env` | The database password, the admin tokens and `MDM_KEK` are known. Replace the tokens and the password. The `MDM_KEK` alone opens nothing, but with a copy of the database it opens the signing keys: if both may be out, treat the [signing keys](#a-leaked-signing-key) as leaked too |

Then read what was done with it: **Security → Audit log** names the account or token of each action.

### A leaked signing key

Whoever has the policy or command key and can pose as the server can control devices. Act at once, on **Settings → Signing keys** (Owner), with the trust root at hand:

1. Make a **new key** of the same kind.
2. **Download draft manifest**, sign it offline and **Upload signed manifest**. A key can't be used before a manifest lists it.
3. **Revoke** the leaked key and enter the reason. The page offers to activate the new key in the same step. **Can't be undone.**
4. Download the draft **again**, sign it and upload it. Only this second manifest tells devices to refuse the leaked key. Devices that are off learn it at their next sync.
5. **For a policy key:** MyDM doesn't sign the existing policies again. Devices keep the policy they hold, but a device that asks for its whole policy, a newly enrolled one above all, refuses what the leaked key signed. So publish a new version of every policy in use and assign it to its groups, which signs the groups too. You can't publish the built-in policies (**MyDM roots**, **MyDM connection** and the **Settings** policy of each group) yourself: they get the new signature with their next change. Enroll a test device to see what is still refused; it is in the device's report.
6. **For a command key:** commands that still wait were signed with the leaked key and are refused. Send them again.

Other keys:

- **Vault key:** activate the new one first, wait until the stored passwords are sealed again (the log says `vault versions re-sealed`), then revoke. Rotate the passwords on the devices too.
- **Release key:** register a new one, list it in a manifest, then revoke the old one and publish another manifest.
- **Trust root:** the last valid one can't be revoked. Register the next root and let a manifest announce it, activate it, then revoke the leaked one.
- **A certificate authority's key:** [Certificate authorities](WEB-ADMIN.md#certificate-authorities), **Its key leaked**. **Can't be undone**; the page says how many devices must be enrolled again.

### Restore onto a new machine

You need the backup folder, the private backup key, the old `mdm.env` and the offline keys. Use the MyDM version that made the backup, or a newer one.

**A restore puts everything back to the time of the backup.** What was changed since is gone, and devices enrolled since are unknown and must be enrolled again. **Make sure the old server is off and stays off:** two servers with the same keys give devices contradicting orders.

1. Put `compose.yml`, the folder `postgres` beside it and `mdm.env` on the new machine. Keep `MDM_KEK`, `MDM_PUBLIC_URL` and `MDM_TLS_NAMES` as they were.
2. Start **only** the database. If MyDM starts first, it fills the database and the restore refuses it.

   ```sh
   docker compose --env-file mdm.env up -d db
   ```

3. Restore, with the whole backup folder and the key file in `/mnt/restore` on the host, readable for the container's user:

   ```sh
   docker compose --env-file mdm.env run --rm -v /mnt/restore:/restore:ro mdm \
     mdm-supervisor restore --from /restore/20261201T020000Z --identity /restore/backup-1.txt
   ```

   It checks every file, puts the content store and the database back, and ends with `database restored`. `the database already has … tables: restore only into an empty database` means that MyDM ran before: remove the new, empty installation's database volume and start again at step 2. **Never do that on a server whose data you still need.**
4. Start everything: `docker compose --env-file mdm.env up -d`.
5. Point the DNS name devices use at the new machine, and open the [ports](PORTS.md).
6. Take the private backup key off the machine.
7. Check the home page, **Settings → Backups** and one device with **Sync now**.
8. **Groups changed since the backup:** devices refuse an older revision of a group than the one they hold. Set the group's policies right and save it again, once for every change that was lost, until the devices stop reporting it.

**To a certain minute.** With the write-ahead log in the backups, `mdm-supervisor restore --at "2026-12-05 14:30" --from <folder with all backups> --identity <key file> --pgdata-out <new folder>` (time in UTC) writes a new PostgreSQL data folder instead. Its last lines say what to do with it: give it to PostgreSQL's user, start PostgreSQL 17 on it with an empty archive, wait until it has recovered, then start MyDM ([design](design/backup-upgrade-and-rollback.md)).

### An expired certificate

| Which one | What happens | Do |
| --- | --- | --- |
| The device address (8443) and MQTT | All devices lose the connection | With `MDM_TLS_NAMES`, MyDM renews its own certificate. If it ended all the same, look in the log and at the **Server TLS** certificate authority. With your own files in `MDM_TLS_CERT` and `MDM_TLS_KEY`, replace them and restart |
| The console's address behind a proxy | Browsers warn, devices are fine | Renew it in the proxy |
| The device identity or server TLS authority | Devices can't renew, or refuse the server | **New intermediate** for that role, sign its request with the recovery kit or offline, and upload it ([guide](WEB-ADMIN.md#certificate-authorities)) |
| The root CA | Devices refuse the server | Replace the root **before** it ends, while devices can still learn the next one. Devices that know only the ended root have to be enrolled again |
| One device's | It renews by itself for 180 days, then says **Re-enrollment needed** | [Let it reconnect](WEB-ADMIN.md#let-a-device-back-in) |
| A signing key's **Valid until** | Devices refuse what it signs | [Replace a signing key](#replace-a-signing-key) |

### A banned address or too many requests

**Symptom:** one place gets no answer from the server at all while others do, or answers with status 429.

**Check:** **Settings → Sign-in and protection → Unrecognised traffic and bans → Banned clients**, or `mydmctl bans list`, from another network. In the server's log each ban is a line that begins with `MDM-BAN client=`. Reasons are failed sign-ins, failed enrollments and unrecognised requests. The first ban lasts 15 minutes and each further one twice as long, up to 24 hours.

**Do:**

1. Find the cause first, such as a script with an old token or an install command that no longer works. Otherwise the address is banned again.
2. **Unban** it, or `mydmctl bans unban <address>`.
3. If **everybody** is banned at once, the server sees your proxy's address instead of the clients'. Add the proxy to `MDM_TRUSTED_PROXIES` ([reverse proxy](REVERSE-PROXY.md)).
4. Put your office's address into **Never ban** (`protection.allowlist`, Owner) if many people share it.

If your own address is banned and there is no other network, wait: the first ban ends after 15 minutes.

**Many devices at once** after an outage aren't banned. The server answers them with a time to come back once it handles `devices.max_concurrent` (400) requests, and the devices wait. `mydmctl ingest show` says how many of their reports still wait to be processed.

## After an incident

1. Write down what happened, when, and what you did. The audit log has the times.
2. Undo what was only for the incident: pauses, halts, pins, tokens, settings and files with private keys.
3. Take a backup with **Run now** once the server is right again.
4. Change what would have shown the problem earlier, for example a check on this page or an alert on `/system/v1/status`.
