# Upgrading MyDM

What to do when you move an existing installation to a newer release. Releases are named by date
(`yy.m.d`, see [`AGENTS.md`](../AGENTS.md) §5 "Releases and publishing").

<!-- toc:begin -->
**Contents**

- [Next release (not released yet)](#next-release-not-released-yet)
- [Baseline](#baseline)
<!-- toc:end -->

## Next release (not released yet)

- **App Store category "AI and machine learning"** ([guide](APP-STORE.md#application-templates)). New category kind `ai` with its own icon in every set, the application templates `ai-oss` and `ai-free` (Ollama, llama.cpp, Jan, GPT4All, ComfyUI Desktop, Upscayl, Buzz, Unsloth; LM Studio in the free-of-charge set), and `ai` as a value of `mdm.agent_ui@1` `store_icon_overrides` `kind`. Apps a template offers now carry the template's category in their `desktop.store_app@1` setting. Migration `20261206000800_feed_categories_ai` clears the stored category of feed packages so they are sorted again.
  - **Runs by itself:** the migration; `mdm-api` sorts the packages again in the background at its first start (the console's category filters show fewer packages for a minute or two on a large catalogue). Apps a template already offered keep their setting until the template offers its next app or an admin edits it.
  - **By hand:** nothing. Several of the templates' Windows apps only ship per-user installers: allow user-scope installers on their tracked app, or they wait in review.
  - **Older agents:** they don't know the `ai` kind and show the general apps icon for such apps; an `ai` entry in the own icons list is ignored.
  - **Rolling back:** the older release leaves `ai` categories in place (its filters list them as an unknown category until the next index refresh); the templates disappear, while apps they offered stay in their policies.
- **Install plan check** (contract §38; [design](design/policy-drafts-and-install-plans.md#b-install-plans-and-short-lived-approvals)). Migration `20261206000600_install_plans` adds the table `device_install_plans` (one row per device, row-level security) and an index on `app_upstream_versions (tenant_id, sha256)`. New setting type `mdm.install_plan@1`, device endpoint `POST /device/v1/install-plans` answered with a `plan_approval` envelope signed by the existing command key, and the server setting `install_plans.max_per_device_hour` (12). No new key, secret, port or permission.
  - **Runs by itself:** the migration. Nothing changes for any device until a policy carries the setting with `prefer` or `require` (default `off`).
  - **By hand:** nothing. Before choosing `require`, make sure the devices it reaches run an agent that knows the setting and can reach the server; offline devices then wait with their new versions `pending`.
  - **Older agents:** report the setting `unsupported` (counts as compliant) and install as before.
  - **Rolling back:** the older release ignores the table; newer agents get `404` from it and install as before under `prefer`, while under `require` they hold new versions and say the server does not check install plans, so take the setting out (or set `prefer`) before rolling back.
- **Remote scripts and commands** ([guide](SCRIPTS.md), contract §32). Migration `20261206000300_scripts` adds the tables `scripts`, `script_versions`, `script_runs` and `script_run_output` with row-level security. New setting type `mdm.script@1`, command type `run_script`, device endpoint `POST /device/v1/script-runs`, permissions `script.view`, `script.view_output`, `script.edit`, `script.run`, `script.run_adhoc` and `script.approve`, and server settings in the new **Scripts** category: `scripts.two_admin` (off, Owner), `scripts.adhoc_enabled` (on, Owner), `scripts.command_expiry_hours` (24), `scripts.output_retention_days` (90), `scripts.max_group_run_devices` (5000), `scripts.max_runs_per_device_hour` (60). No new secrets, ports or environment variables; run output is sealed with the existing `MDM_KEK`.
  - **Runs by itself:** the migration; the built-in roles get their script permissions (Owner and Admin all, Policy author view and edit, Helpdesk view and run, Auditor and Read-only view); the nightly cleanup deletes run output older than the retention. Agents gain scripts with their next update.
  - **By hand:** nothing. Custom roles and API tokens with a custom permission list get no script permission; add the ones they need. Turn on `scripts.two_admin` once a second admin exists.
  - **Older agents and Android:** a run is answered **Not supported** and a policy script is reported `unsupported` (counts as compliant); nothing runs.
  - **Rolling back:** the older release ignores the tables and the setting type (a policy holding `mdm.script@1` can't be published there, but published versions keep working); newer agents keep running the scripts of the policy they hold and, against the older server, put each run's summary into the command acknowledgement.
- **Enrollment tokens stay out of argument lists and logs on Linux and FreeBSD.** The one-liner the console, `mydmctl` and network installs give now pipes the token into `/mdm/install.sh` (`printf '%s\n' <token> | sudo sh /tmp/mdm-install.sh … --token-stdin`), so it no longer shows in `ps` or in sudo's journal entry, and the script hands it to the agent in a root-only temporary file (`mydm-agent enroll --token-file`). No migration, no new setting, secret or port.
  - **Runs by itself:** everything. The script still takes `--token <t>` (older one-liners, scripts of your own) and still passes `--token` to agent packages from before `--token-file`, found by `mydm-agent enroll --help`. A one-liner copied before the upgrade fails its hash check, as with every script change: copy it again.
  - **By hand:** nothing. Windows (`install.ps1 -Token`) is unchanged.
  - **Rolling back:** the older script doesn't know `--token-stdin`; one-liners copied after the upgrade fail its hash check, so copy them again.
- **Identity providers; Microsoft Entra ID sign-in** ([guide](WEB-ADMIN.md#microsoft-entra-id-microsoft-365), [design](design/identity-sso-and-sign-in-security.md)). Migration `20261205001100_identity_providers` renames the table `oidc_providers` to `identity_providers` and adds the columns `kind` (`oidc`), `subject_mode` (`sub`), `roles_claim` (`roles`), `graph_tenant_id` (empty) and `graph_base_url` (`https://graph.microsoft.com`). `GET`/`PUT /api/v1/oidc` return and take these as optional fields; nothing else changes in the API.
- **Sign-in broker and enrollment for the person who signs in** ([guide](WINDOWS-LINUX.md#enrolling-for-the-person-who-signs-in), contract §34). Migration `20261205001200_signin_requests` adds the table `signin_requests` (with row-level security), the column `oidc_logins.signin_request_id` and, on `end_users`, `idp_subject`, `upn`, `idp_groups` and `groups_synced_at` (empty for existing users). New routes: `/device/v1/enroll/signin-requests`, `/device/v1/signin-requests`, `/device/v1/signin-tickets` and the public page `/s/<code>` on the console port; `POST /device/v1/enroll` takes `signin_ticket` as an optional alternative to `token`. `mdm-device` now reads `MDM_CONSOLE_URL` (falling back to `MDM_PUBLIC_URL`) to build the page's address. The broker uses the single sign-on provider already configured and its registered redirect address, so nothing changes at the identity provider. Runs by itself: the migration. By hand: nothing; token enrollment is unchanged. Roll back: an older release ignores the new table and columns; open sign-in requests simply expire.
- **Second factors at the OS sign-in** (contract §35; server part). Migration `20261205001300_signin_factors` adds `signin_factor_holders`, `signin_factor_bindings`, `signin_factors` and `signin_recovery_codes` (all with row-level security). New device routes `/device/v1/factors…`, admin routes `/api/v1/end-users/{id}/signin-factors` and `…/reset`, the command type `reset_signin_factors`, the `unlock@1` action `bypass_signin_factor`, the setting type `desktop.signin_factor@1` and the permission `end_user.factors.manage` (Owner, Admin and Helpdesk get it; custom API tokens with a fixed role get it through their role). Registration needs `MDM_KEK` on `mdm-device`, which existing installs already set. Runs by itself: the migration. By hand: nothing; no one is asked for a factor until a policy turns the setting on. Roll back: an older release ignores the new tables; factors registered meanwhile come back when you upgrade again.
- **Hardware tokens for sign-in factors** (contract §35.8). Migration `20261206000100_signin_tokens` adds `signin_tokens` (row-level security) and the column `signin_factors.token_id`. New admin routes `/api/v1/signin-tokens…` and the permission `end_user.tokens.import` (Owner and Admin). Runs by itself: the migration. By hand: nothing. Roll back: an older release ignores the table; factors made from tokens keep working, since devices hold them like app factors.
- **Security keys as sign-in factors** (contract §35.9). No migration: the `security_key` kind and its columns were already in `20261205001300`. `POST /device/v1/factors` now takes `kind: "security_key"` with `credential_id` and `public_key`. Runs by itself: nothing. By hand: list **Security key** under the setting's factors to offer them. Roll back: an older server refuses new keys (the tray says the change was refused) and keeps the keys already added, which devices go on checking.
  - **Runs by itself:** the migration, at the first start. The configured provider keeps its row, secret and mappings, and people keep being named by `sub`, so single sign-on works as before. Mappings now also match values of the token's `roles` claim (app roles); a token without that claim behaves as before.
  - **By hand:** nothing. On Entra ID, switching to `"subject_mode": "entra_oid"` (`PUT /api/v1/oidc`) names people by tenant and object ID from then on; it changes the subject in new sessions and audit entries (sessions are short, so nothing else is keyed by it). People in more than about 200 groups need app roles, or a client secret with `GroupMember.Read.All` (see the guide).
  - **Rolling back:** the migration leaves a view under the old name `oidc_providers` with the old columns, so the previous release reads and saves the provider unchanged; it ignores the new columns and app roles.

- **Bazzite and other bootc images over the network** ([guide](NETBOOT.md#bazzite-and-other-bootc-images)). New boot image family `fedora` (Fedora netinstall ISO) and new boot profile setting `bootc_image` (a container image reference such as `ghcr.io/ublue-os/bazzite:stable`), allowed on `fedora` and `rocky` images and required on `fedora`. The Linux install script (`/mdm/install.sh`) now installs the static agent on image-based systems (`/run/ostree-booted`). No migration, no new secret, port or permission.
  - **Runs by itself:** everything; existing images and profiles are unchanged. Kickstarts now also delete `/root/anaconda-ks.cfg` and `/root/original-ks.cfg` at first boot (they held the install's used token). Fedora Atomic and Bazzite machines that failed to enroll with the old script (dnf can't install on them) enroll when the one-liner is run again.
  - **By hand:** to install Bazzite, upload the Fedora netinstall ISO as a boot image, upload a `static-<arch>` agent release if the server has none, and make a profile with a container image.
  - **Rolling back:** the older release ignores `bootc_image`, so a profile on a Rocky image installs packages again, and it can't start an install from a `fedora` image (the machine is told network installs of fedora are not supported); retire those profiles first. Agents already installed keep working.
- **Offline codes no longer depend on the clock; offline unenroll and break-glass codes** ([guide](OFFLINE-CODES.md), contract §27). New setting type `mdm.offline_codes@1`, new vault account kind `breakglass:<action>`, new permission `secret.view_breakglass` (Owner and Admin), new server setting `offline_codes.max_per_hour` (default 10 codes per device and per admin per hour), and new device events `offline_unlock.breakglass_used` and `offline_unlock.unenroll` (the latter retires the device). No migration.
  - **Runs by itself:** agents count the challenge, lockout and kiosk pause on a clock-free countdown; Windows and Linux agents ask for a new offline secret after a code was used. Codes for the challenge are made the same way, so consoles, `mydmctl` and agents of the baseline release keep working with it.
  - **By hand:** nothing. To use offline unenroll or break-glass codes, add the setting to a policy. Helpdesk can still make codes for the challenge but can't view break-glass codes.
  - **Rolling back:** an older agent ignores the setting and the codes; stored break-glass codes stay in the vault and can't be used. A pause or lockout the new agent saved is not read by an older one (the kiosk comes back, the lockout ends).
- **Signed server time and wrong device clocks** (contract §33). New device API routes `POST /device/v1/time` and `POST /device/v1/recover/time`, new setting type `mdm.signed_time@1`, new server setting `time.max_per_device_hour` (default 6), new optional inventory field `os.clock`. No migration, no new key: timestamps are signed with the existing command key (and its ML-DSA key where there is one).
  - **Runs by itself:** new agents ask for signed time once a day, and at once when their clock is impossible or a certificate looks expired or not yet valid; with the default setting they correct only an impossible clock and never touch a device with a working time source. The server needs an active command key to answer; without one it answers `503` and agents carry on as before.
  - **By hand:** nothing. To let agents also correct a clock that is merely off on devices without NTP, add `mdm.signed_time@1` with `set_clock: when_no_time_source`.
  - **Rolling back:** an older server answers `404` on the new routes and new agents carry on as before; an older agent reports the setting `unsupported` (counted as compliant) and ignores the field.
- **Categories in the Package browser.** Migration `20261205000500` adds the column `category` to `feed_packages` and an index on it.
  - **Runs by itself:** the migration, then `mdm-api` fills the category of every package staging already copied, in batches of 5,000, in the background after it starts (logged as `feed package categories filled`); staging writes it with every index it reads from then on. Until that finishes the filter lists some packages under **Other**.
  - **By hand:** nothing.
  - **Rolling back:** the older release ignores the column.
- **Row-level security** (migration `20261205000900_row_level_security`, runs by itself at the
first start). Every table with a `tenant_id` gets a forced row-level security policy, and the
migration creates the role `mdm_app` (no login) with rights on this database's tables; requests
then run as that role with their tenant set. Nothing to do by hand when the services connect as
the database owner or a superuser, as the shipped compose file does.
  - **Managed PostgreSQL** where the migrating user can't create roles: the migration says so in a
  notice and skips `mdm_app`; requests then keep the login role, which the forced policy still
  binds unless it is a superuser or has `BYPASSRLS`. To get `mdm_app` there, have the provider's
  admin run `CREATE ROLE mdm_app NOLOGIN` and `GRANT mdm_app TO <the services' login>`, then rerun
  the grants from the migration.
  - **Several databases on one PostgreSQL server:** `mdm_app` is a server-wide role; each MyDM
  database grants it rights on its own tables only.
  - **Rollback:** an older release's code runs on the new schema unchanged (outside a request the
  policy shows every row). To remove the policies by hand: `ALTER TABLE <t> NO FORCE ROW LEVEL
  SECURITY; ALTER TABLE <t> DISABLE ROW LEVEL SECURITY; DROP POLICY mdm_tenant ON <t>;` per table.
- **Effective policy tab** on devices and groups ([guide](WEB-ADMIN.md#effective-policy)). New read-only endpoints `GET /api/v1/devices/{id}/effective-policy` (permission `device.view`) and `GET /api/v1/device-groups/{id}/effective-policy?platform=` (`group.view`), both limited to a token's device groups like the other device and group routes, and `GET /api/v1/policies/{id}/setting-history` (`policy.view`) for each setting's field history across policy versions. No migration, no new setting, secret or port, and nothing changes for devices or agents: the server merges the stored signed policies the same way the agents do.
  - **Runs by itself:** everything; the tab appears in the console after the upgrade.
  - **By hand:** nothing. Custom roles need no change (the endpoints use the existing view permissions).
  - **Rolling back:** the older release has no tab and answers `404` for the two endpoints.
- **FreeBSD agent** (phase 18, [guide](FREEBSD.md)).
  - **Database:** migration `20261205000300_freebsd_platform` widens the platform checks of
    `devices`, `enrollment_tokens`, `agent_releases`, `apps` and `app_lists` so they also allow
    `freebsd`. It runs by itself at the first start and only allows more values, so the previous
    release keeps working on the migrated database. Rollback: run the previous release; the wider
    checks don't bother it (drop and re-add the narrower checks only once no `freebsd` row is left).
  - **Enrollment:** `POST /api/v1/enrollment/one-liners` returns a third command, `freebsd_sh`.
    `/mdm/install.sh` changes (it gained the FreeBSD branch), so its hash changes and one-liners
    copied before the upgrade fail with "bootstrap hash mismatch": generate new ones.
  - **Agent releases:** a release may carry FreeBSD packages (`pkg-x86_64`, `pkg-aarch64`, file
    `mydm-agent-<version>-freebsd-<arch>.pkg`); `/device/v1/agent-release` now offers a release to a
    device only when it has a package for the device's platform, which is what Windows and Linux
    agents already checked.
  - **Setting schemas:** `freebsd` was added to the platforms of `desktop.password@1`,
    `desktop.time@1`, `desktop.ca_certificates@1`, `desktop.credential_rotation@1`,
    `desktop.compliance_profile@1`, `mdm.agent_config@1`, `mdm.agent_ui@1` and `mdm.helpdesk@1`.
    Policy versions already published keep the platforms they were published with; publish a new
    version for FreeBSD devices to receive those settings.
  - Nothing to do on Windows, Linux or Android devices.

- **Encrypted backups** (`docs/design/backup-upgrade-and-rollback.md` "First build"). New migrations `20261205000310_backups.sql` (table `backups`) and `20261205000910_backups_row_level_security.sql` (its row-level security policy), both run by themselves; new settings `backup.hour_utc`, `backup.keep_daily`, `backup.keep_weekly`, `backup.keep_monthly`, `backup.verify_every_run`, new environment variables `MDM_BACKUP_DIR`, `MDM_BACKUP_RECIPIENTS` and optional `MDM_BACKUP_WORK_DIR`, and the PostgreSQL 17 client in the image.
  - **Runs by itself:** nothing until both variables are set; an installation that sets nothing takes no backups, as before.
  - **By hand:** to turn backups on, make a backup key offline (`mydmctl keytool backup-key-new --kid backup-1 --out backup-1.txt`), keep that file away from the server and set `MDM_BACKUP_RECIPIENTS` to the printed `kid:age1…` line in the env file. With the new `deploy/compose.yml` (take it from the release: it adds the volumes `pgwal` and `mdmbackups`, the files `deploy/postgres/pg_hba.conf` and `deploy/postgres/start.sh`, and starts PostgreSQL with WAL archiving while backups are on) that is all; `podman compose up -d` restarts PostgreSQL once with the new settings. With your own compose file, mount a backup folder into the `mdm` container as `MDM_BACKUP_DIR`; for point-in-time restores also set `MDM_BACKUP_WAL_DIR` to a folder PostgreSQL's `archive_command` copies WAL into, and give the role `mdm` a `replication` line in `pg_hba.conf`. Restore a nightly copy with `mdm-supervisor restore --from <backup folder> --identity <key file>` into an empty database, or to a time with `--at <time> --from <backup target> --pgdata-out <new data folder>`.
  - **Rolling back:** an older release ignores the variables and the `backups` table; backups already written stay readable with the key.

- **Network edge sites, server side** (migration `20261205000400_edge_sites`, runs by itself): tables `sites`, `site_groups` and `edges`, the routes `/api/v1/sites`, `/api/v1/edges` and `/edge/v1` on `mdm-device`, the permissions `site.view` (every role that can view) and `site.manage` (Owner, Admin), and the server setting `edge.join_token_hours` (default 24). Migration `20261205000410_site_policy` adds `sites.policy_id` and `sites.published_sources`; each site with edges gets a managed policy `Edges: <site>` with the new setting type `mdm.content_sources@1`, assigned to its groups (agents older than this release report it unsupported and stay compliant, downloading from the server as before). `MDM_ROLE=edge` with `MDM_SERVER_URL` now runs the new `mdm-edge`; without it the old database-connected edge still runs, deprecated (it goes in a later release). Nothing changes until an admin adds a site. Migration `20261205000420_edge_certs` allows the CA role `edge` and adds `issued_certs.edge_id`. **By hand, to give edges certificates:** create the `edge` intermediate like the others (`POST /api/v1/pki/intermediates` with role `edge`, sign its CSR offline with `mydmctl keytool ca-sign-intermediate`, upload it); edges that joined before keep their bearer credential until they join again (**New join token**). Migration `20261205000430_edge_reports` adds `edge_reports`; the new setting `edge.revoke_after_mismatch_devices` (default 3 devices in 24 hours; 0 = never) revokes an edge that several devices report for serving files that don't match. **Rolling back:** older code ignores the tables and the setting; edges that joined stop being served, and devices download from the server.

- **Storage budget on the server** ([design](design/storage-limits-and-logging-controls.md)). New server settings in the new **Storage budget** category: `storage.mode` (`report`, Owner), `storage.free_percent` (80), `storage.fixed_gb` (0), `storage.min_free_gb` (2), `storage.start_percent` (90), `storage.stop_percent` (80); new routes `GET /api/v1/storage` (`setting.view`) and `POST /api/v1/storage/check` (`setting.edit`); `mydmctl storage show|check`. No migration, no new variable, secret or port.
  - **Runs by itself:** an hourly check of the content volume. In the default `report` mode it only warns (Settings → Storage budget, and a `storage budget reached` log line); nothing is deleted.
  - **By hand:** nothing. To let MyDM delete unused content files when the budget is reached, set `storage.mode` to `prune`. Files any policy, approval, catalog or app version uses are never deleted.
  - **Rolling back:** the older release ignores the settings; files already deleted were unused and are listed in the audit log (`content.deleted`).
- **Policy drafts** ([guide](WEB-ADMIN.md#drafts)). Migration `20261206000500_policy_drafts` adds the table `policy_drafts` (row-level security). New routes `GET`/`PUT`/`DELETE /api/v1/policies/{id}/draft` (`policy.view` to read, `policy.edit` to save or discard) and `POST /api/v1/policies/{id}/draft/publish` (`policy.publish`); `GET /api/v1/policies` gains an optional `draft` object. No new setting, secret, port or permission, and nothing changes for devices.
  - **Runs by itself:** the migration. Publishing directly (`POST …/versions`) works as before.
  - **By hand:** nothing. Policy author accounts can now save drafts for an Owner or Admin to publish.
  - **Rolling back:** the older release ignores the table; unpublished drafts are kept and come back when you upgrade again.
- **Business hours and update timing** (new setting type `mdm.update_schedule@1`, [design](design/business-hours-and-activity-aware-updates.md)). Additive: new setting type, new local socket op `activity` with `Status.activity_wanted`, optional `params.when` on the `reboot` command. No migration, no new variable, secret or port.
  - **Runs by itself:** nothing changes until a policy carries the setting. Agents keep a small file of held updates (`update-holds.json`, and `restart.json` for restarts) in their state folder.
  - **By hand:** nothing. Add the setting to a policy to use it; on Windows the tray must be of this release for idle time, full screen and call holds (an older tray simply doesn't report, so only business hours, windows and battery hold).
  - **Rolling back:** an older agent reports the setting `unsupported` and installs updates as soon as they are due; a **Restart when allowed** command restarts an older agent at once.
- **Settings sync, end-to-end encrypted** ([design](design/user-settings-sync.md), contract §36). Migration `20261206000400_user_sync` adds the tables `user_sync_links`, `user_sync_vaults`, `user_sync_items`, `user_sync_link_codes`, `user_sync_group_limits`, `user_sync_daily` and the column `end_users.user_sync_max_mb` (only additions). New setting types `desktop.user_sync@1` and `android.user_sync@1`, new server settings under **Settings, Settings sync** (`user_sync.max_mb_per_user` 10 MB, `max_total_gb` 0 = no limit, `max_item_kb` 256, `max_batch_kb` 2048, `max_items_per_user` 50,000, `tombstone_days` 90, `kdf_memory_mb` 128), new permissions `user_sync.view` (every built-in role) and `user_sync.manage` (Owner, Admin, Helpdesk), new device routes `/device/v1/user-sync/*` and the MQTT message kind `user_sync` on a device's own `msg` topic. Migration `20261206000410_user_sync_apps` adds the table `user_sync_apps` (admin-uploaded app definitions, insert-only) and the permission `user_sync.manage_apps` (Owner, Admin); policies with `desktop.user_sync@1` get the definitions in `app_definitions` when they are next published. No new port, secret or environment variable.
- **Branding a person may change** (`desktop.branding@1` and `android.branding@1` option `person_override`, default `never`): nothing changes for existing policies. With `allowed`, the wallpaper and lock screen become a default the person may replace (Windows: no wallpaper or lock screen policy, the tray sets each new picture once; Linux: no dconf locks; Android: a picture is not put back). Rolling back: older agents ignore the field and keep enforcing the pictures.
  - **Runs by itself:** the migration, on start. Nothing syncs until a policy carries the setting and a person sets a sync password. Devices get the program `mydm-sync` with the agent update (in the MSI and in `mydm-agent-desktop`, nothing to install by hand); the tray starts its watcher only while sync is on for the person.
  - **By hand:** nothing. API tokens with an explicit permission list get the new permissions only when you add them.
  - **Rolling back:** the previous release ignores the new tables and setting types (older agents report them `unsupported`, counted as compliant) and its broker drops the new message kind; people's encrypted data stays in the tables for when you upgrade again.

## Baseline

The first release built after 4 Dec 2026 is the **baseline**: its database starts from a single
baseline migration, and its agents and packages carry only the `mydm-` names. Installations of
earlier builds (including 26.12.2) are not upgraded in place: install the baseline release fresh
and enroll the devices again. Every later release adds a section above this one with what changes
for a running server, its devices and its settings, and anything you must do by hand.

Windows 7, 8 and 8.1 PCs (SP1, KB4474419 and WMF 5.1 first; [guide](WINDOWS-LINUX.md#older-windows-versions))
use their own agent MSI, `mydm-agent-<version>-win7-<arch>.msi` (package keys `msi-win7_x86_64`
and `msi-win7_i686`), uploaded under **Apps, Agent releases** as "MSI for Windows 7, 8 and 8.1"
(`variant=win7`); the one-line install picks it on those Windows and turns on TLS 1.2 first.
Nothing changes for Windows 10 and 11.

Windows agent MSIs built before 5 Dec 2026 (26.12.2 included) could leave a PC without
`mydm-agent.exe` (and `mydm-tray.exe`) when one was upgraded in place by a newer one, by hand or
by the agent's self-update: msitools left the MSI's file versions empty, so Windows Installer kept
the installed files and then deleted them with the old product. MSIs from the baseline on carry
the file versions and remove the old product before installing, so upgrades **to** them are safe
whatever is installed. A PC that already lost its agent shows as no longer checking in: run the
PowerShell one-liner again (`install.ps1` repairs the install), or `msiexec /fa` with the current
MSI.

Temporary admin rights (in the baseline): nobody can approve or grant admin rights for an account
with their own name; optional two-admin approval (`admin_access.two_admin`, off; with it on,
`POST /api/v1/devices/{id}/admin-access` answers `202` with a waiting request instead of `201`);
and per-device limits of 5 waiting requests and 20 requests a day (`admin_access.max_open_per_device`,
`admin_access.max_per_day`), refused at once with the reason. Migration
`20261205000100_admin_access_two_admin` adds four columns to `admin_access_requests`.

Compliance actions (in the baseline): migration `20261205000200_compliance_actions` adds the
tables `compliance_action_plans` and `device_noncompliance` (runs by itself). Nothing happens to
devices until you set a plan on a device group (Compliance, tab **Actions**). Rolling back: the
older release ignores both tables.

Disk encryption (`mdm.disk_encryption@1`, in the baseline): three optional Windows fields for
TPM + PIN, `users_can_change_pin`, `pin_on_touch_devices` and `windows_pin_prompt`. Their
defaults keep the earlier behaviour, so existing policies change nothing until you set them; no
migration. Agents from before them ignore the fields and keep asking for the PIN in the tray.
Rolling back: clear the fields (the agent puts back the BitLocker values it changed), then
downgrade.

Changing the startup PIN and the MyDM password from the tray and the Android status screen (in
the baseline): additive operations on the local socket (`change_startup_pin`, `change_password`)
and new status fields; no migration, no new setting, nothing to do by hand. A tray from this
release against an older agent doesn't show the entries (the agent doesn't report them), and an
older tray ignores them. Rolling back is a plain downgrade.

New in the baseline for new installations only (an existing database is never changed by them):
the public feed presets are added as feeds at the first start (`MDM_DEFAULT_FEEDS`, default
`all`; `none` adds none), and `MDM_DEMO=1` adds demo data (README "First start"). Migration
`20261204000200_setup_steps` records these one-time steps; rolling back means dropping that
table with the release.
The Windows agent's `agent.log` (in `%ProgramData%\MyDM`) is size-limited from the baseline on:
at 10 MB it rolls over to `agent.log.1`, `.2` and `.3`, and older text is deleted. A large
`agent.log` left by an earlier build is rolled over at the agent's first write; nothing to do by hand.

Windows service hardening (contract §26) is part of the baseline: on Windows the agent turns on
its own crash recovery, the service SID `NT SERVICE\MyDMAgent` and the permissions of its state
folder `%ProgramData%\MyDM` (SYSTEM, the service and Administrators only) at its first start.
With `mdm.agent_protection@1` `service_lock` on, local administrators can't stop the agent or
edit that folder: turn the lock off before repairing an install with
`mydm-agent enroll --reenroll` (or run it as SYSTEM). Removing the settings from the policies
puts every service, the agent's own service permissions and the watchdog task back.

Android work profiles (contract §31) are part of the baseline. They need no migration: tokens use
the baseline's `enrollment_tokens.management_mode` column, empty on existing tokens, which keep
accepting any mode. What changes for a running server and its phones:
tokens made by **Android QR code** now carry the QR code's mode, so a fully managed QR code no longer
enrolls a work profile and the other way round (a company-owned work profile QR code still accepts a
phone with Android 8 to 10 that falls back to fully managed). Fully managed phones report
settings with scope `work_profile` or `personal` and the new type `android.work_profile@1` as
**not allowed** (counted compliant), and acknowledge `remove_work_profile` as not allowed. On a
personal phone with a work profile, **Wipe** and **Unenroll** remove only the work profile, and the
server drops the serial number, IMEIs, MAC addresses and the `network` inventory section before
storing them. The new public routes `/mdm/byod` and `/mdm/byod/app.apk` sit on the bootstrap
address beside `/mdm/install.*`; a reverse proxy that lists routes one by one needs them added.
Nothing must be done by hand, and rolling back needs nothing either.
