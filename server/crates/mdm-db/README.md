# mdm-db: PostgreSQL schema and queries

The database: sqlx migrations in `migrations/` (expand-only, never edited once pushed) and one module per area. Functions take `&mut PgConnection` when they must run inside the caller's transaction and `&PgPool` for plain reads; a change and its audit row (`audit::append`, hash-chained) are written in the same transaction. Every tenant-owned table has `tenant_id` and every query filters by it.

`settings` holds the server settings registry (`REGISTRY`), `roles` the restricted database role of staging, `cleanup` what the nightly cleanup may release.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: `mdm-api`, `mdm-device`, `mdm-broker`, `mdm-staging`, `mdm-http`, `mdm-signer`.

```sh
cd server
DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm cargo test -p mdm-db
```

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `admin_access.rs` | Temporary admin rights requests (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md §18). |
| `admx.rs` | Imported Administrative Templates (docs/contracts/v1.md §16). |
| `agent_retention.rs` | Which of the publisher's agent packages the nightly cleanup removes, and which it only takes off the list (docs/design/agent-and-server-updates-from-the-console.md, "Housekeeping"). |
| `agent_updates.rs` | Agent and server updates from the console (PLAN.md, "Agent and server updates from the console"): the publisher's agent index and its packages (downloaded only when first needed), per-group rollout rules, Update now targets, halted … |
| `all_groups.rs` | Policies an admin put on every device group (docs/design/policies-on-every-device-group.md): the marks, the groups excepted from them, and the groups that don't have such a policy yet. |
| `api_tokens.rs` | API tokens with a role and scope (PLAN.md, "Role-based access control for admins"). |
| `app_control.rs` | Application allow and block lists (PLAN.md, "Application allow and block lists (app control)"). |
| `app_discovery.rs` | Installed apps linked to feed packages, and the package searches staging runs for them (PLAN.md, "Installed apps linked to feed packages"). |
| `app_downloads.rs` | Installers fetched by their address (table `app_downloads`; docs/design/app-lifecycle-and-internal-app-store.md, "Apps from an address"). |
| `app_templates.rs` | Application templates applied to device groups (PLAN.md, "Application templates (pre-approved app bundles)"): the tracked apps a template put on a group, waiting for their first approved version and then offered through the template's … |
| `app_updates.rs` | Upstream app updates: feeds, tracked apps, versions in quarantine, per-group rules and the rollout history (PLAN.md, "Upstream updates: quarantine, then automatic or manual approval"). |
| `approval_rules.rs` | Automatic approval rules for Windows updates (PLAN.md, "App and update management in the console"). |
| `apps.rs` | Content-store index, app catalog and agent releases (PLAN.md "Offline content", "App lifecycle and internal app store"). |
| `audit.rs` | Append-only audit log with a per-tenant hash chain (PLAN.md, Security design). |
| `backups.rs` | Backup runs (docs/design/backup-upgrade-and-rollback.md, "First build"): table `backups`, one row per run, finished in place once. |
| `bans.rs` | Banned client addresses (PLAN.md, "Quiet answers to unrecognised traffic"). |
| `boot.rs` | Network boot installs and recovery: boot images, profiles, hosts, pairings, enrolment codes and install sessions (PLAN.md, Network boot installs and recovery (PXE)). |
| `boot_downloads.rs` | Boot image downloads (table `boot_image_downloads`): a bundled Linux preset or an extra ISO, queued by `mdm-api`, fetched and checked by `mdm-staging`, then added as a boot image by `mdm-api` … |
| `break_glass.rs` | The emergency ("break-glass") Owner account: its row in `admin_users`, its password and every sign-in with it (docs/design/role-based-access-control-for-admins.md, "Build spec: break-glass owner account"). |
| `cleanup.rs` | Nightly cleanup (PLAN.md, "One place for apps and updates": retention): what to revoke, retire and delete. |
| `cli_signin.rs` | Requests of the command line to be signed in from the browser (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in the command line"). |
| `codesign.rs` | Code-signing and time-stamping certificates, and uploads signed into new copies (docs/design/code-signing.md; migration 20261216000600). |
| `commands.rs` | Per-device command outbox and compliance reports (docs/contracts/v1.md §6-7; ARCHITECTURE.md §9.3). |
| `company_admin.rs` | The company administrator (docs/design/company-admin-and-default-sign-in.md): which local administrator the published policies make, and the devices the upgrade wizard's review is about. |
| `compliance.rs` | Compliance profile results (PLAN.md, Compliance configuration; docs/contracts/v1.md §20). |
| `compliance_actions.rs` | Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't compliant"): each device group's plan of steps, every device's current non-compliance and quarantine, and the lookups network access control systems … |
| `compliance_refs.rs` | Compliance by framework (PLAN.md, "Compliance configuration", Microsoft security baselines): the framework controls each rule of a published `desktop.compliance_profile@1` serves (its `references`, e.g. |
| `compliance_trend.rs` | Compliance over time (docs/design/compliance-configuration.md, "Fleet dashboard"): a daily summary per device group, platform and profile in `compliance_daily`, written once a day and never changed, so the trend survives the pruning of the … |
| `content_access.rs` | What a device may download from the content store (`/device/v1/content/{sha256}`): only content that something sent to that device names. |
| `custom_roles.rs` | Custom console roles and their insert-only history (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles"). |
| `dashboard.rs` | The console's home page (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard home"; docs/design/compliance-configuration.md, "Fleet dashboard"): read-only counts over the live devices in the caller's device-group scope. |
| `default_policies.rs` | Built-in default policy per platform (docs/design/default-agent-policies.md): which policy and which default group belong to each platform. |
| `deployments.rs` | Trial, A/B and gradual deployment of approved app versions (`app`) and Windows updates (`os_update`), with the phases of agent releases (`mdm_core::updates`; PLAN.md, "Agent and server updates from the console"). |
| `device_sso.rs` | Silent single sign-on on managed devices (contract §41): the session an OS sign-in starts, device-user certificates, what the server checked at the sign-in, and the one-time tickets that take a browser from the certificate address to the … |
| `devices.rs` | Device registry. |
| `directory_check.rs` | The daily check of device users' groups at the directory (docs/design/user-groups.md, "The daily check at the directory"): which server runs the round (a lease, so nobody keeps a database connection for it), who is still to be asked, and … |
| `driver_packages.rs` | Driver packages for Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md): the hardware feed packages declare (`driver_package_hardware`, written by staging), packages linked to a hardware ID by hand (`driver_package_links`), … |
| `drivers.rs` | Driver updates from the MDM's cache (PLAN.md, "Driver updates from Windows Update"): the fleet's hardware IDs to look up (`driver_lookups`), candidate drivers found in the Microsoft Update Catalog with their cached file once approved … |
| `edges.rs` | Sites and their edges (docs/design/network-edge-and-staging-sites.md, phase 1): a site is a branch location with the device groups it serves; an edge is a content cache there that joins with a one-time token and then authenticates with its … |
| `end_users.rs` | Device users: the people who use managed devices, as opposed to console accounts (`users.rs`). |
| `envelope_signatures.rs` | Signatures added to envelopes after they were stored: by a new ML-DSA key (dual signing, docs/contracts/v1.md §29) and by the Ed25519 key that replaces a retired or revoked one (docs/design/key-inventory-and-rotation.md, "Signing stored … |
| `environment_keys.rs` | Since when the server uses each key from its environment (docs/design/key-inventory-and-rotation.md, "Keys from the server's environment"). |
| `erases.rs` | Erased Windows and Linux devices (docs/contracts/v1.md §53): what a device can do, when its erase began, and whether it called in again afterwards. |
| `feed_packages.rs` | Package lists of feeds, for the console's package browser and name suggestions (PLAN.md, "Upstream updates", package browser and offline search cache): the full index of apt and F-Droid repositories (checked against their signature), and … |
| `firmware.rs` | Firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md): the parts the fleet reports (`firmware_lookups`), the releases of the Linux Vendor Firmware Service for them with their file once approved (`firmware_releases`), and … |
| `games.rs` | Games across the fleet, read from the inventory section `games` (docs/design/games-inventory.md). |
| `group_membership.rs` | The counter of signed group lists (`group_membership@1`, docs/contracts/v1.md §7). |
| `groups.rs` | Device groups (PLAN.md, "Groups and targeting"): create, list, check, and `archive`, which deletes a group by marking it deleted and renaming it so its history is kept. |
| `icon_sizes.rs` | How large the apps' icons are, and what an app shows instead of a small one (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: sharper icons"). |
| `impersonation.rs` | Console sessions with another account's rights (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in as another account"). |
| `ingest.rs` | Ingest queue: device reports waiting to be applied (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: ingest queue"). |
| `install_plans.rs` | Install plans (docs/contracts/v1.md §38): the lookups the plan check makes per item, all by index, and the latest plan of each device (`device_install_plans`, one row per device). |
| `inventory.rs` | Device inventory: current copy per section, current app list, and the append-only change log (PLAN.md, Device inventory and change history). |
| `key_requests.rs` | Key operations waiting for a second admin, and what became of them (docs/design/key-inventory-and-rotation.md, "Build spec: two admins for key operations"). |
| `keys.rs` | Signing-key inventory and key manifests (see `mdm_core::keys`). |
| `lib.rs` | PostgreSQL access for the MDM server: migrations and one module per area. |
| `locations.rs` | Device locations and location sites (docs/contracts/v1.md §42): reports are insert-only and idempotent per (device, at, trigger); each is matched to a site by BSSID, then SSID, then the device's reported subnets, offline, and the site's … |
| `naming.rs` | Device naming rules and the devices named by them (docs/design/device-naming-rules.md). |
| `network_reports.rs` | Network troubleshooter reports (docs/design/network-troubleshooter.md): insert-only, one per device and start time, pruned by the nightly history cleanup. |
| `oidc.rs` | Identity provider settings (`identity_providers`, one per tenant), OIDC login state and admin sessions (PLAN.md, "Role-based access control for admins": "OIDC and LDAP groups map to admin roles"; … |
| `oidc_client_keys.rs` | MyDM's client keys at the OpenID Connect provider (`secret_keys`, purpose `oidc_client`): the private half wrapped under the KEK, the public half in a self-signed certificate the admin uploads at the provider … |
| `os_catalog.rs` | Downloading the Windows update catalog (table `os_catalog_sync`, one row per tenant; docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"). |
| `os_update_downloads.rs` | Which files of approved Windows updates the content store lacks, and how their download goes (table `os_update_downloads`; docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading update files"). |
| `os_updates.rs` | Windows update catalog (PLAN.md, "One place for apps and updates"): the updates of the imported wsusscn2.cab, their payload files and which content-store blob holds each file. |
| `own_app_templates.rs` | Application templates an admin made, and what each was when it was last applied to a group (docs/design/application-templates-pre-approved-app-bundles.md, "Build spec: own templates"). |
| `pacing.rs` | Download pacing per device group (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: download pacing per group"): a group's own number of downloads at once. |
| `package_icons.rs` | Icons read from app packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: app icons from packages"). |
| `package_jobs.rs` | The queue of packages whose icon is to be read, and the icons in their sizes (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: icon queue, sizes and refresh"). |
| `pass_through.rs` | Pass-through downloads (PLAN.md, "Pass-through downloads (proxy instead of storing)"): blobs that live upstream instead of in the content store (`content_blobs.location = 'upstream'`), whether pass-through is on (the setting, or switched … |
| `password_resets.rs` | Remote password resets (docs/contracts/v1.md §40): who asked, who approved, and what the device made of it. |
| `passwords.rs` | Argon2id password hashes with a scheme prefix (`a2id$<PHC string>`), so the parameters can be raised later and old hashes still verify. |
| `pki.rs` | Certificate authorities and issued certificates (PLAN.md, "Built-in certificate authority"). |
| `policies.rs` | Policies, immutable signed versions, group assignments and group manifests (PLAN.md, "Policy model"; docs/contracts/v1.md §5). |
| `policy_stacks.rs` | Stacked policies (docs/design/policy-stacking.md): the stack a version was resolved from and the bases it used, for "Used by", the Dependencies tab and refreshing dependents. |
| `ports.rs` | Listening ports across the fleet (docs/design/listening-ports.md): `device_ports` follows the inventory section `listening_ports`, `port_observations` holds the incoming connections devices counted. |
| `preferences.rs` | Per-admin console preferences (PLAN.md, "Languages and translations"): today only the console language. |
| `ransomware.rs` | Ransomware incidents (docs/contracts/v1.md §47): stored once per device and ID, then `open` until an admin resolves them ([`resolve`]) and again after [`reopen`]. |
| `reconnect.rs` | Devices waiting to be let back into their record after their certificate ended longer ago than the recovery path renews by itself (docs/design/expired-certificates-and-reconnecting.md "Build spec: letting a device back into its record"). |
| `releases.rs` | Signed desktop agent releases (`agent_release@1`, signed offline with the release key; README phase 5, "signed self-update with rollback"). |
| `removal_requests.rs` | Removal requests (docs/design/removal-requests.md): `unenroll_requests`. |
| `removal_tools.rs` | Removal tools of antivirus makers (table `removal_tools`; docs/design/remove-installed-apps.md, part 3): asked for by `mdm-api`, downloaded by `mdm-staging` or uploaded by an admin. |
| `replacements.rs` | Device replacements (docs/contracts/v1.md §43): an admin names the device new hardware replaces; enrollment links the new record to it; a background step wipes and retires the old one as chosen. |
| `reported_icons.rs` | Icons of installed apps, as devices report them (docs/design/console-look-and-feel-icons-and- layout.md, "Build spec: icons of installed apps"): what to ask a device for, what it sent, and the server's own drawing of it. |
| `resign.rs` | What a new signing key has to sign again (docs/design/key-inventory-and-rotation.md, "Signing stored envelopes again"): the stored envelopes devices can still be sent that lack a signature of the role's active keys. |
| `restored.rs` | Noticing that this database came back from a backup, and the numbers that start above what the lost copy may have given out (docs/design/backup-upgrade-and-rollback.md, "Numbers after a restore"). |
| `role_requests.rs` | Changes of roles and accounts waiting for a second admin, and what became of them (docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles"). |
| `roles.rs` | Restricted PostgreSQL roles for services that don't own the schema (staging hardening, 30 Nov 2026 security review; PLAN.md, per-service DB roles). |
| `root_policy.rs` | MyDM's roots on every device (docs/design/default-agent-policies.md): the tenant's policy with the trust store settings for MyDM's root CAs, assigned by the server to every device group, and the group whose manifest devices without a group … |
| `saml.rs` | SAML 2.0 service provider state (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): the SAML columns of `identity_providers`, SAML login rows in `oidc_logins` (`protocol = 'saml'`), the replay cache `saml_assertions_seen` and … |
| `scans.rs` | Malware scan results of staged packages (PLAN.md "Malware scan of staged packages before approval"): insert-only, one row per scanner and scan, written by staging. |
| `scripts.rs` | Script library, versions, runs and run output (docs/design/remote-commands-and-scripts.md). |
| `sealed.rs` | Every place in the database that holds something sealed under the key-encryption key (`MDM_KEK`), as one list ([`SEALED`]), with the queries that count it by key and move it to a new key (docs/design/key-inventory-and-rotation.md, "What is … |
| `security_tools.rs` | Fleet views of the security tools inventory (PLAN.md, Device inventory and change history: security tools). |
| `served_certs.rs` | The server certificates MyDM's services show right now (docs/design/root-ca-rotation.md, "Certificate health"): public facts each service reports about its own certificate, never a key. |
| `server_versions.rs` | The server versions a tenant has run (docs/design/key-setup-and-upgrade-wizards.md, "Part 2: the upgrade wizard"): recorded at each start of `mdm-api`, read by the upgrade wizard. |
| `services.rs` | Windows and Linux services across the fleet (contract §26.4, §52.3): read from the inventory section each agent reports (`services` on Windows, `systemd_units` on Linux; in `device_inventory`), so no table of its own. |
| `settings.rs` | Global server settings: the registry, validation, storage and a short per-process cache (PLAN.md, Configurable settings -> Global server settings page). |
| `setup.rs` | One-time setup steps at the first start (default feeds, demo data; `mdm-api` `setup.rs`): `setup_steps` records each step once per tenant with what it did, so a step never runs twice and an admin deleting what it made doesn't see it come … |
| `signin.rs` | Sign-in requests of the sign-in broker (docs/design/identity-sso-and-sign-in-security.md, "One web sign-in for every device flow (the sign-in broker)"): a device asks, the person signs in on `/s/<code>` and approves or denies, the device … |
| `signin_factors.rs` | Sign-in factors (docs/design/identity-sso-and-sign-in-security.md, "Second factors at the OS sign-in"; contract §35): holders, the local accounts they cover on each device, their factors and recovery codes. |
| `sso.rs` | MyDM as an OpenID Connect provider for web apps (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web apps)"): registered apps and their secrets, sign-ins in progress, SSO sessions, authorization … |
| `staging_bundles.rs` | Rows of the staging bundles, server side (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)", step c): what a **work** bundle carries to a remote staging machine, and how a **results** bundle from it is taken … |
| `staging_machines.rs` | Paired remote staging machines and their results bundle keys (docs/design/network-edge-and- staging-sites.md, "Remote staging: design (phase 2)"). |
| `storage_trend.rs` | What the content store held and what its volume had free, one row a day (`storage_daily`), for the projection of when pruning starts (docs/design/storage-limits-and-logging-controls.md, "Projection"). |
| `store.rs` | App store requests and the unapproved catalogue devices may search (PLAN.md, "App lifecycle and internal app store": full-screen store, unapproved apps; `mdm_core::store`). |
| `syslog.rs` | How far the audit log has been handed to a syslog server (docs/design/syslog-and-siem-forwarding.md). |
| `tenant_scope.rs` | Row-level security's tenant (docs/design/multi-tenancy.md, "Row-level security"; owner, 5 Dec 2026). |
| `tokens.rs` | One-time, expiring enrollment tokens tied to a device group (PLAN.md, Security design). |
| `trace_learning.rs` | App versions an allow list learns from install traces (docs/design/app-provenance-tracing.md, "Learnt traces in policy"): the traces of the list's catalog apps, and what became of each version. |
| `update_approvals.rs` | Approvals with delivery (required or optional, WSUS or agent) for Windows updates and app versions (PLAN.md, "App and update management in the console"). |
| `usb_control.rs` | USB control on Windows and Linux (docs/contracts/v1.md §59): what devices report about USB devices (`usb_events`) and users' requests to use a blocked device (`usb_requests`). |
| `user_groups.rs` | User groups (docs/design/user-groups.md): groups of device users whose policies go to the devices those people have. |
| `user_signin.rs` | Device users signing in on enrolled devices (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"): MyDM passwords of device users, lockout, the attempt history per device and the local accounts the sign-in created. |
| `user_sync.rs` | User settings sync storage (docs/design/user-settings-sync.md, "Policy, server, API and RBAC"; contract docs/contracts/v1.md §36): which OS accounts are linked to which device user, each person's vault header, their encrypted items with a … |
| `users.rs` | Local console accounts, their second factors and pending sign-ins (PLAN.md, "Console sign-in: local accounts and second factors"). |
| `vault.rs` | Credential vault storage (PLAN.md, "Credential vault: rotating device admin accounts"). |
| `waiting_devices.rs` | Waiting devices (docs/design/waiting-devices-and-pairing-codes.md): prepared by an admin, taken over by the device that enrolls with their pairing code. |
| `web_apps.rs` | Web app catalogue (docs/contracts/v1.md §28.1; PLAN.md "Web apps as installable apps"). |
| `work_profile.rs` | Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3): the notice keys a work profile hands to its personal side, work apps turned off, and profiles the person removed. |
| `wsus.rs` | Built-in WSUS endpoint: Windows Update clients and their reports (PLAN.md, "Distribution through the WSUS channel"; build plan phase 14). |
<!-- modules:end -->
