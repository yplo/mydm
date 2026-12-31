# mdm-api: admin API and console

The admin REST API `/api/v1` (plus `/api/versions` and the public sign-in routes) and the web console's static files. The console, `mydmctl` and scripts all use the same public API; there is no private route ([`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §6).

It also runs the server's background engines: the app-update engine (quarantine, approval, rollout), deployments (trial, A/B and gradual stages for app versions and Windows updates), agent-update rollouts, app-control housekeeping and the nightly cleanup. Signing, the CAs and the content store are linked in as libraries (`mdm-signer`, `mdm-pki`, `mdm-content`) until they become services.

<!-- toc:begin -->
**Contents**

- [Requests](#requests)
- [Run and test](#run-and-test)
- [Configuration](#configuration)
- [See also](#see-also)
- [Modules](#modules)
- [Routes](#routes)
<!-- toc:end -->

## Requests

Every request passes the quiet-answer guard (`mdm_http::guard`), then `authenticate` (session, API token or bootstrap token), then `rbac::required()`, which names the permission for the exact route pattern; a route missing from that table is refused with `403`. Device and group routes also check the caller's device-group scope. Writes go to the database together with their audit row, in one transaction.

When the supervisor owns the console port it starts `mdm-api` on `MDM_API_INTERNAL_LISTEN` (default `127.0.0.1:8079`) with a fresh `MDM_INTERNAL_KEY`, and `mdm-api` answers only requests that carry it.

**Adding a route:** declare it in `lib.rs` (`v1()`), give it a permission in `rbac.rs`, add or adjust its `mydmctl` command (`server/tools/mdmctl`), list a public route in `PLAN.md` "Quiet answers to unrecognised traffic", then run `python3 scripts/doc-tables.py --write`.

## Run and test

```sh
cd server
export MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm
MDM_ADMIN_TOKENS=<32+ chars> MDM_PUBLIC_URL=https://mdm.lan cargo run -p mdm-api   # 127.0.0.1:8080
DATABASE_URL=$MDM_DATABASE_URL cargo test -p mdm-api
```

The end-to-end flows that exercise this API together with the device API are in [`mdm-device/tests`](../mdm-device/tests) (`policy_flow`, `apps_flow`, `rbac_flow`, …); `tests/cis_templates.rs` checks the CIS policy templates.

## Configuration

Main variables: `MDM_DATABASE_URL`, `MDM_API_LISTEN`, `MDM_ADMIN_TOKENS`, `MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, `MDM_CA_SHA256`, `MDM_KEK`, `MDM_CONSOLE_DIR`, `MDM_CONSOLE_URL`, `MDM_CONTENT_DIR`, `MDM_CONTENT_MAX_MB`, `MDM_VAULT_APPROVAL`, `MDM_FEED_SEAL_KEY`, `MDM_AGENT_INDEX_URL`, `MDM_AGENT_INDEX_KEYS`, `MDM_AGENT_BUNDLE_DIR`, `MDM_APP_UPDATES_TICK_SECS`, `MDM_STAGING_DB_PASSWORD`, `MDM_TRUSTED_PROXIES`, `MDM_DIAGNOSTIC_KEYS`, `MDM_INTERNAL_KEY` (set by the supervisor). Every variable is described in [`docs/ENVIRONMENT.md`](../../../docs/ENVIRONMENT.md) and [`server/README.md`](../../../server/README.md); numbers an admin may change are server settings (Settings page), not variables.

Setting schemas (`schema/settings`) and policy templates (`schema/templates`) are embedded at build time by `build.rs`.

## See also

[`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §5 and §6, [`docs/WEB-ADMIN.md`](../../../docs/WEB-ADMIN.md), [`docs/ADMIN-CLI.md`](../../../docs/ADMIN-CLI.md), [`server/README.md`](../../../server/README.md) (endpoints in prose).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `accounts.rs` | Local console accounts with second factors (PLAN.md, "Console sign-in: local accounts and second factors"). |
| `admin_access.rs` | Temporary admin rights in the admin API (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md §18). |
| `admx.rs` | Administrative Templates (docs/contracts/v1.md §16; PLAN.md, "Windows group policy without a domain"): import ADMX/ADML files, search the policies they define, and resolve `windows.admin_templates@1` settings into registry values when a … |
| `agent_settings.rs` | Device-side settings and group levels (PLAN.md, Device-side settings and group levels). |
| `agent_updates.rs` | Agent and server updates from the console (PLAN.md, "Agent and server updates from the console"; docs/contracts/v1.md §14). |
| `all_groups.rs` | `/api/v1/policies/{id}/all-groups` (docs/design/policies-on-every-device-group.md): an admin's policy on every device group, also groups made later and the group whose policies devices without a group get. |
| `allowed_files.rs` | An app's files over all devices, and what approves each (docs/design/app-provenance-tracing.md, "Approved files"). |
| `answers.rs` | Answer types several handlers share. |
| `app_approve.rs` | Catalog apps approved in app control by where they come from (docs/design/app-provenance-tracing.md, "Step 1: install-origin trust in app control"). |
| `app_arch.rs` | Processor architectures of app packages, written into the settings at publish (`mdm_core::arch`; PLAN.md, "App catalog": packages for another CPU). |
| `app_block.rs` | Block and unblock a catalog app from the Apps page (docs/design/app-lifecycle-and-internal-app-store.md, "Console flow"). |
| `app_bulk.rs` | Several catalog apps at once (docs/design/several-apps-at-once.md): the ticked rows of the Apps page go into a policy, leave their policies, get another approval rule, or are deployed urgently. |
| `app_control.rs` | App control in the admin API (PLAN.md, "Application allow and block lists (app control)"). |
| `app_dependencies.rs` | What an app needs (docs/design/app-dependencies.md): links each need of a Chocolatey or winget version to a tracked app, says what is missing, tracks it, and makes the components (`mdm.components`) devices install before the app. |
| `app_descriptions.rs` | Descriptions for apps that have none (docs/design/app-lifecycle-and-internal-app-store.md, "Descriptions from elsewhere"): taken from the same app in its group, on another feed, or under the same name in another group. |
| `app_details.rs` | App details owned by the app (docs/design/app-lifecycle-and-internal-app-store.md, "App details"): at publish, every app setting that names a catalog app in `mdm.app_id` takes the app's name, category, publisher and description, and its … |
| `app_discovery.rs` | Apps found on devices, linked to Chocolatey, NuGet or winget packages so they become tracked apps (PLAN.md, "Installed apps linked to feed packages"). |
| `app_downloads.rs` | Installers fetched by their address (docs/design/app-lifecycle-and-internal-app-store.md, "Apps from an address"). |
| `app_elevation.rs` | `windows.app_elevation@1` at publish (docs/design/app-elevation.md, contract §87; owner approved 30 Dec 2026, risk accepted). |
| `app_family.rs` | One app, several platforms (docs/design/app-lifecycle-and-internal-app-store.md, "One app, several platforms"): which catalog apps and feed packages are the same app, so Firefox from winget, Debian and F-Droid is one entry. |
| `app_force.rs` | Force an Android app's install now (docs/contracts/v1.md §45.2, "force now"). |
| `app_icon_publish.rs` | New app icons on their way to the App Stores (docs/design/console-look-and-feel-icons-and- layout.md, "Build spec: icon queue, sizes and refresh"): an icon is read after the policy that offers or installs the app was published, and changes … |
| `app_icons.rs` | Icons of installed apps (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: icons of installed apps"): reads what devices sent and draws it again, and gives the console the icon for an entry of an app list. |
| `app_outcomes.rs` | How a catalog app does on the devices whose policies have it: installed, failed and why, waiting or only offered (docs/design/app-lifecycle-and-internal-app-store.md, "Has it worked here"). |
| `app_paths.rs` | "From policy to program" on an app's page with one entry per way instead of one per device (docs/design/app-provenance-tracing.md, "One entry per path"). |
| `app_removal.rs` | Remove an installed app through a policy (docs/design/remove-installed-apps.md): from an app devices report to a setting that uninstalls it and keeps it uninstalled, in the policy's next version. |
| `app_templates.rs` | Application templates (PLAN.md, "Application templates (pre-approved app bundles)"): ready-made sets of free apps (`schema/app-templates`, embedded) that an admin applies to a device group. |
| `app_updates.rs` | Upstream app updates on the server: feeds, tracked apps, approval and rollout (PLAN.md, "Upstream updates: quarantine, then automatic or manual approval"). |
| `apps.rs` | Content uploads, the Android app catalog, agent releases and QR provisioning (PLAN.md "Offline content", "App lifecycle and internal app store", "Android kiosk mode and QR provisioning"). |
| `archive_apps.rs` | Apps from zip files and single programs on the server (`windows.archive_app@1`, docs/design/archive-apps-and-script-packages.md): a setting is compared with its stored file before it is published, and a file uploaded by hand gets a setting … |
| `backups.rs` | Nightly encrypted backups (docs/design/backup-upgrade-and-rollback.md, "First build"): at `backup.hour_utc`, and on request (`POST /api/v1/backups/run`), `pg_dump` the database, check the dump restores into a scratch database (weekly, or … |
| `bans.rs` | Banned client addresses (PLAN.md, "Quiet answers to unrecognised traffic"): the list on the Settings page and unbanning. |
| `baselines.rs` | Microsoft security baselines and compliance by framework (PLAN.md, "Compliance configuration", Microsoft security baselines). |
| `boot.rs` | `/api/v1/boot`: network boot images, profiles, hardware, pairing approvals, enrolment codes, install sessions, and arming a reinstall of a device (PLAN.md, Network boot installs and recovery (PXE)). |
| `boot_folder.rs` | `/api/v1/boot/folder`: installation ISOs in a folder the server's admin mounted (`MDM_BOOT_IMAGE_DIR`, e.g. a NAS share), added as boot images without uploading them through the browser … |
| `boot_import.rs` | `POST /api/v1/boot/hosts/import`: register many machines for network installs at once (docs/design/network-boot-installs-and-recovery-pxe.md, "New hardware registered in advance"). |
| `branding.rs` | Branding images (PLAN.md, "Branding images"): the wallpapers, lock screens, screensaver and logos of `desktop.branding@1` and `android.branding@1`. |
| `break_glass.rs` | The emergency ("break-glass") Owner account (docs/design/role-based-access-control-for-admins.md, "Build spec: break-glass owner account"; security path): the way into the console when the identity provider is down or every Owner lost … |
| `catalog_policies.rs` | `/api/v1/os-updates/catalog-policies`: which policies still scan Windows PCs with an older update catalog, and moving them to the newest one, by an admin or, with the setting `os_catalog.update_policies`, by the server after an import … |
| `cert_names.rs` | Names of the CA certificates in policies (docs/design/built-in-certificate-authority.md, "Certificate names"): read from the certificate at publish, never typed. |
| `cert_trust.rs` | What a policy may make devices trust (docs/design/built-in-certificate-authority.md, "What may be trusted"): every certificate of a CA certificate setting must be a CA's, and one that goes to the root store must be signed with its own key, … |
| `cleanup.rs` | Nightly cleanup (PLAN.md, "One place for apps and updates": retention). |
| `cli_signin.rs` | Signing in the command line from the browser (`mydmctl login --sso`; docs/design/role-based-access-control-for-admins.md, "Build spec: signing in the command line"; security path). |
| `codesign.rs` | Code signing of uploads (docs/design/code-signing.md; owner, 16 Dec 2026: "allow signing of windows exe and msi using the ca root. |
| `codesign_block.rs` | Windows devices refuse what a revoked intermediate CA signed or issued: its certificate goes into their Untrusted Certificates (docs/design/untrusted-certificates.md; owner, 29 Dec 2026). |
| `codesign_sides.rs` | The two sides of code signing, ECDSA and RSA (docs/design/rsa-code-signing.md; owner, 29 Dec 2026: "keep both signing ca roots. this is in case of vulnerable ecdsa security", "also allow stop trusting rsa signatures"): which files still … |
| `company_admin.rs` | The company administrator and the MyDM sign-in in the default policies (docs/design/company-admin-and-default-sign-in.md, "New and existing installations"). |
| `compliance.rs` | Compliance profiles in the admin API (PLAN.md, Compliance configuration; docs/contracts/v1.md §20): XCCDF/OVAL import into a draft profile, the fleet summary and per-device results. |
| `compliance_actions.rs` | Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't compliant"): per device group, steps that run once a device has been non-compliant for a while (tell the user, quarantine it, lock it), quarantine by … |
| `compliance_trend.rs` | Compliance over time (docs/design/compliance-configuration.md, "Fleet dashboard"): once a day, at or after `cleanup.hour_utc` (UTC), the day's summary is written to `compliance_daily` (`mdm_db::compliance_trend::record`; a second run the … |
| `container_images.rs` | Containers on a device and whether their image has an update (docs/design/ helm-and-container-updates.md, "Finding updates"): each container's image is matched with the tracked images of the same address, and what the device pulled (the … |
| `dashboard.rs` | `GET /api/v1/dashboard`: the console's home page in one read-only answer (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard home"; docs/design/compliance-configuration.md, "Fleet dashboard"). |
| `default_policies.rs` | Built-in default policy per platform (owner, 14 Dec 2026; docs/design/default-agent-policies.md). |
| `demo_traces.rs` | Demo mode's sample devices with app origins (owner, 7 Dec 2026: "also add trace samples to the demo"; docs/design/app-provenance-tracing.md, "The chain in the console"). |
| `deployments.rs` | Trial, A/B and gradual deployment of approved app versions and Windows updates (PLAN.md, "Agent and server updates from the console"). |
| `device_names.rs` | Renaming a device (docs/design/device-names.md, docs/contracts/v1.md §65): `POST /api/v1/devices/{id}/rename` (`device.command`, device-group scope) sets the name shown in MyDM and, when asked, sends the signed command `set_hostname` that … |
| `device_setup.rs` | Approving automatic setup on a device (docs/contracts/v1.md §48, docs/design/dependency-checks-and-automatic-setup.md "Build spec, step 2"; security path): `POST /api/v1/devices/{id}/setup` (`device.setup`, device-group scope) sends the … |
| `directory_groups.rs` | The daily check of device users' groups at Microsoft Entra ID (docs/design/user-groups.md, "The daily check at the directory"; setting `identity.groups_check_daily`, off by default), and `/api/v1/directory-groups/check`: how the last round … |
| `driver_cleanup.rs` | Removing driver packages a Windows device no longer needs (docs/contracts/v1.md §76, docs/design/driver-cleanup.md; security path: devices delete drivers): `POST /api/v1/devices/{id}/driver-cleanup` (`app.update.approve`, device-group … |
| `driver_packages.rs` | `/api/v1/drivers/packages`: driver packages for Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md). |
| `drivers.rs` | `/api/v1/drivers`: driver updates delivered from the MDM's cache (PLAN.md, "Driver updates from Windows Update"). |
| `effective.rs` | Effective policy of a device or a device group (docs/design/policy-model.md, "Effective policy"): the group's signed manifest merged for one platform exactly as the agents merge it (`mdm_core::policy::merge`), with every kept setting … |
| `end_users.rs` | `/api/v1/end-users`: device users, the people who use managed devices (PLAN.md, "Device users"). |
| `environment_keys.rs` | Reminders for the keys the server gets from its environment (docs/design/key-inventory-and-rotation.md, "Keys from the server's environment"): since when each is in use, and which are due for replacement. |
| `erase.rs` | Erasing Windows and Linux devices (docs/contracts/v1.md §53, docs/design/erase-windows-and-linux-devices.md): whether a device can be erased, and the signed parameters of its `wipe`. |
| `evidence.rs` | Signed compliance evidence reports (docs/design/compliance-configuration.md, "Signed evidence reports"; contract §30). |
| `feed_order.rs` | The order of feeds (docs/design/app-lifecycle-and-internal-app-store.md, "Order of feeds"): which feed goes first when several of one platform have the same app, winget first by default. |
| `firmware.rs` | `/api/v1/firmware`: firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md). |
| `games.rs` | Games devices report (docs/design/games-inventory.md): the fleet's list and the devices that have one. |
| `handlers.rs` | Core admin handlers: device groups, enrollment tokens and one-liners, and the device list and detail (paging, filters, search, retired devices hidden on request). |
| `helm_apps.rs` | Helm apps on a device's cluster (docs/design/helm-and-container-updates.md, "Helm apps"): which of them have an update, and **Manage**, which puts one into a policy as `linux.helm_release@1`. |
| `impersonate.rs` | Signing in as another console account (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in as another account"; security path): an Owner or Admin uses the console with another account's role and device groups for a … |
| `ingest.rs` | Ingest queue in the console (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: ingest queue"): how many device reports wait to be applied, the ones that could not be applied, and Retry. |
| `installed_match.rs` | Which catalog app or feed package an app found on devices is (docs/design/app-lifecycle-and-internal-app-store.md, "Installed apps linked to feed packages"), so the console can offer to track it in one step. |
| `kek_rewrap.rs` | Moves everything sealed under an older key-encryption key to the newest one in `MDM_KEK`, so that the old one can be removed (docs/design/key-inventory-and-rotation.md, "A new KEK"). |
| `key_approval.rs` | Two admins for operations on keys and certificate authorities (setting `keys.two_admin`, off by default; docs/design/key-inventory-and-rotation.md, "Build spec: two admins for key operations"; security path). |
| `key_setup.rs` | What the server's signing keys and certificate authorities are missing (docs/design/key-setup-and-upgrade-wizards.md, "Server changes"): `GET /api/v1/key-setup` tells the console's key setup page which steps are left and the upgrade wizard … |
| `lib.rs` | Admin REST API, `/api/v1` (PLAN.md, REST API and webhooks). |
| `locations.rs` | Location and lost mode (docs/contracts/v1.md §42.4): a device's locations and the latest of each device (every read audited as `device.location_viewed`), location sites, and the signed `start_lost_mode`, `stop_lost_mode` and `locate` … |
| `main.rs` | Binary entry point: reads the environment and starts the program. |
| `msix_apps.rs` | MSIX and APPX apps on the server (`windows.msix_app@1`, docs/design/msix-apps.md): a setting is compared with its stored package before it is published, and an uploaded package gets a setting to start from. |
| `name_template.rs` | Templates of device naming rules (docs/design/device-naming-rules.md): parsing, filling in what is known about a device, and fitting the result into a name for MyDM or a host name. |
| `naming.rs` | Device naming rules (docs/design/device-naming-rules.md): `/api/v1/naming-rules`, and the round that names devices by them once a minute. |
| `network_certs.rs` | Company Wi-Fi on the admin side (docs/contracts/v1.md §54): what stops such a network from being published, and network certificates that end early. |
| `oidc.rs` | OIDC sign-in for the console (PLAN.md, "Role-based access control for admins": roles bound to identity-provider groups). |
| `oidc_client_key.rs` | How MyDM proves itself at the OpenID Connect provider's token endpoint (docs/design/identity-sso-and-sign-in-security.md, "Client certificate at the identity provider"): the client secret, or `private_key_jwt` (RFC 7523) with a key MyDM … |
| `os_catalog.rs` | `/api/v1/os-updates/catalog-sync`: the Windows update catalog downloaded by staging and imported here, on the schedule of the settings `os_catalog.*` or when an admin asks (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading … |
| `os_update_files.rs` | `/api/v1/os-updates/file-downloads`: the files of approved Windows updates that the content store still lacks, and how staging's download of them goes, with the settings `os_catalog.*` that turn it on and limit it … |
| `os_updates.rs` | `/api/v1/os-updates`: the Windows update catalog (PLAN.md, "One place for apps and updates"; build plan phase 14). |
| `otp.rs` | One-time passwords for console second factors: the shared code in `mdm_core::otp`. |
| `own_app_templates.rs` | Application templates an admin makes (docs/design/application-templates-pre-approved-app- bundles.md, "Build spec: own templates"): from scratch, as a copy, from tracked apps, from what a group's App Store offers, or from a file. |
| `pacing.rs` | Download pacing per device group: `GET` and `PUT /api/v1/device-groups/{id}/pacing` (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: download pacing per group"). |
| `package_icons.rs` | App icons from packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: app icons from packages" and "Build spec: icon queue, sizes and refresh"): packages wait in a queue in the database and are read in the … |
| `package_jobs.rs` | The queue of packages whose icon is to be read, for the console ([`crate::package_icons`] works it off): what waits, why, and until when at most. |
| `pass_through.rs` | Pass-through downloads in the admin API (PLAN.md, "Pass-through downloads (proxy instead of storing)"): whether pass-through is in effect and why, how much lives upstream, the items whose upstream changed or failed, and Store (keep a copy … |
| `password_resets.rs` | Remote password reset (docs/design/remote-unlock-and-password-reset.md; docs/contracts/v1.md §40): |
| `pdf.rs` | A small PDF writer for text reports (docs/design/compliance-configuration.md, "Signed evidence reports"): A4 pages of left-aligned text lines in the standard Helvetica fonts, with page numbers. |
| `pki.rs` | PKI administration (PLAN.md, "Built-in certificate authority"): register the offline root, create intermediates (key wrapped under the KEK, CSR signed offline by the root), list the CAs, and replace the root: the next one is announced to … |
| `play.rs` | Google Play apps in the app catalog (PLAN.md, "App catalog import from Google Play and F-Droid"): by package name only. |
| `policy.rs` | Policies, group assignments, commands, offline unlock codes and signing keys (PLAN.md "Policy model", "Key inventory and rotation"; contracts v1). |
| `policy_drafts.rs` | Policy drafts (docs/design/policy-drafts-and-install-plans.md, "A. |
| `portable.rs` | Portable packages of the Windows feeds, and the installer version of the same app (docs/design/app-lifecycle-and-internal-app-store.md, "Portable versions"): the list of packages leaves a portable package out where the feeds surely have an … |
| `ports.rs` | Listening ports in the admin API (docs/design/listening-ports.md): the ports devices listen on, the use they recorded while training, and the exceptions MyDM proposes from it. |
| `provenance.rs` | The way of an app onto a device, for the console (docs/design/app-provenance-tracing.md, "The chain in the console"): feed, catalog app, policy version, installer, install, programs. |
| `ransomware.rs` | Ransomware incidents (docs/contracts/v1.md §47; docs/design/ransomware-protection.md): the list, resolving and reopening, and the signed command `ransomware_action` that releases a program, cuts a device off or reconnects it. |
| `rbac.rs` | Role-based access control for admins (PLAN.md, "Role-based access control for admins"). |
| `readiness.rs` | Readiness report (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step 1"): before a policy is published, which devices can carry out each of its settings, which will set something up first and which are blocked, with … |
| `reconnect.rs` | Letting a device back into its record after its certificate ended longer ago than the recovery path renews by itself (docs/design/expired-certificates-and-reconnecting.md "Build spec: letting a device back into its record"; security path): … |
| `releases.rs` | Offline release keys and signed agent releases (README phase 5, "signed self-update with rollback"; docs/contracts/v1.md §14). |
| `removal_requests.rs` | Removal requests in the console (docs/design/removal-requests.md): |
| `removal_tools.rs` | Removal tools of antivirus makers in policies (docs/design/remove-installed-apps.md, part 3): `windows.remove_apps@1` `removal_tools` names a tool of `mdm_core::removal_tools`, publishing fills in its file. |
| `replace.rs` | Replace device (docs/contracts/v1.md §43): start a replacement (a one-use token or QR, or a serial to wait for), preview what carries over, list and cancel them, and the background step that wipes the old hardware when its time comes and … |
| `resign.rs` | After a policy or command key is replaced, everything devices can still be sent is signed again with the active key (docs/design/key-inventory-and-rotation.md, "Signing stored envelopes again"; the checks and the signing are `mdm_signer`'s … |
| `restored.rs` | After a restore from a backup, every group's manifest is signed once more with a revision above any the lost server gave out, so devices that hold newer ones take the restored state without an admin acting … |
| `role_approval.rs` | A second admin for changes of roles and accounts (setting `roles.two_admin`, off by default; docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles"; security path). |
| `roles.rs` | Custom roles and the permission catalogue: `/api/v1/roles`, `/api/v1/permissions` (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles"). |
| `saml.rs` | SAML 2.0 sign-in for the console, step-up and the sign-in broker page (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"). |
| `scripts.rs` | Remote commands and scripts (docs/design/remote-commands-and-scripts.md): the script library with versions and two-admin approval, on-demand runs on a device or a group (signed `run_script` commands), free commands, run history and output. |
| `security_tools.rs` | Security tools across the fleet (PLAN.md, Device inventory and change history: security tools): which anti-malware, EDR, SIEM, vulnerability and NAC agents run where, and whose signatures are stale. |
| `self_update.rs` | Apps that update themselves (docs/design/app-provenance-tracing.md): while an allow list has the rule `self_update`, it holds entries that keep its apps allowed in every version. |
| `server_access.rs` | The built-in policy "MyDM connection" (docs/design/server-access-policy.md): one `mdm.server_access@1` setting per platform, filled from the server's own configuration (`MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, the push port … |
| `server_load.rs` | How busy this server is and how much memory is free, for work that can wait (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: icon queue, sizes and refresh"). |
| `server_trust.rs` | Publishes the signed list of root CAs devices trust (`server_trust@1`, contract §50; docs/design/root-ca-rotation.md). |
| `services.rs` | Windows and Linux services across the fleet and their catalogues (contract §26.4, §52.3; docs/design/linux-systemd-units.md). |
| `setting_support.rs` | `GET /api/v1/setting-types/support`: which setting types devices can't carry out (PLAN.md "Windows 7, 8 and 8.1 agent"). |
| `settings.rs` | `/api/v1/settings`: global server settings, including the console's own sign-in settings (PLAN.md, Configurable settings -> Global server settings page). |
| `setup.rs` | Setup at the first start of a new installation (owner, 4 Dec 2026), run by `mdm-api` after its migrations, each step once per tenant (`mdm_db::setup`): |
| `sharper_icons.rs` | Sharper app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: sharper icons"): an app whose own icon is small shows the largest real one the server has for the same app: from its packages, or from the same app on … |
| `short_model.rs` | Short maker and model names for device naming (docs/design/device-naming-rules.md, "Short makers and models"): `ASUSTeK COMPUTER INC.` is `ASUS`, `ROG Flow Z13 GZ302EA_GZ302EA` is `Z13`. |
| `signin_factors.rs` | A device user's sign-in factors in the console (contract §35; docs/design/ identity-sso-and-sign-in-security.md, "Registering and removing factors", "Admin reset"): |
| `signin_page.rs` | The sign-in broker's web page `/s/<code>` (docs/design/identity-sso-and-sign-in-security.md, "One web sign-in for every device flow (the sign-in broker)"; contract §34). |
| `signin_tokens.rs` | Hardware OTP tokens for second factors at the OS sign-in (contract §35.8; docs/design/identity-sso-and-sign-in-security.md, "Add a hardware HOTP or TOTP token"). |
| `sites.rs` | Sites and edges (docs/design/network-edge-and-staging-sites.md, phase 1): `/api/v1/sites` (a branch location and the device groups it serves) and `/api/v1/edges` (its content caches). |
| `sso/admin.rs` | `/api/v1/sso/*`: the console's side of MyDM's single sign-on (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web apps)"): status, app templates, SSO apps (client, redirect addresses, who may use … |
| `sso/device.rs` | Silent sign-on on managed devices, the server's browser side (contract §41; docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices (device-bound)"). |
| `sso/keys.rs` | Token signing keys of MyDM's SSO provider (docs/design/identity-sso-and-sign-in-security.md, "Token signing keys"; docs/design/key-inventory-and-rotation.md). |
| `sso/mod.rs` | MyDM as an OpenID Connect provider for the organisation's web apps (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web apps)", build step 10). |
| `sso/page.rs` | The sign-in, consent and account pages of MyDM's single sign-on (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web apps)"). |
| `sso/provider.rs` | The OpenID Connect provider endpoints (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web apps)"): discovery, JWKS, the authorization code flow with PKCE (S256 only; no implicit or hybrid flow, no … |
| `stacks.rs` | Stacked policies on the server (docs/design/policy-stacking.md): loading a stack's layers, resolving it before the one publish path signs it, what a policy is built from and what is built from it, drafts for stacks that follow a base, and … |
| `staging_machines.rs` | Paired remote staging machines (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)"): `/api/v1/staging-machines`. |
| `storage.rs` | Storage budget on the server (docs/design/storage-limits-and-logging-controls.md, "Storage budget" and "What goes first"), over the shared planner `mdm_core::storage`. |
| `store_requests.rs` | App store requests for unapproved apps (PLAN.md, "App lifecycle and internal app store": full-screen store, unapproved apps; `mdm_db::store`). |
| `substitute_icons.rs` | Substitute app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: substitute icons"): sharp icons that come with MyDM for well-known apps whose own icon is small, missing or on a solid background. |
| `syslog.rs` | Forwarding of the audit log to a syslog server or SIEM on the organization's network (docs/design/syslog-and-siem-forwarding.md; settings `syslog.*`, all Owner-only). |
| `token_import.rs` | Reading hardware OTP token seeds from a vendor file (contract §35.8; docs/design/identity-sso-and-sign-in-security.md, "Add a hardware HOTP or TOTP token"): PSKC (RFC 6030) with plain seeds, seeds encrypted with a pre-shared AES key, or … |
| `tokens.rs` | `/api/v1/me`, API tokens and the audit view (PLAN.md, "Role-based access control for admins"). |
| `trace_learning.rs` | New versions of approved catalog apps learnt from install traces (docs/design/ app-provenance-tracing.md, "Learnt traces in policy"; security path: with `update_policies` the server signs policies that allow more programs). |
| `training.rs` | The training group of an allow list (docs/design/app-provenance-tracing.md, "Training group"; security path: the server publishes and assigns a policy by itself). |
| `unpublished.rs` | What a policy's next version would change (docs/design/app-version-choices.md, "No version without a change"): a version that says the same as the one before isn't signed. |
| `update_approvals.rs` | `/api/v1/update-approvals`: which Windows updates and app versions go to which groups, required or optional, through WSUS or the agent (PLAN.md, "App and update management in the console"). |
| `updates.rs` | Windows update deferral at publish (docs/contracts/v1.md §17): every approved update in a `windows.updates@1` install list gets `approved_at`, kept from the policy's previous version when the same update was approved there, so republishing … |
| `upgrade.rs` | The upgrade wizard's API (docs/design/key-setup-and-upgrade-wizards.md, "Part 2: the upgrade wizard"): which version this server ran before, the upgrade checks it fails, and the sections of `docs/UPGRADING.md` between the two versions. |
| `usb_control.rs` | USB control on Windows and Linux in the admin API (docs/contracts/v1.md §59, docs/design/usb-device-control.md "Build spec: USB control on Windows and Linux"). |
| `user_copies.rs` | The server setting `updates.remove_user_copies` (owner, 31 Dec 2026: "add a global configuration to also set remove people's own copies"; docs/design/install-scope-mismatch.md, "For every app at once"). |
| `user_groups.rs` | `/api/v1/user-groups` (docs/design/user-groups.md): groups of device users, their members and mappings, and the rules of the policies attached to them. |
| `user_sync.rs` | `/api/v1/user-sync`: settings sync as admins see it (docs/design/user-settings-sync.md, "Policy, server, API and RBAC"; contract docs/contracts/v1.md §36). |
| `user_sync_apps.rs` | `/api/v1/user-sync/apps`: settings sync app definitions (docs/design/user-settings-sync.md, "Adding apps: definitions uploaded by admins"; contract docs/contracts/v1.md §36). |
| `vault.rs` | Admin side of the credential vault (PLAN.md, "Credential vault: rotating device admin accounts"): list managed accounts and their versions (no secrets), view one version with a fresh second factor and a stated reason, and ask for a … |
| `version_groups.rs` | The list of versions by app (docs/design/app-lifecycle-and-internal-app-store.md, "Approving by app"): the versions one app has in several feeds stand together, grouped as the catalog groups them (`app_family`), and a list is paged by app, … |
| `waiting_devices.rs` | Waiting devices and their pairing codes (docs/design/waiting-devices-and-pairing-codes.md): list, add, new code, delete. |
| `way_in.rs` | Who can get into the console at a start (docs/design/role-based-access-control-for-admins.md, "Starting without a bootstrap token"; security path): the bootstrap tokens are optional once an Owner account or the emergency account can sign … |
| `web_app_detect.rs` | Icons of web apps found on their sites (docs/contracts/v1.md §28.3): a lookup is queued when an entry is made or moves to another address, staging reads the site, and this module makes the icon set from what it stored. |
| `web_app_icons.rs` | Icon sets of web apps (docs/contracts/v1.md §28.3): from one square PNG (at least 512 px) or SVG (at most 1 MB) the server makes every PNG size, the maskable sizes with a 20 % safe zone and a Windows `.ico`. |
| `web_apps.rs` | Web app catalogue and the server-filled fields of `desktop.web_app@1` / `android.web_app@1` (docs/contracts/v1.md §28; PLAN.md "Web apps as installable apps"). |
| `webauthn.rs` | WebAuthn / FIDO2 security keys and passkeys for console sign-in (PLAN.md, "Console sign-in": phishing-resistant factor; older U2F keys work through WebAuthn). |
| `windows_agent.rs` | Whether the Windows agent packages the install script names carry an Authenticode signature, so the console says before anyone runs a command that install.ps1 will refuse it … |
| `windows_update.rs` | Where Windows PCs get Windows updates (docs/design/windows-updates-from-the-wsus-catalog.md, "Choosing the update server"): the server settings `windows_update.*` choose between leaving Windows Update as it is, MyDM's built-in WSUS … |
| `wizard.rs` | The first-run wizard's setup API (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md, "Choice 1: new server", build order step 2): on a new installation the console shows the wizard instead of the sign-in page, and … |
| `work_profile_sweep.rs` | Personal phones whose work profile was removed without telling the server (docs/design/android-work-profile-follow-ups.md, part 3, "Not told"): once an hour, a BYOD phone silent longer than `devices.byod_removed_after_days` is marked … |
<!-- modules:end -->

## Routes

Generated from the service's routers (and, for `mdm-api`, the permissions in `rbac.rs`) by `python3 scripts/doc-tables.py --write`.

<!-- routes:begin -->
| Path | Methods | Handler module | Permission |
| --- | --- | --- | --- |
| `/api/versions` | GET | `lib` | public |
| `/api/v1/auth/oidc` | GET | `oidc` | public |
| `/api/v1/auth/oidc/login` | GET | `oidc` | public |
| `/api/v1/auth/oidc/callback` | GET | `oidc` | public |
| `/api/v1/auth/saml/login` | GET | `saml` | public |
| `/api/v1/saml/acs` | POST | `saml` | **none: refused (403)** |
| `/api/v1/saml/metadata` | GET | `saml` | **none: refused (403)** |
| `/api/v1/auth/logout` | POST | `oidc` | public |
| `/api/v1/auth/command-line` | POST | `cli_signin` | public |
| `/api/v1/auth/command-line/token` | POST | `cli_signin` | public |
| `/api/v1/auth/login` | POST | `accounts` | public |
| `/api/v1/auth/login/verify` | POST | `accounts` | public |
| `/api/v1/setup/wizard` | GET | `wizard` | public |
| `/api/v1/setup/wizard` | POST | `wizard` | public |
| `/api/v1/setup/wizard/code` | POST | `wizard` | public |
| `/api/v1/setup/wizard/internet` | POST | `wizard` | public |
| `/api/v1/auth/branding` | GET | `settings` | public |
| `/api/v1/openapi.json` | GET | `lib` | public |
| `/healthz` | GET | `lib` | public |
| `/api/v1/enrollment/one-liners` | POST | `handlers` | `enrollment.create` |
| `/api/v1/device-groups` | GET/POST | `handlers` | `group.view` (GET), `group.edit` (others) |
| `/api/v1/device-groups/{id}` | DELETE | `handlers` | `group.edit` |
| `/api/v1/sites` | GET/POST | `sites` | `site.view` (GET), `site.manage` (others) |
| `/api/v1/sites/{id}` | PATCH/DELETE | `sites` | `site.view` (GET), `site.manage` (others) |
| `/api/v1/sites/{id}/edges` | POST | `sites` | `site.view` (GET), `site.manage` (others) |
| `/api/v1/edges/{id}` | DELETE | `sites` | `site.manage` |
| `/api/v1/edges/{id}/join-token` | POST | `sites` | `site.manage` |
| `/api/v1/staging-machines` | GET/POST | `staging_machines` | `site.view` (GET), `site.manage` (others) |
| `/api/v1/staging-machines/{id}` | DELETE | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/keys/{kid}` | DELETE | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/join-token` | POST | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/join` | POST | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/work` | POST | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/results` | POST | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/bundles` | GET | `staging_machines` | `site.view` |
| `/api/v1/staging-machines/{id}/results/uploads` | GET/POST | `staging_machines` | `site.view` (GET), `site.manage` (others) |
| `/api/v1/staging-machines/{id}/results/uploads/{upload}` | GET/DELETE | `staging_machines` | `site.view` (GET), `site.manage` (others) |
| `/api/v1/staging-machines/{id}/results/uploads/{upload}/parts/{n}` | PUT | `staging_machines` | `site.manage` |
| `/api/v1/staging-machines/{id}/results/uploads/{upload}/complete` | POST | `staging_machines` | `site.manage` |
| `/api/v1/enrollment-tokens` | GET/POST | `handlers` | `enrollment.view` (GET), `enrollment.create` (others) |
| `/api/v1/enrollment-tokens/{id}` | DELETE | `handlers` | `enrollment.create` |
| `/api/v1/devices` | GET | `handlers` | `device.view` |
| `/api/v1/devices/{id}` | GET/PATCH | `handlers` | `device.command` (not GET); `device.view` |
| `/api/v1/end-users` | GET/POST | `end_users` | `user.view` (GET), `user.manage` (others) |
| `/api/v1/end-users/import` | POST | `end_users` | `user.manage` |
| `/api/v1/end-users/{id}/user-groups` | GET | `user_groups` | `user.view` |
| `/api/v1/user-groups` | GET/POST | `user_groups` | `user.view` (GET), `user.manage` (others) |
| `/api/v1/user-groups/{id}` | GET/PATCH/DELETE | `user_groups` | `user.view` (GET), `user.manage` (others) |
| `/api/v1/user-groups/{id}/members` | PUT | `user_groups` | `user.manage` |
| `/api/v1/user-groups/{id}/mappings` | PUT | `user_groups` | `user.manage` |
| `/api/v1/user-groups/{id}/policies` | GET/PUT | `user_groups` | `group.view` (GET), `group.assign` (others) |
| `/api/v1/user-groups/{id}/effective-policy` | GET | `user_groups` | `group.view` |
| `/api/v1/identity-groups` | GET | `user_groups` | `user.view` |
| `/api/v1/directory-groups/check` | GET/POST | `directory_groups` | `user.view` (GET), `user.manage` (others) |
| `/api/v1/end-users/{id}/password` | GET/POST/DELETE | `end_users` | `user.view` (GET), `user.manage` (others) |
| `/api/v1/devices/{id}/user-signin` | GET | `end_users` | `device.view` |
| `/api/v1/end-users/{id}/signin-factors` | GET | `signin_factors` | `user.view` |
| `/api/v1/signin-tokens` | GET | `signin_tokens` | `user.view` |
| `/api/v1/signin-tokens/import` | POST | `signin_tokens` | `end_user.tokens.import` |
| `/api/v1/signin-tokens/{id}/assign` | POST | `signin_tokens` | `end_user.factors.manage` |
| `/api/v1/signin-tokens/{id}/unassign` | POST | `signin_tokens` | `end_user.factors.manage` |
| `/api/v1/signin-tokens/{id}/retire` | POST | `signin_tokens` | `end_user.factors.manage` |
| `/api/v1/devices/{id}/password-resets` | GET/POST | `password_resets` | `device.view` (GET); `device.password_reset` |
| `/api/v1/devices/{id}/password-resets/{rid}/approve` | POST | `password_resets` | `device.password_reset` |
| `/api/v1/devices/{id}/password-resets/{rid}/deny` | POST | `password_resets` | `device.password_reset` |
| `/api/v1/devices/{id}/signin-factors` | GET | `signin_factors` | `device.view` |
| `/api/v1/devices/{id}/signin-factors/reset` | POST | `signin_factors` | `end_user.factors.manage` |
| `/api/v1/end-users/{id}/signin-factors/reset` | POST | `signin_factors` | `end_user.factors.manage` |
| `/api/v1/user-sync` | GET | `user_sync` | `user_sync.view` |
| `/api/v1/user-sync/apps` | GET/POST | `user_sync_apps` | `user_sync.view` (GET), `user_sync.manage_apps` (others) |
| `/api/v1/user-sync/apps/{id}` | GET/DELETE | `user_sync_apps` | `user_sync.view` (GET), `user_sync.manage_apps` (others) |
| `/api/v1/end-users/{id}/user-sync` | GET/DELETE | `user_sync` | `user_sync.view` (GET), `user_sync.manage` (others) |
| `/api/v1/end-users/{id}/user-sync/limit` | PUT | `user_sync` | `user_sync.manage` |
| `/api/v1/end-users/{id}/user-sync/link-codes` | POST | `user_sync` | `user_sync.manage` |
| `/api/v1/device-groups/{id}/pacing` | GET/PUT | `pacing` | `group.view` (GET), `group.edit` (others) |
| `/api/v1/device-groups/{id}/user-sync/limit` | PUT | `user_sync` | `user_sync.manage` |
| `/api/v1/devices/{id}/user-sync/links` | GET/POST/DELETE | `user_sync` | `user_sync.view` (GET), `user_sync.manage` (others) |
| `/api/v1/end-users/{id}` | GET/PATCH/DELETE | `end_users` | `user.view` (GET), `user.manage` (others) |
| `/api/v1/devices/{id}/inventory` | GET | `handlers` | `device.view` |
| `/api/v1/devices/{id}/inventory/changes` | GET | `handlers` | `device.view` |
| `/api/v1/devices/{id}/apps` | GET | `handlers` | `device.view` |
| `/api/v1/devices/{id}/hardware` | GET | `handlers` | `device.view` |
| `/api/v1/devices/{id}/timeline` | GET | `handlers` | `device.view` |
| `/api/v1/inventory/changes` | GET | `handlers` | `device.view` |
| `/api/v1/devices/{id}/reconnect` | GET/POST/DELETE | `reconnect` | `device.view` (GET); `device.reconnect` |
| `/api/v1/devices/{id}/erase` | GET | `erase` | `device.view` |
| `/api/v1/devices/{id}/replace` | POST | `replace` | `device.replace` |
| `/api/v1/devices/{id}/replace/preview` | GET | `replace` | `device.view` |
| `/api/v1/waiting-devices` | GET/POST | `waiting_devices` | `enrollment.view` (GET); `enrollment.create` |
| `/api/v1/naming-rules` | GET/PUT | `naming` | `group.view` (GET); `group.edit` |
| `/api/v1/naming-rules/{id}/apply` | POST | `naming` | `group.edit` |
| `/api/v1/naming-rules/example` | POST | `naming` | `group.view` |
| `/api/v1/naming-rules/preview` | POST | `naming` | `group.edit` |
| `/api/v1/waiting-devices/{id}` | DELETE | `waiting_devices` | `enrollment.create` |
| `/api/v1/waiting-devices/{id}/code` | POST | `waiting_devices` | `enrollment.create` |
| `/api/v1/replacements` | GET | `replace` | `device.view` (GET); `device.replace` |
| `/api/v1/replacements/{id}` | DELETE | `replace` | `device.replace` |
| `/api/v1/replacements/{id}/approve` | POST | `replace` | `device.replace` |
| `/api/v1/replacements/{id}/deny` | POST | `replace` | `device.replace` |
| `/api/v1/replacements/{id}/start` | POST | `replace` | `device.replace` |
| `/api/v1/devices/{id}/locations` | GET | `locations` | `device.locate` |
| `/api/v1/devices/{id}/network-reports` | GET | `server_access` | `device.view` |
| `/api/v1/devices/{id}/locate` | POST | `locations` | `device.locate` |
| `/api/v1/devices/{id}/lost-mode` | POST/DELETE | `locations` | `device.lost_mode` |
| `/api/v1/locations/latest` | GET | `locations` | `device.locate` |
| `/api/v1/ransomware/incidents` | GET | `ransomware` | `ransomware.view` |
| `/api/v1/devices/{id}/ransomware/incidents/{incident_id}/resolve` | POST | `ransomware` | `ransomware.manage` |
| `/api/v1/devices/{id}/ransomware/incidents/{incident_id}/reopen` | POST | `ransomware` | `ransomware.manage` |
| `/api/v1/devices/{id}/ransomware/actions` | POST | `ransomware` | `ransomware.manage` |
| `/api/v1/location-sites` | GET/POST | `locations` | `device.locate` (GET), `location.manage` (others) |
| `/api/v1/location-sites/{id}` | PATCH/DELETE | `locations` | `device.locate` (GET), `location.manage` (others) |
| `/api/v1/devices/{id}/commands` | GET/POST | `policy` | `device.view` (GET), `device.command` (others) |
| `/api/v1/devices/{id}/reports` | GET | `policy` | `device.view` |
| `/api/v1/devices/{id}/effective-policy` | GET | `effective` | `device.view` |
| `/api/v1/devices/{id}/install-plan` | GET | `effective` | `device.view` |
| `/api/v1/devices/{id}/readiness` | GET | `readiness` | `device.view` |
| `/api/v1/devices/{id}/setup` | POST | `device_setup` | `device.setup` |
| `/api/v1/devices/{id}/driver-cleanup` | POST | `driver_cleanup` | `app.update.approve` |
| `/api/v1/devices/{id}/helm-apps` | GET | `helm_apps` | `device.view` |
| `/api/v1/devices/{id}/container-images` | GET | `container_images` | `device.view` |
| `/api/v1/devices/{id}/helm-apps/manage` | POST | `helm_apps` | `policy.publish` |
| `/api/v1/devices/{id}/container-images/manage` | POST | `container_images` | `policy.publish` |
| `/api/v1/devices/{id}/rename` | POST | `device_names` | `device.command` |
| `/api/v1/devices/{id}/unlock-codes` | POST | `policy` | `device.offline_code` |
| `/api/v1/devices/{id}/credentials` | GET | `vault` | `device.view` |
| `/api/v1/recovery-keys` | GET | `vault` | `device.view` |
| `/api/v1/devices/{id}/credentials/{account}/view` | POST | `vault` | `secret.view_admin_password` |
| `/api/v1/devices/{id}/credentials/{account}/rotate` | POST | `vault` | `device.command` |
| `/api/v1/devices/{id}/credentials/{account}/checkin` | POST | `vault` | `secret.view_admin_password` |
| `/api/v1/devices/{id}/credentials/{account}/requests` | POST | `vault` | `secret.view_admin_password` |
| `/api/v1/scripts` | GET/POST | `scripts` | `script.view` (GET), `script.edit` (others) |
| `/api/v1/scripts/pending-approvals` | GET | `scripts` | `script.approve` |
| `/api/v1/scripts/runs` | GET | `scripts` | `script.view` |
| `/api/v1/scripts/runs/{run_id}` | GET | `scripts` | `script.view` |
| `/api/v1/scripts/runs/{run_id}/cancel` | POST | `scripts` | `script.run` |
| `/api/v1/scripts/{id}` | GET/PATCH/DELETE | `scripts` | `script.view` (GET), `script.edit` (others) |
| `/api/v1/scripts/{id}/versions` | POST | `scripts` | `script.edit` |
| `/api/v1/scripts/{id}/versions/{version}` | GET | `scripts` | `script.view` |
| `/api/v1/scripts/{id}/versions/{version}/approve` | POST | `scripts` | `script.approve` |
| `/api/v1/scripts/{id}/versions/{version}/reject` | POST | `scripts` | `script.approve` |
| `/api/v1/scripts/{id}/run` | POST | `scripts` | `script.run` |
| `/api/v1/devices/{id}/run-command` | POST | `scripts` | `script.run_adhoc` |
| `/api/v1/device-groups/{id}/run-command` | POST | `scripts` | `script.run_adhoc` |
| `/api/v1/admin-access` | GET | `admin_access` | `device.view` |
| `/api/v1/admin-access/{rid}/approve` | POST | `admin_access` | `device.admin_access` |
| `/api/v1/admin-access/{rid}/deny` | POST | `admin_access` | `device.admin_access` |
| `/api/v1/admin-access/{rid}/revoke` | POST | `admin_access` | `device.admin_access` |
| `/api/v1/devices/{id}/admin-access` | POST | `admin_access` | `device.admin_access` |
| `/api/v1/app-lists` | GET/POST | `app_control` | `app_control.view` (GET); `app_control.manage` |
| `/api/v1/app-lists/{id}` | GET/PATCH/DELETE | `app_control` | `app_control.view` (GET); `app_control.manage` |
| `/api/v1/app-lists/{id}/entries` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/entries/{eid}` | PATCH/DELETE | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/entries/{eid}/link` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/entries/{eid}/feed` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/publish` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/versions/{version}` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-lists/{id}/rules` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/rules/{rid}` | DELETE | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/decisions` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-lists/{id}/files` | GET/POST | `allowed_files` | `app_control.view` (GET); `app_control.manage` |
| `/api/v1/app-lists/{id}/learnt` | GET | `trace_learning` | `app_control.view` (GET) |
| `/api/v1/app-lists/{id}/learnt/{vid}` | POST | `trace_learning` | `app_control.manage` |
| `/api/v1/app-lists/{id}/auto-approve` | POST | `app_control` | `app_control.manage` |
| `/api/v1/app-control/catalog` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-control/suggest` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-control/replay` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-control/quiet` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-control/events` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-control/training` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/app-control/requests` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/removal-requests` | GET | `removal_requests` | `device.view` |
| `/api/v1/removal-requests/{id}/approve` | POST | `removal_requests` | `device.wipe` |
| `/api/v1/removal-requests/{id}/decline` | POST | `removal_requests` | `device.wipe` |
| `/api/v1/removal-requests/{id}/cancel` | POST | `removal_requests` | `device.wipe` |
| `/api/v1/store-requests` | GET | `store_requests` | `app.view` |
| `/api/v1/store-requests/{id}/approve` | POST | `store_requests` | `app.feed.manage` |
| `/api/v1/store-requests/{id}/deny` | POST | `store_requests` | `app.feed.manage` |
| `/api/v1/app-control/requests/{rid}/approve` | POST | `app_control` | `app_control.exception` |
| `/api/v1/app-control/requests/{rid}/deny` | POST | `app_control` | `app_control.exception` |
| `/api/v1/ports` | GET | `ports` | `device.view` |
| `/api/v1/ports/groups` | GET | `ports` | `device.view` |
| `/api/v1/ports/devices` | GET | `ports` | `device.view` |
| `/api/v1/ports/review` | POST | `ports` | `policy.edit` |
| `/api/v1/ports/suggestions` | GET | `ports` | `device.view` |
| `/api/v1/devices/{id}/ports` | GET | `ports` | `device.view` |
| `/api/v1/usb/events` | GET | `usb_control` | `usb.view` (GET) |
| `/api/v1/usb/models` | GET | `usb_control` | `usb.view` (GET) |
| `/api/v1/usb/requests` | GET | `usb_control` | `usb.view` (GET) |
| `/api/v1/usb/requests/{rid}/approve` | POST | `usb_control` | `usb.manage` |
| `/api/v1/usb/requests/{rid}/deny` | POST | `usb_control` | `usb.manage` |
| `/api/v1/devices/{id}/usb/allow` | POST | `usb_control` | `usb.manage` |
| `/api/v1/devices/{id}/usb/suspend` | POST | `usb_control` | `usb.manage` |
| `/api/v1/devices/{id}/app-control` | GET | `app_control` | `app_control.view` (GET) |
| `/api/v1/devices/{id}/app-control/training` | POST/DELETE | `app_control` | `app_control.train` |
| `/api/v1/devices/{id}/app-control/suspend` | POST | `app_control` | `app_control.train` |
| `/api/v1/credential-requests` | GET | `vault` | `secret.view_admin_password` |
| `/api/v1/credential-requests/{rid}/approve` | POST | `vault` | `secret.view_admin_password` |
| `/api/v1/credential-requests/{rid}/deny` | POST | `vault` | `secret.view_admin_password` |
| `/api/v1/me/step-up` | POST | `accounts` | `session` |
| `/api/v1/web-apps` | GET/POST | `web_apps` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/sso/status` | GET | `sso` | `sso.apps.view` |
| `/api/v1/sso/templates` | GET | `sso` | `sso.apps.view` |
| `/api/v1/sso/apps` | GET/POST | `sso` | `sso.apps.view` (GET), `sso.apps.manage` (others) |
| `/api/v1/sso/apps/{id}` | GET/PUT/DELETE | `sso` | `sso.apps.view` (GET), `sso.apps.manage` (others) |
| `/api/v1/sso/apps/{id}/secrets` | POST | `sso` | `sso.apps.manage` |
| `/api/v1/sso/apps/{id}/secrets/{secret}` | DELETE | `sso` | `sso.apps.manage` |
| `/api/v1/sso/apps/{id}/revoke-tokens` | POST | `sso` | `sso.apps.manage` |
| `/api/v1/sso/sessions` | GET | `sso` | `sso.apps.view` |
| `/api/v1/sso/sessions/{id}` | DELETE | `sso` | `sso.sessions.manage` |
| `/api/v1/end-users/{id}/sso/signout` | POST | `sso` | `sso.sessions.manage` |
| `/api/v1/sso/keys` | GET | `sso` | `key.view` |
| `/api/v1/sso/keys/{key}/next` | POST | `sso` | `key.manage` |
| `/api/v1/sso/keys/{key}/emergency` | POST | `sso` | `key.manage` |
| `/api/v1/sso/keys/{key}/activate` | POST | `sso` | `key.manage` |
| `/api/v1/sso/keys/{key}/retire` | POST | `sso` | `key.manage` |
| `/api/v1/web-apps/{id}` | GET/PATCH/DELETE | `web_apps` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/web-apps/{id}/icon` | POST | `web_apps` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/web-apps/{id}/icon/detect` | POST | `web_app_detect` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/web-apps/{id}/manifest` | GET | `web_apps` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/policies` | GET/POST | `policy` | `policy.view` (GET), `policy.edit` (others) |
| `/api/v1/policies/{id}` | GET/PATCH/DELETE | `policy` | `policy.view` (GET), `policy.edit` (others) |
| `/api/v1/policies/{id}/versions` | POST | `policy` | `policy.publish` |
| `/api/v1/policies/{id}/unpublished` | GET | `unpublished` | `policy.view` |
| `/api/v1/policies/{id}/draft` | GET/PUT/DELETE | `policy_drafts` | `policy.view` (GET), `policy.edit` (others) |
| `/api/v1/policies/{id}/draft/publish` | POST | `policy_drafts` | `policy.publish` |
| `/api/v1/policies/{id}/all-groups` | GET/PUT/DELETE | `all_groups` | `policy.view` (GET), `group.assign` (others) |
| `/api/v1/policies/{id}/setting-history` | GET | `effective` | `policy.view` |
| `/api/v1/policies/{id}/dependencies` | GET | `stacks` | `policy.view` |
| `/api/v1/policies/{id}/refresh-dependents` | POST | `stacks` | `policy.edit` |
| `/api/v1/policy-stacks/resolve` | POST | `stacks` | `policy.view` |
| `/api/v1/policies/{id}/versions/{version}` | GET | `policy` | `policy.view` (GET), `policy.edit` (others) |
| `/api/v1/device-groups/{id}/policies` | GET/PUT | `policy` | `group.view` (GET), `group.assign` (others) |
| `/api/v1/device-groups/{id}/effective-policy` | GET | `effective` | `group.view` |
| `/api/v1/key-setup` | GET | `key_setup` | `key.view` |
| `/api/v1/key-encryption` | GET | `kek_rewrap` | `key.view` |
| `/api/v1/upgrade` | GET | `upgrade` | `setting.view` |
| `/api/v1/upgrade/acknowledge` | POST | `upgrade` | `setting.edit` |
| `/api/v1/upgrade/company-admin` | GET/POST | `company_admin` | `policy.view` (GET), `policy.publish` (others) |
| `/api/v1/upgrade/company-admin/not-now` | POST | `company_admin` | `setting.edit` |
| `/api/v1/key-requests` | GET | `key_approval` | `key.view` |
| `/api/v1/key-requests/{id}/approve` | POST | `key_approval` | `key.manage` |
| `/api/v1/key-requests/{id}/deny` | POST | `key_approval` | `key.manage` |
| `/api/v1/keys` | GET/POST | `policy` | `key.view` (GET), `key.manage` (others) |
| `/api/v1/keys/unsigned` | GET | `resign` | `key.view` |
| `/api/v1/keys/{kid}/activate` | POST | `policy` | `key.manage` |
| `/api/v1/keys/{kid}/retire` | POST | `policy` | `key.manage` |
| `/api/v1/keys/{kid}/revoke` | POST | `policy` | `key.manage` |
| `/api/v1/key-manifests` | GET/POST | `policy` | `key.view` (GET), `key.manage` (others) |
| `/api/v1/key-manifests/draft` | GET | `policy` | `key.view` (GET), `key.manage` (others) |
| `/api/v1/key-manifests/trust-roots` | POST | `policy` | `key.manage` |
| `/api/v1/key-manifests/offline-keys` | POST | `releases` | `key.manage` |
| `/api/v1/key-manifests/publisher-keys` | POST | `releases` | `key.manage` |
| `/api/v1/agent-releases/signed` | GET/POST | `releases` | `app.view` (GET), `agent_release.upload` (others) |
| `/api/v1/content` | GET/POST | `apps` | `app.view` (GET), `content.upload` (others) |
| `/api/v1/content/images` | POST | `branding` | `policy.edit` |
| `/api/v1/content/images/{sha256}` | GET | `branding` | `policy.view` |
| `/api/v1/store-icons` | GET | `branding` | `policy.view` |
| `/api/v1/store-icons/{set}/{kind}` | GET | `branding` | `policy.view` |
| `/api/v1/store-icons/packs/{set}` | GET | `branding` | `policy.view` |
| `/api/v1/content/pass-through` | GET | `pass_through` | `app.view` |
| `/api/v1/content/{sha256}/store` | POST | `pass_through` | `content.upload` |
| `/api/v1/content/{sha256}/sign` | POST | `codesign` | `app.upload` |
| `/api/v1/apps` | GET | `apps` | `app.view` |
| `/api/v1/apps/add-to-policy` | POST | `app_bulk` | `policy.publish` |
| `/api/v1/apps/remove-from-policies` | POST | `app_bulk` | `policy.publish` |
| `/api/v1/apps/approval-rule` | POST | `app_bulk` | `app.feed.manage` |
| `/api/v1/apps/urgent` | POST | `app_bulk` | `policy.publish` |
| `/api/v1/app-feeds` | GET/POST | `app_updates` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-feeds/{id}` | PATCH | `app_updates` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-feeds/{id}/packages` | GET | `app_discovery` | `app.view` |
| `/api/v1/app-feeds/{id}/refresh` | POST | `app_discovery` | `app.feed.manage` |
| `/api/v1/feed-packages` | GET | `app_discovery` | `app.view` |
| `/api/v1/app-feeds/presets` | GET | `app_discovery` | `app.view` |
| `/api/v1/app-feeds/order` | PUT | `feed_order` | `app.feed.manage` |
| `/api/v1/app-updates/suggest` | GET | `app_discovery` | `app.view` |
| `/api/v1/app-updates/sources` | GET/POST | `app_updates` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-updates/sources/{id}` | GET/PATCH/DELETE | `app_updates` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-updates/sources/{id}/releases` | POST | `app_discovery` | `app.view` |
| `/api/v1/app-updates/sources/{id}/dependencies` | GET | `app_dependencies` | `app.view` |
| `/api/v1/app-updates/sources/{id}/dependencies/track` | POST | `app_dependencies` | `app.feed.manage` |
| `/api/v1/app-updates/sources/{id}/versions/{version}/approve` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/app-updates/sources/{id}/versions/{version}/packages` | POST | `app_dependencies` | `app.update.approve` |
| `/api/v1/app-updates/sources/{id}/versions/{version}/reject` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/app-updates/sources/{id}/rules/{group_id}` | PUT/DELETE | `app_updates` | `policy.publish` |
| `/api/v1/app-updates/sources/{id}/rollout` | POST | `app_updates` | `policy.publish` |
| `/api/v1/app-updates/sources/{id}/versions/{version}/urgent` | POST | `app_updates` | `policy.publish` |
| `/api/v1/app-updates/sources/{id}/versions/{version}/scans` | GET | `app_updates` | `app.view` |
| `/api/v1/app-updates/run` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/app-updates/outdated` | GET | `app_updates` | `app.view` |
| `/api/v1/app-updates/update` | POST | `app_updates` | `policy.publish` |
| `/api/v1/app-updates/sources/{id}/pause` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/app-updates/sources/{id}/resume` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/app-updates/sources/{id}/versions/{version}/rollback` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/app-updates/versions` | GET | `app_updates` | `app.view` |
| `/api/v1/app-updates/versions/rescan` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/update-approvals` | GET/POST | `update_approvals` | `app.view` (GET), `app.update.approve` (others) |
| `/api/v1/update-approvals/{id}` | DELETE | `update_approvals` | `app.update.approve` |
| `/api/v1/backups` | GET | `backups` | `setting.view` |
| `/api/v1/backups/run` | POST | `backups` | `setting.edit_security` |
| `/api/v1/cleanup` | GET | `cleanup` | `setting.view` |
| `/api/v1/cleanup/preview` | GET | `cleanup` | `setting.view` |
| `/api/v1/cleanup/run` | POST | `cleanup` | `setting.edit` |
| `/api/v1/ingest` | GET | `ingest` | `setting.view` |
| `/api/v1/ingest/{id}/retry` | POST | `ingest` | `setting.edit` |
| `/api/v1/storage` | GET | `storage` | `setting.view` |
| `/api/v1/storage/devices` | GET | `storage` | `device.view` |
| `/api/v1/storage/check` | POST | `storage` | `setting.edit` |
| `/api/v1/syslog` | GET | `syslog` | `setting.view` |
| `/api/v1/syslog/test` | POST | `syslog` | `setting.edit_security` |
| `/api/v1/syslog/resend` | POST | `syslog` | `setting.edit_security` |
| `/api/v1/firmware` | GET | `firmware` | `app.view` |
| `/api/v1/firmware/approve` | POST | `firmware` | `app.update.approve` |
| `/api/v1/firmware/files` | POST | `firmware` | `app.update.approve` |
| `/api/v1/firmware/{release_id}` | GET | `firmware` | `app.view` |
| `/api/v1/drivers` | GET | `drivers` | `app.view` |
| `/api/v1/drivers/lookups` | GET | `drivers` | `app.view` |
| `/api/v1/drivers/packages` | GET | `driver_packages` | `app.view` |
| `/api/v1/drivers/packages/approve` | POST | `driver_packages` | `app.update.approve` |
| `/api/v1/drivers/packages/links` | GET/POST | `driver_packages` | `app.view` (GET), `app.update.approve` (others) |
| `/api/v1/drivers/packages/links/{id}` | DELETE | `driver_packages` | `app.update.approve` |
| `/api/v1/drivers/manual` | POST | `drivers` | `app.update.approve` |
| `/api/v1/drivers/inspect` | POST | `drivers` | `app.update.approve` |
| `/api/v1/drivers/blocks` | GET/POST | `drivers` | `app.view` (GET), `app.update.approve` (others) |
| `/api/v1/drivers/blocks/{id}` | DELETE | `drivers` | `app.update.approve` |
| `/api/v1/drivers/{update_id}` | GET/DELETE | `drivers` | `app.view` (GET), `app.update.approve` (others) |
| `/api/v1/drivers/{update_id}/approve` | POST | `drivers` | `app.update.approve` |
| `/api/v1/os-updates` | GET | `os_updates` | `app.view` |
| `/api/v1/os-updates/import` | POST | `os_updates` | `app.update.approve` |
| `/api/v1/os-updates/catalogs` | GET | `os_updates` | `app.view` |
| `/api/v1/os-updates/catalog-sync` | GET/POST | `os_catalog` | `app.view` (GET), `app.update.approve` (others) |
| `/api/v1/os-updates/file-downloads` | GET/POST | `os_update_files` | `app.view` (GET), `app.update.approve` (others) |
| `/api/v1/os-updates/catalog-policies` | GET/POST | `catalog_policies` | `policy.view` (GET), `policy.publish` (others) |
| `/api/v1/os-updates/products` | GET | `os_updates` | `app.view` |
| `/api/v1/os-updates/files` | POST | `os_updates` | `app.update.approve` |
| `/api/v1/os-updates/{update_id}` | GET | `os_updates` | `app.view` |
| `/api/v1/approval-rules` | GET/POST | `update_approvals` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/approval-rules/{id}` | PUT/DELETE | `update_approvals` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-updates/versions/decide` | POST | `app_updates` | `app.update.approve` |
| `/api/v1/apps/android` | POST | `apps` | `app.upload` |
| `/api/v1/apps/desktop` | POST | `apps` | `app.upload` |
| `/api/v1/app-downloads` | GET/POST | `app_downloads` | `app.view` (GET); `app.upload` |
| `/api/v1/app-downloads/{id}` | GET | `app_downloads` | `app.view` |
| `/api/v1/app-downloads/{id}/cancel` | POST | `app_downloads` | `app.upload` |
| `/api/v1/app-downloads/{id}/add` | POST | `app_downloads` | `app.upload` |
| `/api/v1/apps/archive` | POST | `archive_apps` | `app.upload` |
| `/api/v1/apps/play` | GET/POST | `play` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/apps/{id}` | GET/PATCH | `apps` | `app.view` (GET), `app.upload` (others) |
| `/api/v1/apps/{id}/icon` | GET | `apps` | `app.view` |
| `/api/v1/package-jobs` | GET | `package_jobs` | `app.view` |
| `/api/v1/package-jobs/{package}` | GET | `package_jobs` | `app.view` |
| `/api/v1/package-jobs/{package}/run` | POST | `package_jobs` | `app.upload` |
| `/api/v1/apps/{id}/outcomes` | GET | `app_outcomes` | `device.view` |
| `/api/v1/apps/{id}/provenance` | GET | `provenance` | `device.view` |
| `/api/v1/apps/{id}/provenance/paths` | GET | `app_paths` | `device.view` |
| `/api/v1/apps/{id}/provenance/paths/{key}/devices` | GET | `app_paths` | `device.view` |
| `/api/v1/apps/{id}/usual-origin` | GET | `provenance` | `device.view` |
| `/api/v1/apps/{id}/files` | GET | `allowed_files` | `device.view` |
| `/api/v1/apps/{id}/elevation-programs` | GET | `app_elevation` | `device.view` |
| `/api/v1/devices/{id}/app-provenance` | GET | `provenance` | `device.view` |
| `/api/v1/apps/{id}/family` | PUT | `app_family` | `app.upload` |
| `/api/v1/app-updates/matches` | GET | `app_family` | `app.view` |
| `/api/v1/apps/{id}/add-to-policy` | POST | `apps` | `policy.publish` |
| `/api/v1/apps/{id}/waiting-policies/{policy_id}` | DELETE | `apps` | `policy.publish` |
| `/api/v1/apps/{id}/block` | POST/DELETE | `app_block` | `policy.publish` |
| `/api/v1/apps/{id}/force-install` | GET/POST | `app_force` | `app.view` (GET); `policy.publish` |
| `/api/v1/apps/{id}/force-install/end` | POST | `app_force` | `policy.publish` |
| `/api/v1/apps/{id}/approve` | POST/DELETE | `app_approve` | `policy.publish` |
| `/api/v1/games` | GET | `games` | `device.view` |
| `/api/v1/games/devices` | GET | `games` | `device.view` |
| `/api/v1/installed-apps` | GET | `apps` | `device.view` |
| `/api/v1/installed-apps/devices` | GET | `apps` | `device.view` |
| `/api/v1/installed-apps/icon` | GET | `app_icons` | `device.view` |
| `/api/v1/installed-apps/catalog` | POST | `apps` | `app.upload` |
| `/api/v1/compliance/import` | POST | `compliance` | `policy.edit` |
| `/api/v1/dashboard` | GET | `dashboard` | `device.view` |
| `/api/v1/commands/failed` | GET | `dashboard` | `device.view` |
| `/api/v1/compliance/summary` | GET | `compliance` | `device.view` |
| `/api/v1/compliance/trend` | GET | `compliance_trend` | `device.view` |
| `/api/v1/compliance/results` | GET | `compliance` | `device.view` |
| `/api/v1/compliance/history` | GET | `compliance` | `device.view` |
| `/api/v1/compliance/failing-rules` | GET | `compliance` | `device.view` |
| `/api/v1/compliance/failing-rules/devices` | GET | `compliance` | `device.view` |
| `/api/v1/compliance/baselines/import` | POST | `baselines` | `policy.edit` |
| `/api/v1/compliance/frameworks` | GET | `baselines` | `device.view` |
| `/api/v1/compliance/evidence` | POST | `evidence` | `device.view` |
| `/api/v1/compliance/actions` | GET | `compliance_actions` | `device.view` |
| `/api/v1/compliance/actions/run` | POST | `compliance_actions` | `device.command` |
| `/api/v1/device-groups/{id}/compliance-actions` | GET/PUT/DELETE | `compliance_actions` | `group.view` (GET), `group.edit` (others) |
| `/api/v1/devices/{id}/quarantine` | POST/DELETE | `compliance_actions` | `device.command` |
| `/api/v1/nac/lookup` | GET | `compliance_actions` | `device.view` |
| `/api/v1/nac/quarantined` | GET | `compliance_actions` | `device.view` |
| `/api/v1/compliance/frameworks/{framework}` | GET | `baselines` | `device.view` |
| `/api/v1/installed-apps/links` | GET/POST/DELETE | `app_discovery` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-updates/blocklist` | GET/POST | `app_discovery` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-updates/blocklist/{id}` | DELETE | `app_discovery` | `app.feed.manage` |
| `/api/v1/app-updates/sources/import` | POST | `app_discovery` | `app.feed.manage` |
| `/api/v1/app-updates/follow-approval` | POST | `app_updates` | `app.feed.manage` |
| `/api/v1/app-templates` | GET/POST | `app_templates, own_app_templates` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-templates/draft` | POST | `own_app_templates` | `app.feed.manage` |
| `/api/v1/app-templates/import` | POST | `own_app_templates` | `app.feed.manage` |
| `/api/v1/app-templates/{id}` | GET/PUT/DELETE | `app_templates, own_app_templates` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/app-templates/{id}/groups` | GET | `own_app_templates` | `group.view` |
| `/api/v1/app-templates/{id}/apply` | POST | `app_templates` | `app.feed.manage` |
| `/api/v1/device-groups/{id}/app-templates` | GET | `app_templates` | `group.view` |
| `/api/v1/app-updates/sources/{id}/add-to-policy` | POST | `app_discovery` | `policy.publish` |
| `/api/v1/installed-apps/matches` | POST | `installed_match` | `app.view` |
| `/api/v1/installed-apps/remove` | POST | `app_removal` | `policy.publish` |
| `/api/v1/removal-tools` | GET | `removal_tools` | `app.view` |
| `/api/v1/removal-tools/{tool}` | PUT | `removal_tools` | `app.feed.manage` |
| `/api/v1/installed-apps/lookups` | POST | `app_discovery` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/installed-apps/lookups/{id}` | GET/DELETE | `app_discovery` | `app.view` (GET), `app.feed.manage` (others) |
| `/api/v1/services` | GET | `services` | `device.view` |
| `/api/v1/services/{name}/devices` | GET | `services` | `device.view` |
| `/api/v1/service-catalog` | GET | `services` | `policy.view` |
| `/api/v1/security-tools` | GET | `security_tools` | `device.view` |
| `/api/v1/security-tools/devices` | GET | `security_tools` | `device.view` |
| `/api/v1/security-tools/gaps` | GET | `security_tools` | `device.view` |
| `/api/v1/deployments` | GET | `deployments` | `app.view` |
| `/api/v1/deployments/{kind}/{item}/promote` | POST | `deployments` | `app.update.approve` |
| `/api/v1/deployments/{kind}/{item}/rollout-now` | POST | `deployments` | `app.update.approve` |
| `/api/v1/agent-updates` | GET | `agent_updates` | `app.view` |
| `/api/v1/agent-updates/groups/{id}` | PUT | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-updates/now` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-updates/releases/{version}/halt` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-updates/releases/{version}/resume` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-updates/releases/{version}/promote` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-updates/releases/{version}/rollout-now` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-source/refresh` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-source/bundle` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/agent-source/packages/{sha256}/fetch` | POST | `agent_updates` | `agent_update.manage` |
| `/api/v1/server-update` | GET/POST | `agent_updates` | `setting.view` (GET), `server.update` (others) |
| `/api/v1/server-update/{id}/cancel` | POST | `agent_updates` | `server.update` |
| `/api/v1/server-update/plan` | GET | `agent_updates` | `server.update` |
| `/api/v1/server-update/{id}/report` | POST | `agent_updates` | `server.update` |
| `/api/v1/agent-releases` | GET | `apps` | `app.view` (GET), `agent_release.upload` (others) |
| `/api/v1/agent-releases/android` | POST | `apps` | `agent_release.upload` |
| `/api/v1/agent-releases/desktop` | POST | `apps` | `agent_release.upload` |
| `/api/v1/enrollment/android-qr` | POST | `apps` | `enrollment.create` |
| `/api/v1/enrollment/android-byod` | POST | `apps` | `enrollment.create` |
| `/api/v1/setting-types` | GET | `policy` | `setting.view` |
| `/api/v1/setting-types/support` | GET | `setting_support` | `device.view` |
| `/api/v1/certificates/inspect` | POST | `cert_names` | `policy.view` |
| `/api/v1/readiness` | POST | `readiness` | `policy.view` |
| `/api/v1/policy-templates` | GET | `policy` | `setting.view` |
| `/api/v1/policy-templates/{id}` | GET | `policy` | `setting.view` |
| `/api/v1/policy-templates/{id}/dependencies` | GET | `stacks` | `policy.view` |
| `/api/v1/policy-templates/{id}/refresh-dependents` | POST | `stacks` | `policy.edit` |
| `/api/v1/boot/image-presets` | GET | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/downloads` | GET/POST | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/folder` | GET/POST | `boot_folder` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/images` | GET/POST | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/images/{id}` | DELETE/PATCH | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/profiles` | GET/POST | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/managed-admin` | GET | `boot` | `boot.view` |
| `/api/v1/boot/profiles/{id}` | PUT/DELETE | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/hosts` | GET/POST | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/hosts/assign` | POST | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/hosts/import` | POST | `boot_import` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/hosts/{id}` | PUT/DELETE | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/pairings` | GET | `boot` | `boot.view` |
| `/api/v1/boot/pairings/{id}/approve` | POST | `boot` | `boot.approve` |
| `/api/v1/boot/pairings/{id}/reject` | POST | `boot` | `boot.approve` |
| `/api/v1/boot/codes` | GET/POST | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/codes/{id}` | DELETE | `boot` | `boot.view` (GET), `boot.manage` (others) |
| `/api/v1/boot/sessions` | GET | `boot` | `boot.view` |
| `/api/v1/boot/sessions/{id}` | GET | `boot` | `boot.view` |
| `/api/v1/boot/sessions/{id}/cancel` | POST | `boot` | `boot.approve` |
| `/api/v1/devices/{id}/reinstall` | GET/POST/DELETE | `boot` | `boot.view` (GET); `boot.approve` |
| `/api/v1/admx` | GET | `admx` | `policy.view` (GET), `policy.edit` (others) |
| `/api/v1/admx/{file}` | PUT/DELETE | `admx` | `policy.view` (GET), `policy.edit` (others) |
| `/api/v1/admx/policies` | GET | `admx` | `policy.view` |
| `/api/v1/admx/policies/{id}` | GET | `admx` | `policy.view` |
| `/api/v1/admx/categories` | GET | `admx` | `policy.view` |
| `/api/v1/admx/resolve` | POST | `admx` | `policy.view` |
| `/api/v1/settings` | GET/PATCH | `settings` | `setting.view` (GET), `setting.edit` (others) |
| `/api/v1/settings/history` | GET | `settings` | `setting.view` |
| `/api/v1/setup` | GET | `setup` | `setting.view` |
| `/api/v1/settings/export` | GET | `settings` | `setting.edit` |
| `/api/v1/settings/import` | POST | `settings` | `setting.edit` |
| `/api/v1/settings/requests` | GET | `settings` | `setting.view` |
| `/api/v1/settings/groups/{id}` | GET/PATCH | `agent_settings` | `setting.view` (GET), `setting.edit` (others) |
| `/api/v1/settings/devices/{id}` | GET | `agent_settings` | `setting.view` |
| `/api/v1/settings/requests/{id}/approve` | POST | `settings` | `setting.edit_security` |
| `/api/v1/settings/requests/{id}/deny` | POST | `settings` | `setting.edit_security` |
| `/api/v1/me` | GET | `tokens` | `session` |
| `/api/v1/me/roles` | GET | `roles` | `session` |
| `/api/v1/me/preferences` | PUT | `tokens` | `session` |
| `/api/v1/audit` | GET | `tokens` | `audit.view` |
| `/api/v1/api-tokens` | GET/POST | `tokens` | `token.manage` |
| `/api/v1/api-tokens/{id}` | DELETE | `tokens` | `token.manage` |
| `/api/v1/roles` | GET/POST | `roles` | `role.manage` |
| `/api/v1/roles/{key}` | GET/PATCH/DELETE | `roles` | `role.manage` |
| `/api/v1/roles/{key}/history` | GET | `roles` | `role.manage` |
| `/api/v1/permissions` | GET | `roles` | `role.manage` |
| `/api/v1/role-requests` | GET | `role_approval` | `role.manage` |
| `/api/v1/role-requests/{id}/approve` | POST | `role_approval` | `role.manage` |
| `/api/v1/role-requests/{id}/deny` | POST | `role_approval` | `role.manage` |
| `/api/v1/oidc` | GET/PUT | `oidc` | `token.manage` |
| `/api/v1/oidc/client-keys` | GET | `oidc_client_key` | `token.manage` |
| `/api/v1/oidc/client-keys/next` | POST | `oidc_client_key` | `token.manage` |
| `/api/v1/oidc/client-keys/{kid}/test` | POST | `oidc_client_key` | `token.manage` |
| `/api/v1/oidc/client-keys/{kid}/activate` | POST | `oidc_client_key` | `token.manage` |
| `/api/v1/oidc/client-keys/{kid}/retire` | POST | `oidc_client_key` | `token.manage` |
| `/api/v1/saml` | GET/PUT | `saml` | `token.manage` |
| `/api/v1/saml/refresh` | POST | `saml` | `token.manage` |
| `/api/v1/saml/sp-keys` | GET | `saml` | `token.manage` |
| `/api/v1/saml/sp-keys/next` | POST | `saml` | `token.manage` |
| `/api/v1/saml/sp-keys/{kid}/activate` | POST | `saml` | `token.manage` |
| `/api/v1/saml/sp-keys/{kid}/retire` | POST | `saml` | `token.manage` |
| `/api/v1/users` | GET/POST | `accounts` | `token.manage` |
| `/api/v1/users/import` | POST | `accounts` | `token.manage` |
| `/api/v1/users/{id}` | PATCH/DELETE | `accounts` | `token.manage` |
| `/api/v1/users/{id}/reset` | POST | `accounts` | `token.manage` |
| `/api/v1/users/{id}/impersonate` | POST | `impersonate` | `user.impersonate` |
| `/api/v1/impersonation/accounts` | GET | `impersonate` | `user.impersonate` |
| `/api/v1/me/impersonation` | DELETE | `impersonate` | `session` |
| `/api/v1/me/command-line` | GET | `cli_signin` | `session` |
| `/api/v1/me/command-line/requests/{code}` | GET/POST | `cli_signin` | `session` |
| `/api/v1/me/command-line/sessions/{id}` | DELETE | `cli_signin` | `session` |
| `/api/v1/break-glass` | GET/POST/DELETE | `break_glass` | `user.break_glass` |
| `/api/v1/break-glass/password` | POST | `break_glass` | `user.break_glass` |
| `/api/v1/break-glass/uses/{id}/confirm` | POST | `break_glass` | `user.break_glass` |
| `/api/v1/me/factors` | GET/POST | `accounts` | `session` |
| `/api/v1/me/factors/{id}` | DELETE | `accounts` | `session` |
| `/api/v1/me/factors/{id}/confirm` | POST | `accounts` | `session` |
| `/api/v1/pki` | GET | `pki` | `key.view` |
| `/api/v1/pki/health` | GET | `pki` | `key.view` |
| `/api/v1/code-signing` | GET | `codesign` | `key.view` |
| `/api/v1/code-signing/renew` | POST | `codesign` | `key.manage` |
| `/api/v1/code-signing/files` | GET | `codesign_sides` | `key.view` |
| `/api/v1/code-signing/sign-again` | POST | `codesign_sides` | `key.manage` |
| `/api/v1/code-signing/stop-trusting` | POST | `codesign_sides` | `key.manage` |
| `/api/v1/code-signing/trust-again` | POST | `codesign_sides` | `key.manage` |
| `/api/v1/pki/roots` | POST | `pki` | `key.manage` |
| `/api/v1/pki/roots/{id}/activate` | POST | `pki` | `key.manage` |
| `/api/v1/pki/roots/{id}/retire` | POST | `pki` | `key.manage` |
| `/api/v1/pki/intermediates` | POST | `pki` | `key.manage` |
| `/api/v1/pki/intermediates/{id}/withdraw` | POST | `pki` | `key.manage` |
| `/api/v1/pki/intermediates/{id}/block` | POST | `codesign_block` | `key.manage` |
| `/api/v1/pki/intermediates/{id}/unblock` | POST | `codesign_block` | `key.manage` |
| `/api/v1/pki/intermediates/{id}/certificate` | POST | `pki` | `key.manage` |
| `/api/v1/blocked-addresses` | GET | `bans` | `setting.view` |
| `/api/v1/blocked-addresses/{address}` | DELETE | `bans` | `setting.edit` |
| `/s/{code}` | GET | `signin_page` | public |
| `/s/{code}/login` | GET | `signin_page` | public |
| `/s/{code}/decision` | POST | `signin_page` | public |
<!-- routes:end -->
