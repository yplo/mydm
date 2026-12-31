# mdm-core: shared types and the wire contract

Everything the server and the agents must agree on, with no server-only dependency so the Windows and Linux agent and the desktop apps can share it: the `/device/v1` wire types (`api`), the local socket `agent_local@1` (`local`), canonical JSON (RFC 8785), the signed envelope `envelope@1`, key manifests and `TrustStore`, policy versions and the deterministic merge, commands, offline unlock codes, version negotiation and fallback, the compliance engine, app control, the credential vault seal, install scripts and agent releases.

Wire structs never use `deny_unknown_fields`, and wire enums have an `Unknown` catch-all, so newer peers keep working (`AGENTS.md` rule 1). Any change to a signed format, the merge or unlock codes regenerates `schema/test-vectors`, which the Java agent (`android/core`) checks too.

<!-- toc:begin -->
**Contents**

- [Use and test](#use-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Use and test

Used by: every service, `mdm-agent`, `mdm-ui-core`, `mdm-tray`, `mdm-credprov`, `pam-mydm`, `mdm-keytool`.

```sh
cd server
cargo test -p mdm-core
MDM_WRITE_VECTORS=1 cargo test -p mdm-core --test vectors   # regenerate schema/test-vectors
```

## See also

[`docs/contracts/v1.md`](../../../docs/contracts/v1.md); `scripts/install.sh` and `scripts/install.ps1` here are the served bootstrap scripts.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `admin_access.rs` | Temporary admin rights: users of a Windows or Linux device ask for local administrator rights for a limited time, an admin approves (or the policy approves chosen accounts at once), the agent adds the account to the local Administrators … |
| `android_privacy.rs` | Android management modes and the privacy of personal phones (docs/design/android-management-modes.md, "Build spec: work profiles"; contract §31). |
| `api.rs` | Wire contract for `/device/v1` (enrollment, check-in, inventory). |
| `apk_pkg.rs` | Alpine packages as apk-tools reads them (docs/design/app-dependencies.md "Alpine"): the order of versions, one dependency (`so:libz.so.1`, `name>=1.2`, `name~1.2`), and the list of what is installed (`/lib/apk/db/installed`). |
| `app_choices.rs` | What a policy does with an app's older version, newer version and uninstalled copy (docs/design/app-version-choices.md): the values, which mode and setting type has which choice, and the default of each. |
| `app_control.rs` | Application allow and block lists (PLAN.md, "Application allow and block lists (app control)"). |
| `app_elevation.rs` | `windows.app_elevation@1` (docs/design/app-elevation.md, contract §87): chosen programs of an app that MyDM installed start with administrator rights for a standard user, without Windows' prompt. |
| `app_icon.rs` | Icons of installed apps (docs/contracts/v1.md, "Icons of installed apps"): the limits the agents and the server share. |
| `arch.rs` | Which processor architectures an app package runs on (PLAN.md, "App catalog": packages for another CPU). |
| `archive_app.rs` | `windows.archive_app@1` (docs/design/archive-apps-and-script-packages.md): apps that come as a zip file or a single program. |
| `backoff.rs` | Shared backoff for every agent (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Everything is queued"; docs/contracts/v1.md §37). |
| `canonical.rs` | RFC 8785 JSON Canonicalization Scheme (docs/contracts/v1.md §2). |
| `company_admin.rs` | The local administrator named after the company, and sign-in with a MyDM username, in each platform's default policy (docs/design/company-admin-and-default-sign-in.md). |
| `compliance/applies.rs` | Where a compliance profile applies (owner, 31 Dec 2026: "improve compliance checks so that it only checks if applicable"; docs/design/compliance-applicability.md, contract §89). |
| `compliance/eval.rs` | Evaluation of a profile against one device, and the remediation plan for enforce mode (PLAN.md, Compliance configuration: "Two modes per assignment"). |
| `compliance/mod.rs` | Compliance engine core: the rule model, tailoring, exceptions, evaluation against a device and the remediation plan for enforce mode (PLAN.md, Compliance configuration; README phase 6). |
| `compliance/scap.rs` | XCCDF/OVAL import (stub): converts the rules of an XCCDF benchmark whose OVAL checks map one-to-one onto MDM check types, and flags everything else for manual review (PLAN.md, Compliance configuration: "Imported XCCDF/OVAL content is … |
| `compliance/setting.rs` | The setting `desktop.compliance_profile@1` and the results upload (docs/contracts/v1.md §20; PLAN.md, Compliance configuration). |
| `contact_loss.rs` | A long time without contact with the server (`mdm.contact_loss@1`, contract §57; docs/design/expired-certificates-and-reconnecting.md "Build spec: what a device does after a long time without contact"). |
| `container_update.rs` | `linux.container_update@1` (docs/design/helm-and-container-updates.md, "Containers"): moves one container somebody made with Docker or Podman to the approved image and keeps everything else about it. |
| `containers.rs` | Container engines and Kubernetes inventory (docs/design/device-inventory-and-change-history.md "Container engines"): the engines on a Windows or Linux device (Docker, Podman, containerd, CRI-O, LXC, LXD, Incus, systemd-nspawn, Apptainer), … |
| `device_address.rs` | A device address without a DNS record of its own (docs/design/device-api-behind-a-reverse-proxy.md, "One DNS name"). |
| `device_name.rs` | Renaming a device (docs/design/device-names.md, docs/contracts/v1.md §65): the name shown in MyDM, and the rules for a computer's own host name. |
| `device_setup.rs` | Automatic setup of what a setting needs on the device (`mdm.device_setup@1`; docs/contracts/v1.md §48, docs/design/dependency-checks-and-automatic-setup.md "Build spec, step 2"). |
| `device_sso.rs` | Silent single sign-on on managed devices (contract §41; docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices (device-bound)" and "The OS sign-in starts the SSO session"): the setting `desktop.device_sso@1`, the … |
| `directory_signin.rs` | Linux sign-in with directory accounts (contract §39; docs/design/identity-sso-and-sign-in-security.md, "Linux sign-in"): the setting `linux.directory_signin@1`, its checks, and the configuration files the agent writes for each provider … |
| `disk_encryption.rs` | Disk encryption and pre-boot authentication (docs/contracts/v1.md §22; PLAN.md, "Disk encryption status and key escrow"). |
| `downloads.rs` | Roaming, metered networks and the user's pause (docs/contracts/v1.md §45; docs/design/roaming-metered-networks-and-user-pause.md): the inventory section `downloads` and the report events of a pause. |
| `driver_store.rs` | Driver packages Windows keeps and no longer needs (`windows.driver_cleanup@1`, docs/design/driver-cleanup.md, docs/contracts/v1.md §76): what the agent finds in the driver store, the rules that decide which packages may go, the inventory … |
| `drivers.rs` | Driver updates (PLAN.md, "Driver updates from Windows Update"; for Linux and FreeBSD docs/design/driver-updates-on-every-platform.md): the hardware a device has, which drivers it uses, and the rules the agent and the server share to decide … |
| `envelope.rs` | Signed envelope `envelope@1` and key manifest `key_manifest@1` (docs/contracts/v1.md §3–4; PLAN.md, "Key inventory and rotation"). |
| `erase.rs` | Erasing Windows and Linux devices: `wipe` on a computer (docs/contracts/v1.md §53, docs/design/erase-windows-and-linux-devices.md). |
| `evidence.rs` | Signed compliance evidence reports for auditors (`compliance_evidence@1`, contract §30; docs/design/compliance-configuration.md, "Signed evidence reports"). |
| `fido/client.rs` | Registering a security key and signing in with one, over whatever keys are plugged in: CTAP2 where the key speaks it, U2F otherwise (contract §35.9). |
| `fido/ctap2.rs` | CTAP2 commands (FIDO CTAP 2.1 §6): getInfo, makeCredential, getAssertion and the clientPIN steps that turn the person's key PIN into a token (PIN/UV auth protocols 1 and 2, §6.5). |
| `fido/hid.rs` | CTAPHID (FIDO CTAP 2.1 §11.2): messages to a security key in 64-byte HID reports, on a channel the key allocates. |
| `fido/mod.rs` | FIDO2 and U2F security keys as a second factor at the OS sign-in (contract §35.9, docs/design/identity-sso-and-sign-in-security.md "Second factors at the OS sign-in"). |
| `fido/soft.rs` | A software security key for tests (feature `soft-fido`): the key side of CTAPHID, CTAP2 (getInfo, makeCredential, getAssertion, clientPIN with PIN protocols 1 and 2) and U2F, held in memory. |
| `fido/u2f.rs` | U2F (CTAP1) for keys without CTAP2: register and authenticate APDUs over CTAPHID_MSG. |
| `firmware.rs` | What a PC's firmware (SMBIOS) says about the machine: which texts are placeholders its maker left in, which serial number identifies it, and the name people know it by. |
| `fwupd.rs` | Firmware updates on Linux through fwupd (docs/design/linux-firmware-updates-fwupd.md): the inventory section `firmware`, how fwupd writes and compares versions, and the one rule by which agent and server decide whether an approved firmware … |
| `games.rs` | Inventory section `games` (docs/design/games-inventory.md): games installed through launchers and stores, which the app list often doesn't have. |
| `hardware.rs` | Hardware components from the `hardware` inventory section (PLAN.md, "Device inventory and change history": component tracking; `docs/contracts/v1.md` §44.1). |
| `helm_release.rs` | `linux.helm_release@1` (docs/design/helm-and-container-updates.md, "Helm apps"): upgrades a Helm app somebody installed on a device's cluster to the approved chart and keeps the settings they gave it. |
| `icon_pack.rs` | Icon packages (`.mdmicons`; owner, 5 Dec 2026: icons are bundled into one file per set before distribution). |
| `image_ref.rs` | Container image names written out in full (docs/design/helm-and-container-updates.md, "One app, every form"): `nginx`, `docker.io/nginx` and `index.docker.io/library/nginx:latest` are the same image, `mirror.example/nginx` is another one. |
| `install.rs` | One-line enrollment for Windows and Linux (PLAN.md, "One-line enrollment scripts for Windows and Linux"). |
| `install_plan.rs` | Install plans and short-lived approvals (`plan_approval@1`, docs/contracts/v1.md §38; docs/design/policy-drafts-and-install-plans.md, "B. |
| `install_prompts.rs` | `mdm.install_prompts@1`: asking the person before an app update closes an app or the device restarts, with **Later** a few times and a deadline (docs/contracts/v1.md §56; docs/design/progress-and-notifications-on-devices.md, "Build spec: … |
| `installed_name.rs` | Whether a name under Windows' Apps and features is an app a setting names by the start of its name (`display_name_match: prefix`), for the agent and the server. |
| `inventory.rs` | Inventory sections: validation, normalisation, hashing and diffing. |
| `k3s.rs` | k3s on Linux devices (docs/design/container-hosts-and-build-runners.md): the settings `linux.k3s@1` (the cluster) and `linux.k3s_app@1` (a Helm chart on it), their checks and the files the agent writes for them. |
| `keys.rs` | Signing-key roles, statuses and key ids (PLAN.md, "Key inventory and rotation"). |
| `lib.rs` | Shared types for the MDM server and agents: platforms, device states, secrets, inventory normalisation and diffing, and the device API contract. |
| `linux_pkg.rs` | Linux packages and the set an app brings along (`mdm.package_set`, docs/design/app-dependencies.md "Linux packages"): version order as dpkg, rpm and apk have it, the distribution release a set is for, and which members a device lacks. |
| `local.rs` | `agent_local@1`: what the desktop agent service tells the user's apps (tray, company portal, `mdm-agent status`) over its local socket (PLAN.md, "Optional settings view and app store", "How it works"; ARCHITECTURE.md, privilege split). |
| `location.rs` | Location and lost mode (docs/contracts/v1.md §42): the wire types of `POST /device/v1/locations`, their checks, the parameters of `start_lost_mode`, and which management modes may report. |
| `mapped_drives.rs` | `windows.mapped_drives@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74): network drives for everyone who signs in. |
| `msi.rs` | Settings for MSI packages that come from a feed (docs/design/app-lifecycle-and-internal-app-store.md). |
| `msix_app.rs` | `windows.msix_app@1` (docs/design/msix-apps.md, contract §75): apps that come as an MSIX or APPX package or bundle. |
| `netcheck.rs` | The network troubleshooter's rules (docs/design/network-troubleshooter.md), shared by the desktop agent and (as `core/NetCheck`) the Android agent: the setting `mdm.network_recovery@1`, the recovery ladder and which of MyDM's own settings … |
| `network_access.rs` | Company Wi-Fi on Android (docs/contracts/v1.md §54): what an enterprise network in `android.wifi@1` must hold, which devices need a network certificate, and the wire types of `/device/v1/network-certificate`. |
| `network_boot.rs` | Starting a computer from the network once (docs/contracts/v1.md, `network_boot_once`): for an approved reinstall the agent sets UEFI's `BootNext`, which the firmware forgets after that one start, so the normal boot order never changes. |
| `otp.rs` | One-time passwords: HOTP (RFC 4226) and TOTP (RFC 6238, SHA-1, 6 digits, 30 s steps), plus the base32 that authenticator apps use. |
| `pairing.rs` | Pairing codes of waiting devices (docs/design/waiting-devices-and-pairing-codes.md): the short, typed form of a one-use enrollment token. |
| `password_reset.rs` | Remote password reset for local accounts (docs/design/remote-unlock-and-password-reset.md; docs/contracts/v1.md §40): the inventory section `local_accounts` with the device's seal key, the parameters of `reset_password`, who may be reset, … |
| `picture.rs` | Square account pictures from decoded pixels (docs/design/user-settings-sync.md, "Pictures"): the centre square of an RGBA picture scaled to one size by averaging the source pixels each target pixel covers. |
| `platform.rs` | Device platforms (`windows`, `linux`, `android`, `freebsd`) and device statuses as they appear on the wire and in the database, with string parsing for both. |
| `policy.rs` | Policy versions, group manifests, the deterministic merge and commands (docs/contracts/v1.md §5–6; PLAN.md, "Policy model"). |
| `policy_stack.rs` | Stacked policies: layers and exceptions resolved into one list of settings before the server signs a policy version (docs/design/policy-stacking.md). |
| `ports.rs` | Listening ports (docs/design/listening-ports.md): the inventory section `listening_ports`, the setting `desktop.port_exceptions@1`, and what devices report about incoming connections while they train or close ports. |
| `pq.rs` | ML-DSA-65 (FIPS 204, NIST security level 3), the post-quantum half of MyDM's dual signatures (docs/contracts/v1.md §29). |
| `provenance.rs` | Where an installed app came from, what is usual for it, and when a difference is an alert (docs/design/app-provenance-tracing.md). |
| `quiet.rs` | Quiet reporting (PLAN.md, "Quiet reporting: special handling for noisy apps"): programs that change all the time in harmless ways (developer builds, self-updating per-user apps, helpers an installer unpacks, package-manager tools) are … |
| `ransomware.rs` | Ransomware protection (docs/design/ransomware-protection.md; contract §47; security path): the rules that tell a program destroying people's files from one that only writes a lot, the setting `desktop.ransomware_protection@1`, which … |
| `readiness.rs` | Declared requirements of setting types and the readiness of a device for them (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step 1"). |
| `regpol.rs` | The `Registry.pol` file format (Microsoft, "Registry Policy File Format"): the signature `PReg`, version 1 (little-endian u32), then entries `[key;value;type;size;data]` where the brackets, semicolons, key and value name are UTF-16LE … |
| `release.rs` | `agent_release@1`: a desktop agent release signed offline with the tenant's release key (`mdm-keytool release-sign`), never by the server (PLAN.md, "Key inventory and rotation": release keys; README phase 5, "signed self-update with … |
| `removal.rs` | Removal requests (docs/design/removal-requests.md): a person asks on the device to take it out of management. |
| `removal_tools.rs` | Removal tools of antivirus makers, for products that can't be removed silently (docs/design/remove-installed-apps.md, part 3). |
| `runtimes.rs` | Shared runtimes (`desktop.runtime@1`, docs/design/runtime-templates.md): the Visual C++ redistributable, .NET, ASP.NET Core and .NET Framework. |
| `scripts.rs` | Remote commands and scripts (docs/design/remote-commands-and-scripts.md): the wire types of the `run_script` command, the `mdm.script@1` setting and the run results, their limits and checks, trigger evaluation (schedules and missed slots), … |
| `secrets.rs` | High-entropy bearer secrets (enrollment tokens, interim device credentials). |
| `security_tools.rs` | Security tools inventory (PLAN.md, Device inventory and change history: "Security tools"): the anti-malware, EDR, SIEM/log agents, vulnerability scanners and NAC clients a device runs, whether each is running, and how fresh its signatures … |
| `serial_console.rs` | `desktop.serial_console@1`: boot menu, kernel messages and a sign-in prompt on a serial port, for consoles such as Proxmox VE's `qm terminal` (docs/contracts/v1.md §49.5, docs/design/virtual-machine-guests.md). |
| `server_access.rs` | `mdm.server_access@1`: keeping devices able to reach MyDM (docs/design/server-access-policy.md). |
| `server_trust.rs` | The signed list of root CAs a device trusts its server by (`server_trust@1`, docs/contracts/v1.md §50; docs/design/root-ca-rotation.md). |
| `services.rs` | Windows service hardening (PLAN.md, Windows service hardening; docs/contracts/v1.md §26): the setting `windows.service@1` (one setting per service, id = the service's short name in lower case), the agent's own protection setting … |
| `shortcuts.rs` | `windows.shortcuts@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74): shortcuts on every person's desktop and in the Start menu. |
| `signed_time.rs` | Signed server time and wrong device clocks (`timestamp@1`, docs/contracts/v1.md §33; docs/design/expired-certificates-and-reconnecting.md, "Wrong device clocks"). |
| `signin.rs` | Codes and loopback addresses of the sign-in broker (contract §34; docs/design/identity-sso-and-sign-in-security.md, "One web sign-in for every device flow"), shared by the server, which makes and reads the codes, and the agents, which show … |
| `signin_factor.rs` | Second factors at the OS sign-in (contract §35; docs/design/identity-sso-and-sign-in-security.md, "Second factors at the OS sign-in", "Registering and removing factors", "Lost factors and recovery"): the setting `desktop.signin_factor@1`, … |
| `storage.rs` | Storage budget, shared by the server and the agents (docs/design/storage-limits-and-logging-controls.md, "Storage budget" and "What goes first"). |
| `store.rs` | The full-screen app store on devices (PLAN.md, "App lifecycle and internal app store": company app store; "Optional settings view and app store (Windows and Linux)"). |
| `store_failure.rs` | Why an app didn't install, in words the App Store can translate. |
| `store_icons.rs` | The App Store's category icons (owner, 5 Dec 2026: premade icons for categories, bundled with the store, in several sets to choose from in the console). |
| `systemd_units.rs` | Linux systemd units (docs/design/linux-systemd-units.md; docs/contracts/v1.md §52): the setting `linux.systemd_unit@1` (one setting per unit, id = the unit's full name), the inventory section `systemd_units` and the catalogue … |
| `uninstall.rs` | Uninstalling Windows programs (docs/design/remove-installed-apps.md): how names match, which switches an admin may give an uninstaller, and how an uninstall command is taken apart. |
| `unlock.rs` | Offline unlock codes `unlock@1` (docs/contracts/v1.md §10; PLAN.md, "Android kiosk mode and QR provisioning" → offline unlock). |
| `update_schedule.rs` | `mdm.update_schedule@1`: business hours, maintenance windows, activity holds and the deferral limits that decide whether an update or a restart may happen now (docs/design/business-hours-and-activity-aware-updates.md). |
| `updates.rs` | Agent and server updates (PLAN.md, "Agent and server updates from the console"). |
| `usb_control.rs` | USB control on Windows and Linux (docs/design/usb-device-control.md, "Build spec: USB control on Windows and Linux"; contract §59). |
| `user_signin.rs` | User sign-in on enrolled devices (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"; docs/contracts/v1.md §22, proposed). |
| `user_sync/app_def.rs` | App definitions `user_sync_app@1` and their guard rails (docs/design/user-settings-sync.md, "Adding apps: definitions uploaded by admins"; JSON Schema `schema/user-sync/app.schema.json`). |
| `user_sync/crypto.rs` | `user_sync@1` encryption: the vault header, its key slots and sealed items (docs/design/user-settings-sync.md, "Cryptography"; docs/contracts/v1.md §36). |
| `user_sync/merge.rs` | Three-way merge of synced items on the device (docs/design/user-settings-sync.md, "Conflicts and merging"). |
| `user_sync/mod.rs` | User settings sync, end-to-end encrypted (docs/design/user-settings-sync.md; contract docs/contracts/v1.md §36): the vault format and its encryption ([`crypto`]), the item a provider syncs ([`ItemPlain`]), the three-way merge ([`merge`]) … |
| `user_sync/wire.rs` | Wire types of `/device/v1/user-sync/*` (docs/contracts/v1.md §36.4; docs/design/user-settings-sync.md, "Policy, server, API and RBAC"). |
| `vault.rs` | Credential vault: sealed escrow of device admin passwords and the rollback rules (PLAN.md, "Credential vault: rotating device admin accounts"; docs/contracts/v1.md §13). |
| `versions.rs` | API versions, discovery and fallback (PLAN.md, "Versioned APIs and backward compatibility"). |
| `virtualization.rs` | What a device runs on: a physical PC, a virtual machine or a container, and the guest tools its hypervisor wants (docs/contracts/v1.md §49, docs/design/virtual-machine-guests.md). |
| `web_apps.rs` | Web apps as installable apps (PLAN.md, "Web apps as installable apps"; docs/contracts/v1.md §28): the catalogue entry's fields and their checks, the icon set the server makes, and the W3C Web App Manifest written from an entry. |
<!-- modules:end -->
