# Design documents

One file per part of MyDM: what it does, how it works, its rules and decisions. These were the sections of `PLAN.md` until 4 Dec 2026; code comments that cite `PLAN.md, "<heading>"` refer to the heading of that name below. New code cites the design file (`docs/design/<file>.md`, "<heading>").


## Documents

| Design | Sections |
| --- | --- |
| [ChromeOS](chromeos.md) | Planned: managed Chromebooks through an optional Google connector (spec, 4 Dec 2026) |
| [User settings sync (end-to-end encrypted)](user-settings-sync.md) | Approved 5 Dec 2026, being built: developer credentials, browser data, KeePass, Credential Manager and Windows settings synced between a person's devices (5 Dec 2026) |
| [FreeBSD agent](freebsd-agent.md) | Planned: the Rust agent for FreeBSD (spec, 4 Dec 2026) |
| [Games in the inventory](games-inventory.md) | Approved by the owner (23 Dec 2026): games installed through launchers and stores, for finding and blocking them |
| [Identity, single sign-on and sign-in security](identity-sso-and-sign-in-security.md) | Proposal (5 Dec 2026): identity providers (OIDC, SAML; Entra ID as example) per surface and OS, MyDM as SSO provider, security keys, TOTP and HOTP at the OS sign-in registered from the tray; step 1 (Entra-ready console OIDC, `identity_providers`) built |
| [Rust-first server, fewer services](rust-first-server-fewer-services.md) | — |
| [A database login per service](database-roles-per-service.md) | — |
| [Plugin modules](plugin-modules.md) | — |
| [Dependency checks and automatic setup](dependency-checks-and-automatic-setup.md) | — |
| [Offline content](offline-content.md) | [Pass-through downloads (proxy instead of storing)](offline-content.md#pass-through-downloads-proxy-instead-of-storing) |
| [Driver cleanup on Windows](driver-cleanup.md) | Driver packages a PC no longer needs: what may go, how the agent removes it, why not on Linux (25 Dec 2026) |
| [Driver updates on every platform](driver-updates-on-every-platform.md) | Linux and FreeBSD hardware and driver packages, rules per platform (spec awaiting approval, 21 Dec 2026) |
| [Windows updates from the WSUS catalog](windows-updates-from-the-wsus-catalog.md) | [Distribution through the WSUS channel](windows-updates-from-the-wsus-catalog.md#distribution-through-the-wsus-channel) · [Driver updates from Windows Update (planned 1 Dec 2026; built on branch `feature/driver-updates`, 2 Dec 2026, Windows 11 lab VM 10/10)](windows-updates-from-the-wsus-catalog.md#driver-updates-from-windows-update-planned-1-dec-2026-built-on-branch-featuredriver-updates-2-dec-2026-windows-11-lab-vm-1010) |
| [Linux firmware updates (fwupd)](linux-firmware-updates-fwupd.md) | Planned (8 Dec 2026): firmware from the LVFS approved per group and installed with `fwupdmgr`; building approved by the owner 24 Dec 2026, built on `feature/linux-firmware` |
| [App lifecycle and internal app store](app-lifecycle-and-internal-app-store.md) | — |
| [What a policy does with an app's versions](app-version-choices.md) | Built on `feature/app-version-choices` (29 Dec 2026), asked for by the owner: four questions per app, the same on every platform |
| [Compliance profiles only where they apply](compliance-applicability.md) | Asked for by the owner 31 Dec 2026, built on `feature/compliance-applies` (contract §89): a profile names the Windows or app it is for; other devices aren't tested and aren't counted |
| [Install all updates in the App Store](store-update-all.md) | Asked for by the owner 31 Dec 2026, built on `feature/store-update-all` (contract §85): one button for every update the policy leaves to the person, optional apps left out |
| [Leave copies installed by hand alone](leave-manual-copies.md) | Built on `feature/leave-manual-copies` (25 Dec 2026), approved by the owner on 26 Dec 2026: a choice for apps in a policy, off by default |
| [Apps installed for everyone or for one person](install-scope-mismatch.md) | Built on `feature/scope-mismatch` (25 Dec 2026), approved, lab run left: tells whom a Windows app is installed for and removes people's own copies |
| [Apps from archives and script packages](archive-apps-and-script-packages.md) | Spec of 24 Dec 2026, awaiting the owner's approval: zip files and single programs from Chocolatey and winget unpacked by the agent, scripts only of the organization's own |
| [Restarts for App Store installs](restarts-for-app-store-installs.md) | Built on `feature/store-restart` (25 Dec 2026), lab runs open: installs that need a restart go on after it, optionally by themselves and before the sign-in |
| [Windows app packages (MSIX)](msix-apps.md) | Built 27 Dec 2026, approved by the owner, Windows 11 16/16: MSIX and APPX packages and bundles from winget or an upload, checked on the server and installed for everyone by Windows |
| [App dependencies](app-dependencies.md) | Spec of 12 Dec 2026, being built: what an app needs is tracked, approved and installed with it (Chocolatey, winget, apt, dnf) |
| [Remove installed apps](remove-installed-apps.md) | An installed app removed through a policy; Windows programs without a silent uninstaller with switches the admin confirms (approved 25 Dec 2026) |
| [Application templates (pre-approved app bundles)](application-templates-pre-approved-app-bundles.md) | — |
| [Runtime templates (Visual C++, .NET)](runtime-templates.md) | — |
| [Container hosts and build runners](container-hosts-and-build-runners.md) | Built on `feature/container-hosts` (13 Dec 2026): k3s, Helm charts, GitLab Runner, Docker and build tools |
| [Untrusted certificates](untrusted-certificates.md) | Approved 29 Dec 2026: Windows refuses what a CA revoked as compromised signed or issued; block and allow again, setting type `windows.untrusted_certificates@1` |
| [Application allow and block lists (app control)](application-allow-and-block-lists-app-control.md) | [Lists, modes and where they live](application-allow-and-block-lists-app-control.md#lists-modes-and-where-they-live) · [Entries: how an app is identified](application-allow-and-block-lists-app-control.md#entries-how-an-app-is-identified) · [Training mode: watch first, then suggest a list](application-allow-and-block-lists-app-control.md#training-mode-watch-first-then-suggest-a-list) · [Quiet reporting: special handling for noisy apps (developer builds and similar)](application-allow-and-block-lists-app-control.md#quiet-reporting-special-handling-for-noisy-apps-developer-builds-and-similar) · [Approving apps: automatic rules, and adding or linking an app to the list](application-allow-and-block-lists-app-control.md#approving-apps-automatic-rules-and-adding-or-linking-an-app-to-the-list) · [Enforcement per OS](application-allow-and-block-lists-app-control.md#enforcement-per-os) · [Notifications](application-allow-and-block-lists-app-control.md#notifications) · [Blocked items: what users see and how they ask for approval](application-allow-and-block-lists-app-control.md#blocked-items-what-users-see-and-how-they-ask-for-approval) · [Safety and recovery](application-allow-and-block-lists-app-control.md#safety-and-recovery) · [Server, API and RBAC](application-allow-and-block-lists-app-control.md#server-api-and-rbac) · [Older agents and older servers (rule 5)](application-allow-and-block-lists-app-control.md#older-agents-and-older-servers-rule-5) · [Build steps and exit tests](application-allow-and-block-lists-app-control.md#build-steps-and-exit-tests) · [Decisions (defaults; the owner can change any)](application-allow-and-block-lists-app-control.md#decisions-defaults-the-owner-can-change-any) |
| [App provenance tracing](app-provenance-tracing.md) | Install-origin trust in app control, the install trace and the chain in the console are built (7 Dec 2026); learnt traces in policy, usual provenance per app and alerts are not |
| [Listening ports](listening-ports.md) | Built on `feature/listening-ports` (27 Dec 2026): see open ports, learn which are used, close the rest per device group; security path, awaits the owner's review |
| [Ransomware protection](ransomware-protection.md) | Being built (12 Dec 2026) on `feature/ransomware-protection`: programs that destroy many files quickly are ended, blocked and reported; security path, awaits the owner's review |
| [Web apps as installable apps](web-apps-as-installable-apps.md) | — |
| [Waiting devices and pairing codes](waiting-devices-and-pairing-codes.md) | Built, approved by the owner (23 Dec 2026): prepared devices that any agent joins with a short one-time code; emulator and VMs in the demo |
| [Helm app and container updates](helm-and-container-updates.md) | Approved 20 Dec 2026: tracking, then Helm upgrades, then container updates |
| [Device inventory and change history](device-inventory-and-change-history.md) | — |
| [Third-party antivirus](third-party-antivirus.md) | — |
| [Replace device](replace-device.md) | — |
| [Erase Windows and Linux devices](erase-windows-and-linux-devices.md) | Approved 19 Dec 2026, being built: Reset this PC on Windows, reinstall on Linux (spec, 19 Dec 2026) |
| [Device names](device-names.md) | Built on `feature/rename-device` (24 Dec 2026): a name of the admin's own in MyDM, and changing the computer's host name |
| [Device naming rules](device-naming-rules.md) | Built on `feature/device-naming` (24 Dec 2026): templates such as user and model that name devices by themselves |
| [Unenrollment: user requests and remote unenroll](unenrollment-user-requests-and-remote-unenroll.md) | — |
| [Removal requests: a person asks to take a device out of management](removal-requests.md) | — |
| [Roaming, metered networks and user pause](roaming-metered-networks-and-user-pause.md) | — |
| [Policy model](policy-model.md) | [Compare and merge policies](policy-model.md#compare-and-merge-policies) |
| [Built-in default policy per platform](default-agent-policies.md) | Built 14 Dec 2026 on `feature/default-agent-policies`: a default group and agent policy per platform that devices enrolled without a group join |
| [Policies on every device group](policies-on-every-device-group.md) | Built 27 Dec 2026 on `feature/policy-all-groups`, approved by the owner: an admin's policy on every device group, future ones included, with exceptions |
| [Company administrator and MyDM sign-in by default](company-admin-and-default-sign-in.md) | Spec approved by the owner (15 Dec 2026), not built yet: a local administrator named after the company, with its password in the vault, and sign-in with a MyDM username in the default policies and network installs |
| [Several apps at once](several-apps-at-once.md) | Building approved 26 Dec 2026, on branch `feature/bulk-policy-apps`: add, remove, approval rule and urgent deployment for the ticked apps; Catalog and Updates as one page |
| [Policy drafts and install plans](policy-drafts-and-install-plans.md) | Approved 6 Dec 2026: unpublished drafts of a policy (built); signed short-lived approvals of a device's install plan (built on `feature/install-plans`, contract §38 awaiting review) |
| [Policy stacking and exceptions](policy-stacking.md) | Approved 21 Dec 2026: a policy built from layers (templates, other policies, its own settings) and exceptions that relax single values, resolved by the server before signing; the untrusted device template |
| [RSA 4096 code signing beside ECDSA](rsa-code-signing.md) | Approved for building, 29 Dec 2026: a second code-signing CA under the RSA root, which signature files get, and how Windows PCs stop trusting either side |
| [Keeping devices able to reach MyDM](server-access-policy.md) | Approved 21 Dec 2026: setting `mdm.server_access@1` and the built-in policy "MyDM connection" on every group (firewall holes, hosts entries, routes to MyDM) |
| [Network troubleshooter on the device](network-troubleshooter.md) | Approved 21 Dec 2026: the agent diagnoses why it cannot reach MyDM and relaxes MyDM's own settings step by step, for a limited time, until it can (`mdm.network_recovery@1`) |
| [Configurable settings](configurable-settings.md) | [Global server settings page (first build, 30 Nov 2026)](configurable-settings.md#global-server-settings-page-first-build-30-nov-2026) · [Device-side settings and group levels (approved and built 30 Nov 2026)](configurable-settings.md#device-side-settings-and-group-levels-approved-and-built-30-nov-2026) |
| [Storage limits and logging controls](storage-limits-and-logging-controls.md) | — |
| [Syslog and SIEM forwarding](syslog-and-siem-forwarding.md) (proposal) | — |
| [Compliance configuration](compliance-configuration.md) | — |
| [Platform implementation](platform-implementation.md) | — |
| [Windows 7, 8 and 8.1 agent](windows-7-8-and-8-1-agent.md) | Built on branch `feature/win7-agent`: own agent build, network installs |
| [Windows group policy without a domain](windows-group-policy-without-a-domain.md) | — |
| [Windows endpoint security platform (WESP)](windows-endpoint-security-platform.md) | Proposal and spike (22 Dec 2026): tamper protection through Windows' own security driver; not possible today, since Microsoft admits only antivirus vendors |
| [Windows service hardening](windows-service-hardening.md) | [What exists today](windows-service-hardening.md#what-exists-today) · [A. Setting type `windows.service@1`](windows-service-hardening.md#a-setting-type-windowsservice1) · [Inventory section `services` and the services catalogue](windows-service-hardening.md#inventory-section-services-and-the-services-catalogue) · [Baselines and templates](windows-service-hardening.md#baselines-and-templates) · [B. Hardening MyDM's own Windows service](windows-service-hardening.md#b-hardening-mydms-own-windows-service) · [Windows 7, 8 and 8.1](windows-service-hardening.md#windows-7-8-and-81) · [Compliance reporting](windows-service-hardening.md#compliance-reporting) · [Console, API and CLI](windows-service-hardening.md#console-api-and-cli) · [Build steps and exit tests](windows-service-hardening.md#build-steps-and-exit-tests) · [Decisions (approved by the owner on 3 Dec 2026 as recommended, in bold)](windows-service-hardening.md#decisions-approved-by-the-owner-on-3-dec-2026-as-recommended-in-bold) |
| [USB device control](usb-device-control.md) | — |
| [Location, lost mode and power-off protection](location-lost-mode-and-power-off-protection.md) | — |
| [Built-in certificate authority](built-in-certificate-authority.md) | — |
| [Device API behind a reverse proxy on 443](device-api-behind-a-reverse-proxy.md) | Devices through your own reverse proxy: certificates passed on, the proxy's own certificate (12 Dec 2026) |
| [Expired certificates and reconnecting](expired-certificates-and-reconnecting.md) | — |
| [Time synchronization (optional)](time-synchronization-optional.md) | — |
| [Certificates and WPA-Enterprise (802.1X / RADIUS)](certificates-and-wpa-enterprise-802-1x-radius.md) | — |
| [Android management modes](android-management-modes.md) | — |
| [Android work profiles: what is left](android-work-profile-follow-ups.md) | — |
| [Android kiosk mode and QR provisioning](android-kiosk-mode-and-qr-provisioning.md) | — |
| [Android device owner spike](android-device-owner-spike.md) | Phase 0 spike: release with `clearDeviceOwnerApp`, `resetPasswordWithToken`, foreground service and job limits on Android 15 to 17 (13 Dec 2026) |
| [Android kiosk launcher: Launcher3 fork spike](android-launcher3-spike.md) | Phase 0 spike, 14 Dec 2026: no Launcher3 builds outside AOSP; current Launcher3 is mostly Kotlin. The owner chose to fork Android 13's Launcher3 (14 Dec 2026) |
| [Android kiosk launcher: the Launcher3 fork as the kiosk home screen](android-kiosk-launcher3.md) | Built 15 Dec 2026 (spec approved by the owner 14 Dec 2026): multi-app kiosks on the fork, allowed apps only, locked layout, fallback to the basic grid |
| [Linux systemd units](linux-systemd-units.md) | Approved 16 Dec 2026, built on `feature/systemd-units`: units in the inventory and a setting that keeps them on, off or blocked |
| [Linux BPF LSM spike](linux-bpf-lsm-spike.md) | Phase 0 spike, 14 Dec 2026: works on Ubuntu 24.04 and Rocky 9 with Secure Boot on and off; off by default on Ubuntu |
| [Google Android Management API (AMAPI) compatibility](google-android-management-api-amapi-compatibility.md) | — |
| [Client agents](client-agents.md) | — |
| [Native Linux apps](native-linux-apps.md) | Built on `feature/linux-native-apps` (25 Dec 2026): the App Store and the MyDM window as GNOME, KDE and Xfce apps, one agent package per desktop |
| [Embedded Linux (Yocto Project)](embedded-linux-yocto-project.md) | — |
| [Linux enforcement with eBPF](linux-enforcement-with-ebpf.md) | — |
| [Progress and notifications on devices](progress-and-notifications-on-devices.md) | — |
| [Business hours and activity-aware updates](business-hours-and-activity-aware-updates.md) | Built on branch `feature/quiet-hours` (5 Dec 2026): `mdm.update_schedule@1` |
| [Messaging and push (MQTT)](messaging-and-push-mqtt.md) | — |
| [Database structure](database-structure.md) | — |
| [Server deployment (Docker)](server-deployment-docker.md) | — |
| [Network edge and staging sites](network-edge-and-staging-sites.md) | Approved spec (5 Dec 2026), building: edge content caches at branch sites, staging paired over HTTPS and air-gapped bundles |
| [Scalability: device-side decisions, queues and server pools](scalability-device-side-decisions-queues-and-server-pools.md) | — |
| [Clustering and high availability](clustering-and-high-availability.md) | — |
| [Backup, upgrade and rollback](backup-upgrade-and-rollback.md) | — |
| [First-run setup, recovery and system status in the web admin](first-run-setup-recovery-and-system-status-in-the-web-admin.md) | [Who serves the page when nothing else runs](first-run-setup-recovery-and-system-status-in-the-web-admin.md#who-serves-the-page-when-nothing-else-runs) · [Getting in the first time](first-run-setup-recovery-and-system-status-in-the-web-admin.md#getting-in-the-first-time) · [Choice 1: new server](first-run-setup-recovery-and-system-status-in-the-web-admin.md#choice-1-new-server) · [Choice 2: add a high-availability server](first-run-setup-recovery-and-system-status-in-the-web-admin.md#choice-2-add-a-high-availability-server) · [Backups in the web admin](first-run-setup-recovery-and-system-status-in-the-web-admin.md#backups-in-the-web-admin) · [Choice 3: restore from a backup](first-run-setup-recovery-and-system-status-in-the-web-admin.md#choice-3-restore-from-a-backup) · [Choice 4: repair and upgrade](first-run-setup-recovery-and-system-status-in-the-web-admin.md#choice-4-repair-and-upgrade) · [Security rules for these pages](first-run-setup-recovery-and-system-status-in-the-web-admin.md#security-rules-for-these-pages) · [Build order (suggested)](first-run-setup-recovery-and-system-status-in-the-web-admin.md#build-order-suggested) · [Open decisions for the owner](first-run-setup-recovery-and-system-status-in-the-web-admin.md#open-decisions-for-the-owner) |
| [Key setup and upgrade wizards](key-setup-and-upgrade-wizards.md) | — |
| [Server sizing and feature recommendations](server-sizing-and-feature-recommendations.md) | [Turning features on and off at runtime](server-sizing-and-feature-recommendations.md#turning-features-on-and-off-at-runtime) |
| [Private mesh network (WireGuard)](private-mesh-network-wireguard.md) | [Tailscale and Headscale details in the MDM (owner, 1 Dec 2026)](private-mesh-network-wireguard.md#tailscale-and-headscale-details-in-the-mdm-owner-1-dec-2026) · [Rust instead of Headscale (owner, 1 Dec 2026)](private-mesh-network-wireguard.md#rust-instead-of-headscale-owner-1-dec-2026) |
| [Remote unlock and password reset](remote-unlock-and-password-reset.md) | — |
| [Temporary admin rights](temporary-admin-rights.md) | — |
| [Chosen apps as administrator without a prompt](app-elevation.md) | Design, waiting for the owner's decision (29 Dec 2026), branch `feature/app-elevation` |
| [Remote commands and scripts](remote-commands-and-scripts.md) | Approved 5 Dec 2026 (no Android), being built on branch `feature/remote-scripts` |
| [Remote assistance (Apache Guacamole)](remote-assistance-apache-guacamole.md) | [Plugin and image layers](remote-assistance-apache-guacamole.md#plugin-and-image-layers) · [Rust instead of `guacd` (owner, 1 Dec 2026)](remote-assistance-apache-guacamole.md#rust-instead-of-guacd-owner-1-dec-2026) · [How the pieces fit](remote-assistance-apache-guacamole.md#how-the-pieces-fit) · [Asking for help and consent](remote-assistance-apache-guacamole.md#asking-for-help-and-consent) · [Per platform](remote-assistance-apache-guacamole.md#per-platform) · [Recording and audit](remote-assistance-apache-guacamole.md#recording-and-audit) · [RBAC and settings](remote-assistance-apache-guacamole.md#rbac-and-settings) · [Versions, keys and older agents](remote-assistance-apache-guacamole.md#versions-keys-and-older-agents) · [Database](remote-assistance-apache-guacamole.md#database) · [Delivery](remote-assistance-apache-guacamole.md#delivery) · [Decisions](remote-assistance-apache-guacamole.md#decisions) |
| [Credential vault: rotating device admin accounts](credential-vault-rotating-device-admin-accounts.md) | — |
| [Remote user profiles and network home folders](remote-user-profiles-and-network-home-folders.md) | — |
| [One-line enrollment scripts for Windows and Linux](one-line-enrollment-scripts-for-windows-and-linux.md) | — |
| [Network boot installs and recovery (PXE)](network-boot-installs-and-recovery-pxe.md) | [Boot chain](network-boot-installs-and-recovery-pxe.md#boot-chain) · [What the MDM menu decides](network-boot-installs-and-recovery-pxe.md#what-the-mdm-menu-decides) · [Boot images and profiles](network-boot-installs-and-recovery-pxe.md#boot-images-and-profiles) · [Answer files per OS](network-boot-installs-and-recovery-pxe.md#answer-files-per-os) · [Recovering a known device](network-boot-installs-and-recovery-pxe.md#recovering-a-known-device) · [Progress, audit and RBAC](network-boot-installs-and-recovery-pxe.md#progress-audit-and-rbac) · [Security](network-boot-installs-and-recovery-pxe.md#security) · [Server side](network-boot-installs-and-recovery-pxe.md#server-side) |
| [Branding images](branding-images.md) | — |
| [Virtual machine guests: detection, guest tools and serial console](virtual-machine-guests.md) | — |
| [Icon styles](icon-styles.md) | The six icon sets (iOS, iOS classic, Windows 7, Metro, Windows 11, Material), the design grid, colours, and how to add an icon (5 Dec 2026) |
| [User groups: policies that follow a person](user-groups.md) | Building approved 24 Dec 2026, on branch `feature/user-groups`: groups of device users, filled by hand or from the identity provider, whose policies reach their devices |
| [Device users](device-users.md) | — |
| [User sign-in on enrolled devices and kiosk hardening](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md) | [Where the person signs in](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md#where-the-person-signs-in) · [Passwords](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md#passwords) · [Accounts and policy](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md#accounts-and-policy) · [Kiosk hardening and templates](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md#kiosk-hardening-and-templates) · [Server and API](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md#server-and-api) · [Not in this step](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md#not-in-this-step) |
| [OIDC user enrollment and group-based policies](oidc-user-enrollment-and-group-based-policies.md) | — |
| [Role-based access control for admins](role-based-access-control-for-admins.md) | — |
| [Languages and translations](languages-and-translations.md) | — |
| [Console look and feel: icons and layout](console-look-and-feel-icons-and-layout.md) | — |
| [Process diagrams in the console](process-diagrams.md) | Built 25 Dec 2026: the info icon beside a page's title, a flowchart of the page's process and who may do each step |
| [Console sign-in: local accounts and second factors](console-sign-in-local-accounts-and-second-factors.md) | — |
| [REST API and webhooks](rest-api-and-webhooks.md) | — |
| [Versioned APIs and backward compatibility](versioned-apis-and-backward-compatibility.md) | — |
| [Multi-tenancy](multi-tenancy.md) | — |
| [Security design](security-design.md) | [Quiet answers to unrecognised traffic](security-design.md#quiet-answers-to-unrecognised-traffic) |
| [Key inventory and rotation](key-inventory-and-rotation.md) | — |
| [Root CA rotation](root-ca-rotation.md) | Built 15 Dec 2026: cross-signed next root and a signed list of roots (contract §50) |
| [Native Windows MDM: MS-MDE2 enrollment and MS-MDM (OMA-DM)](native-windows-mdm-ms-mde2-enrollment-and-ms-mdm-oma-dm.md) | — |
| [Agent and server updates from the console](agent-and-server-updates-from-the-console.md) | — |
| [Automatic agent releases](automatic-agent-releases.md) | — |
