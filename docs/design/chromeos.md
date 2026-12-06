# ChromeOS

Design of one part of MyDM (added 4 Dec 2026, asked for by the owner). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). **Status: spec, waiting for the owner's approval.**

<!-- toc:begin -->
**Contents**

- [What is possible on ChromeOS](#what-is-possible-on-chromeos)
- [The Chrome connector (`mdm-chromeos`)](#the-chrome-connector-mdm-chromeos)
- [Platform and compatibility](#platform-and-compatibility)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What is possible on ChromeOS

ChromeOS devices (Chromebooks, Chromeboxes, ChromeOS Flex PCs) can only be managed at device level by Google: enterprise enrollment ties the device to a Google Workspace or Cloud Identity domain with Chrome Enterprise Upgrade (or Education Upgrade) licences, and the device takes its policies from Google's servers. No third-party agent can become the device's management authority, and Android apps on ChromeOS can't become device owner. MyDM therefore supports ChromeOS in two ways, both optional and both outside the offline-first core:

1. **Through Google's Chrome management APIs** (the main path): an optional connector, like the AMAPI connector for Android, translates MyDM policies into Chrome policies and reads devices back.
2. **The Android agent on a managed Chromebook** (additional): installed as a force-installed Android app through the connector, it reports what an app can see and offers the App Store; it never applies device settings.

A site without internet access to Google can't manage Chromebooks with MyDM. The console says so, and the option stays hidden on offline-only installs.

## The Chrome connector (`mdm-chromeos`)

- **A new optional service** `mdm-chromeos`, off by default and never started on offline-only installs. It is the only component besides `mdm-amapi` and `mdm-staging` that calls the internet, and it calls only Google. It reuses the AMAPI design: a service account with domain-wide delegation, its key a managed secret with a `kid` and a rotation drill (rule 2), and every call audited.
- **Policies:** settings of a new namespace `chromeos.` (`chromeos.device@1` for device policies such as the sign-in allow list, guest mode, auto-update and kiosk; `chromeos.user@1` for user policies such as the password manager, extensions and URL blocking; `chromeos.apps@1` for force-installed apps and extensions) are translated by the connector from the signed, merged MyDM policy of the device's group into the Chrome Policy API (`policies:batchModify` on the organizational unit the connector keeps for each MyDM group). Field names follow Google's policy schema names, and the schemas declare the Chrome policy each field maps to (as `x-amapi` does for Android).
- **Devices:** ChromeOS devices enrolled in the Google domain are read through the Directory API (`chromeosdevices`) and the Chrome Management Telemetry API, and appear in MyDM as devices with platform `chromeos`: hardware, OS version, last sync, battery, storage, network, apps and extensions. Moving a device between MyDM groups moves it between the matching organizational units.
- **Commands:** reboot, remote powerwash (wipe), disable and re-enable, screenshot and the other Directory API device commands, as MyDM commands carried out by the connector and audited like every command.
- **Compliance:** checks against the reported state (OS version, auto-update, developer mode, policy applied), shown per framework like other devices; devices the connector can't read count as "not reporting".
- **What it can't do:** anything offline, offline unlock codes, the credential vault, local scripts or packages. The console marks these unavailable for ChromeOS.

## Platform and compatibility

- **New platform value `chromeos`** in `mdm_core::Platform`, additive. No agent of ours runs the device, so no device API version is involved. Devices exist only through the connector.
- **No Google libraries in the core:** the connector is its own service and crate, like `mdm-amapi`; nothing else depends on it.
- **Licences:** the console shows how many Chrome Enterprise licences the domain has and uses, and refuses to move more devices into managed units than there are licences.

## Tests

Translation tests against Google's policy schema (fixture of `policySchemas:list`); a mock Google API for the connector's calls (OU sync, batchModify, device list, commands); end to end through the admin API with the mock. Lab: a Google test domain with one ChromeOS Flex VM, when the owner provides the domain and licence.

## Decisions for the owner

1. Build the connector (recommended), or list ChromeOS as unsupported and only document why.
2. The Android agent on Chromebooks as an add-on for the App Store and app inventory (recommended), or the connector only.
3. Which Google domain and licences the lab may use (needed before the lab run).
4. Priority: after the AMAPI connector, which it shares its Google plumbing with (recommended), or before.
