# Built-in default policy per platform

Design of one part of MyDM (owner, 14 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). Guide: [WEB-ADMIN.md, Built-in default policies](../WEB-ADMIN.md#built-in-default-policies); upgrade: [UPGRADING.md](../UPGRADING.md).

Every installation has, for Windows, Linux, Android and FreeBSD, a policy that does the minimum: keep the MyDM agent loaded and running, nothing else. Before, a device enrolled with a token that named no group had no group and so no policy at all.

<!-- toc:begin -->
**Contents**

- [What it is](#what-it-is)
- [When it is made](#when-it-is-made)
- [MyDM's roots on every device](#mydms-roots-on-every-device)
- [Security](#security)
- [Older agents and servers](#older-agents-and-servers)
<!-- toc:end -->

## What it is

- **One default group per platform** (`Windows (default)`, `Linux (default)`, `Android (default)`, `FreeBSD (default)`) and **one default policy per platform** (`MyDM agent (<platform>)`) assigned to it at priority 0, so any policy an admin assigns with a higher priority wins. The table `default_policies` (`tenant_id`, `platform`, `policy_id`, `device_group_id`; migration `20261214000300`) says which policy and group belong to which platform.
- **Settings:** `mdm.agent_ui@1` with its defaults (the agent app on Android, the tray on Windows and Linux) on every platform, and on Windows `mdm.agent_protection@1` with `watchdog: true` (no service lock, which would surprise local administrators). `mdm.device_naming@1` on every platform names devices by user and model ([device naming](device-naming-rules.md)). Each setting names its one platform. The agent itself is installed by enrollment (the one-line script, MSI or package, the QR code); restarting after a crash is always on in the agent. Linux, Android and FreeBSD have no setting yet that does more for the agent's own process (systemd `Restart=`, the device owner app and rc.d already keep it running), so their default policy carries only `mdm.agent_ui@1`; when such a setting type is added, it goes in here.
- **Enrollment** (`mdm-device` `enroll`): a token with no `device_group_id` puts an Android device in the group set for its management mode (`enrollment.android_group.<mode>`) when one is set, and otherwise any device in its platform's default group (`mdm_db::default_policies::group_for`), while that group exists and isn't deleted. A token with a group, a replacement that inherits a group and a network-boot profile's group work as before.
- **Editable, not deletable:** the policy and group are ordinary ones. Admins edit, extend and republish the policy and assign more to the group. `DELETE /api/v1/policies/{id}` and `DELETE /api/v1/device-groups/{id}` answer `409` for them. The console tags the policy **built-in default** (`default_platform` on the policy) and hides **Delete policy**.

## When it is made

The setup step `default_policies` (`mdm-api` `setup.rs` → `default_policies.rs`) is claimed at every start, so new installations and upgrades both get it once. It runs once a policy signing key is active, also before the first-run wizard: `setup::is_fresh` doesn't count the default groups and policies, so the wizard still opens on a new installation that has them (until 15 Dec 2026 the step waited for the wizard, which never finished on servers set up through the API alone, so they got no defaults); without `MDM_KEK` nothing can be signed and the step waits for a start with it. Group, policy and table row are created in one transaction; version 1 and the group's assignments are signed in a second one with the existing signing path (`policy::sign_policy_version`, `policy::sign_group_assignments`), so a failed signature retries a minute later without creating anything twice. A platform whose policy has been published once is never touched again: what admins do with it afterwards stays.

## MyDM's roots on every device

MyDM's root certificates (every root in use of both key families: `active`, `next`, `retiring`) belong in the trust store of every managed device, not only of devices in the default groups (owner, 16 Dec 2026; follow-up of the CA work for 26.12.17). They are therefore not in the default policies but in one more built-in policy per tenant, **MyDM roots** (table `root_policies`: `tenant_id`, `policy_id`, `ungrouped_group_id`; migration `20261217000100`):

- **Settings:** one `desktop.ca_certificates@1` (`id` `default-mydm-roots`, platforms Windows, Linux and FreeBSD, store `root`) with every root, and one `android.ca_certificate@1` per root (`id` `default-mydm-root-<16 hex of its SHA-256>`, platform Android). FreeBSD was added later the same day (`/usr/local/share/certs` and `certctl rehash`); `sync_roots` compares the settings' platforms as well as the certificates, so that change publishes a version by itself.
- **Every group carries it:** `policy::sign_group_assignments`, which signs every group manifest, replaces whatever was asked for the roots policy with its latest version at priority −1000 (`mdm_db::root_policy::PRIORITY`), below anything an admin assigns. So an admin's assignment change, an app rollout or the Settings page never drops it, and a new group gets it with its first manifest.
- **Devices without a group:** devices enrolled before the default groups existed have no group and so got no manifest. They stay without a group (as the section above says), but the server sends them the manifest of the built-in group **Devices without a group** (`ungrouped_group_id`), which carries the roots policy and whatever admins assign there. `mdm_db::root_policy::policy_group` gives that group for a device with none; everything that decides from a device's group what it gets uses it, so agents and the server agree: sync, install plans (the merged-policy hash and approvals), the effective policy and readiness (`effective::group_settings`), content downloads (`content::may_download`), the Windows Update endpoint (`wsus::device_for_client`: policy and shared approvals, trial group), sign-in settings (`user_signin::merged_setting`) and the agent update rollout. Membership itself doesn't change: group member lists and group-scoped admin roles don't include those devices.
- **Kept current:** `default_policies::sync_roots`, after every root change and every minute (`server_trust::spawn`), makes the policy and group once a root exists, publishes a new version when the set of roots changes, and re-signs every live group whose manifest doesn't name that version yet. Admins can't publish, rename or delete the policy (`policy::refuse_managed`) or delete the group; the effective policy marks it as kept by MyDM.
- **Upgrade from the earlier build:** before this, the default policies carried the same settings. `sync_roots` first puts the roots policy on every group, then publishes each default policy again without them. The setting identities (type, id, scope) and values are the same, so the merged policy on a device doesn't change and agents neither remove nor add anything.

## Security

No new key, signature type, envelope or contract change: the defaults are signed by the policy key like any admin-published policy and reach agents through the group manifest as before. The only new behaviour on the device side is that new devices without a group get a signed policy where they had none.

## Older agents and servers

- Older agents get only existing setting types; one they don't know is reported `unsupported` (compliant).
- An older server ignores the table and the field; the groups and policies stay as ordinary ones.
- Devices that already had a group are never moved, and devices enrolled earlier without a group stay without one (admins move them by hand if they want the default); they get MyDM's roots through **Devices without a group** (above).
