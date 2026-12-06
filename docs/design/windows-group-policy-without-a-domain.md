# Windows group policy without a domain

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


No Windows Server or Active Directory is needed. Every Windows PC has local group policy, and the agent writes it directly; the MDM replaces the domain as the way policy is distributed.

**How the agent applies it:**

- **Administrative Template settings:** the agent writes the local `Registry.pol` files (machine and user, under `C:\Windows\System32\GroupPolicy`) itself, using Microsoft's documented file format, then triggers a policy refresh. No LGPO tool is needed, and settings show up in the Local Group Policy Editor and `gpresult` as normal policy.
- **Per-user targeting:** on Pro and above, separate local policies for administrators, non-administrators and specific users (multiple local group policy objects), so one shared PC can have different rules per user or per MDM group.
- **Security settings:** password and lockout policy, user rights and security options through a security template (`secedit`); audit policy through `auditpol`.
- **Startup, shutdown, logon and logoff scripts:** through local policy.

**Policy refresh (gpupdate) without a domain:**

- `gpupdate` and background refresh work on non-domain PCs; they process the local policy the agent writes.
- After each change the agent triggers the refresh itself through the same Windows function `gpupdate` uses (`RefreshPolicyEx`): machine policy from the agent service, user policy from the user-session helper in each signed-in session. An admin can also trigger "refresh policy now" from the console.
- The background refresh interval (default 90 minutes with a random offset) can be set through local policy like any other setting.
- Settings that only apply at sign-in or restart (for example folder redirection) go through the normal install prompt, with snooze limits and a deadline.
- The agent's own drift check runs regardless, so a policy changed locally is put back even between refreshes.

**Keeping policy definitions current by syncing them from clients:**

- Each Windows agent reports the ADMX and ADML template files in its `C:\Windows\PolicyDefinitions` folder, by hash. Windows updates and some app installs add or update these, so clients often have newer templates than any central copy.
- New or changed templates are uploaded once (deduplicated by hash) into a central template store per tenant, recording which Windows builds and app versions provide each one.
- The console always offers the newest definitions, and each policy shows where it is supported: for example "available on 85% of this group; missing on Windows 10 21H2 devices", taken from the templates' own supported-on data and the reported files.
- When templates for the same policy differ between versions, the newest is used for editing, and older devices only receive the parts they understand.
- Templates can also be added through the staging bundle: Microsoft's Windows, Edge and Office template packages, Chrome, Firefox and other vendors' templates. The console's language follows the tenant, falling back to English.

**Syncing existing policy from clients:**

- The agent reports each device's current policy: local `Registry.pol` contents, security template export, audit policy and, on domain-joined PCs, the domain's resulting policy (`gpresult`).
- **Capture as MDM policy:** an admin picks a well-configured reference PC and turns its current local policy into a new signed MDM policy in one step.
- **Drift and conflicts:** the console shows where devices differ from their MDM policy, and flags settings a domain policy overrides on domain-joined PCs.

**Importing GPOs:** backups from an existing domain (GPMC backups) and Microsoft's security baselines, which ship as GPO backups, can be imported and converted into MDM policy.

**What local policy can't do, and what replaces it:**

- **Group Policy Preferences** (mapped drives, printers, shortcuts, scheduled tasks, environment variables, files) only work from a domain, so the agent provides them as its own settings, applied by the service or the user-session helper.
- **Windows Home** doesn't process local group policy; only some registry-based policies work there, and the console marks this.
- **Domain-joined PCs:** domain policy overrides local policy; conflicts are flagged rather than fought over.

**Console:** a group policy editor with the familiar folder tree, explanations and supported-on details from the synced templates, search across all policies, and per-device resulting policy views.
