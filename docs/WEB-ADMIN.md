# The web admin console

The console is served by the server at `https://<server>/` (port 8080 in the lab) and uses only the
public admin API (`/api/v1`), so anything it does can also be scripted.

<!-- toc:begin -->
**Contents**

- [Signing in](#signing-in)
  - [Setting up single sign-on (Owner)](#setting-up-single-sign-on-owner)
- [Pages](#pages)
  - [Devices](#devices)
  - [Device users](#device-users)
  - [Compliance](#compliance)
  - [Security tools](#security-tools)
  - [Admin rights](#admin-rights)
  - [Groups](#groups)
  - [Policies](#policies)
  - [Admin Templates](#admin-templates)
  - [Enrollment](#enrollment)
  - [Network boot](#network-boot)
  - [Apps](#apps)
  - [App updates](#app-updates)
  - [Package browser](#package-browser)
  - [Keys](#keys)
  - [Access](#access)
  - [Audit](#audit)
  - [Settings](#settings)
<!-- toc:end -->

## Signing in

**With a MyDM account:** enter your username and password, then the 6-digit code from your
authenticator app (or a hardware token code, or a recovery code). The first time, the console shows a
key to add to your authenticator app and then gives you 10 recovery codes; keep them safe. Owners
create accounts under **Access → Console accounts** and can reset one (new password, second steps set
up again), **Edit** one (name, role, device groups, security key required; a new role or scope signs
the person out), disable or **Delete** one, or import many from a CSV file (columns `username`,
`role`, optional `name`, `device_groups` separated by `;`, `require_security_key`): the console first
checks the file and shows what it would create, then creates the accounts and shows each first
password once. The last enabled Owner account can't be demoted, disabled or deleted. Both forms ask for the password twice and only save once the two match. Ten wrong attempts lock an account for 15 minutes.

**Security keys and passkeys (FIDO2/WebAuthn, including older U2F keys):** under **Access → Your
sign-in steps → Add security key**, touch the key (or use Windows Hello, Touch ID or a phone
passkey). From then on **Use my security key** signs you in. Accounts created with "require a
security key" can only sign in with their key once they have one. The server must know the
console's address (`MDM_CONSOLE_URL`); open the console at that address (in the lab
`http://localhost:8080`, not `127.0.0.1`).


Once single sign-on is set up, click **Sign in with single sign-on**: you sign in at your identity
provider (any OIDC provider: Keycloak, Authentik, Entra ID, Okta…) and come back with a 12-hour
session. Your role comes from your groups there. You can always sign in with a **token** instead (the
bootstrap token from `MDM_ADMIN_TOKENS`, or an API token). The session lives only in that browser tab;
**Sign out** ends it on the server too.

### Setting up single sign-on (Owner)

1. In your identity provider, create a confidential OIDC client with the redirect URI
   `https://<server>/api/v1/auth/oidc/callback`, and have it put the user's groups in the ID token
   (claim `groups` by default).
2. In **Access → Single sign-on**, enter the issuer URL, client ID and secret, and map IdP groups to
   roles (optionally limited to one device group). The first matching group wins; users in none of
   them are refused, and the refusal is audited.

The client secret is stored encrypted under the server's key-encryption key and never shown again.
The server needs to reach the identity provider; on an air-gapped site that means an on-site provider.

A mapping's group is matched against the groups claim and the roles claim (`roles` by default), so
app roles of your identity provider can be mapped the same way as groups.

#### Microsoft Entra ID (Microsoft 365)

1. In the Entra admin center, **App registrations → New registration**: a single-tenant app, platform
   **Web**, redirect URI `https://<server>/api/v1/auth/oidc/callback`. Under **Certificates &
   secrets** add a client secret.
2. **Recommended: app roles.** Under **App roles** create one role per MyDM role you hand out (e.g.
   value `MyDM.Admin`, `MyDM.Helpdesk`), then in **Enterprise applications → (the app) → Users and
   groups** assign people or groups to them. Map the role values in MyDM. App roles always fit in the
   token and read as names, not object IDs.
3. Or map groups: under **Token configuration → Add groups claim** pick **Security groups** (ID
   token, "Group ID"), and map group object IDs in MyDM.
4. In MyDM, the issuer URL is `https://login.microsoftonline.com/<tenant id>/v2.0`, the client ID is
   the app's **Application (client) ID**.

With an issuer on `login.microsoftonline.com`, MyDM names a person by the token's tenant and object
ID (`tid` + `oid`, the same in every app registration) instead of `sub`, which Entra makes different
for every app; the audit log shows `oid:<tenant>:<object id>`. A provider set up before this release
keeps `sub` until you change it with `PUT /api/v1/oidc` and `"subject_mode": "entra_oid"` (`"sub"`
switches back).

**Too many groups (group overage).** When a person is in more than about 200 groups, Entra leaves
the groups out of the token. MyDM then reads them from Microsoft Graph with the app's client secret:
give the app the **Microsoft Graph → Application permission → GroupMember.Read.All** and grant admin
consent. Without a client secret such a person is refused with a message saying so; map app roles
instead, or set the secret and permission. Nested groups count. The audit entry of each sign-in says
whether the groups came from the token or from Graph. Optional fields of `PUT /api/v1/oidc`:
`graph_tenant_id` (read groups only for tokens of this tenant) and `graph_base_url` (default
`https://graph.microsoft.com`; national clouds use their own Graph address).

The menu shows only what your role may use; the server checks every request anyway.

| Role | Can |
| --- | --- |
| Owner | Everything, including signing keys, the CA and API tokens |
| Admin | Devices (including wipe), groups, policies, apps, enrollment; not keys or tokens |
| Policy author | Create and edit policies; can't publish them to devices |
| App manager | Upload apps |
| Helpdesk | View, lock, sync, message, offline unlock codes; no wipe |
| Auditor | View everything, including the audit log |
| Read-only | View |

## Pages

The navigation on the left groups the pages into **Fleet** (Devices, Device users, Groups, Security tools, Admin rights, Enrollment, Network boot),
**Configuration** (Policies, Apps) and **Security** (Signing keys, Access, Audit log), and shows only
the pages your role may use. Below it you pick the theme: follow the system, light or dark. QR codes
stay black on white in the dark theme too, so phones scan them from any screen.

### Devices

The figures at the top count all devices, the compliant and non-compliant ones, and those not seen
for a day. Below them, all enrolled devices with serial number, asset tag, platform, group, management mode, compliance and
last check-in. Search by name, serial, asset tag or IMEI. Retired devices (unenrolled, wiped or
replaced by a new enrollment of the same hardware) are hidden. The device page shows the serial
number, IMEIs (every SIM slot) and the asset tag: read from the device's firmware where set, or
typed in by an admin (**Edit**), which then wins. Click one for its
details, the per-setting report, commands, offline unlock codes, local admin passwords (Windows and
Linux: show with a reason and a fresh second factor, rotate now, version history, rollback warning)
and inventory. The **Effective policy** tab lists every setting the device should hold, the policy
and policy version each one comes from, and the values of other policies it overrode (see
[Effective policy](#effective-policy)).

![Devices](images/web-devices.png)
![Device detail](images/web-device.png)

The **User** column shows whom each device is assigned to; the search also finds devices by the
user's name, username or email, and **Only devices without a user** lists the ones nobody has yet.
On the device page, **User** links to the person; **Assign** or **Change** picks one by search, and
**Remove** unassigns the device.

![Device list with users](images/console-devices-users.png)
![User on the device page](images/console-device-owner.png)

### Device users

The people who use your devices, separate from the console accounts on the Access page. Devices
enroll without a user: create users here afterwards (username, name, email, department, employee
ID, notes), or **Import from a CSV file** whose first row names the columns (`username` is
required; `name`, `email`, `department`, `employee_id` and `notes` are optional, commas or
semicolons). Users already here are left unchanged, and rows that aren't valid are listed with the
reason. Open a user to see their devices, **Assign a device** (search, or pick one that nobody has),
**Unassign** one, edit the details, disable or delete them. Deleting a user leaves their devices
enrolled and unassigned. When the same hardware enrolls again, the new record keeps its user.
Owner, Admin and Helpdesk can change users; every role can see them.

![Device users](images/console-device-users.png)
![A device user and their devices](images/console-device-user.png)

**Sign-in factors** on a user's page lists the second factors the person registered in the MyDM
tray for signing in on devices whose policy turns on `desktop.signin_factor@1`: type
(authenticator app, hardware token, security key), name, status, when it was added and last used.
It also shows how many recovery codes are left and which local accounts on which devices the
factors cover. Secrets and recovery codes are never shown. Devices check the factors themselves,
also offline. When a person loses their phone or key, **Reset sign-in factors** removes every
factor and the recovery codes, and **Remove** on a row removes one factor. Either needs a reason
(a ticket number, say) and your own fresh second factor, and is audited. Each device that holds the
factors gets a signed command and drops them at its next contact. After a full reset the person
registers a new factor at their next sign-in, within the policy's grace time. Owner, Admin and
Helpdesk can reset (permission `end_user.factors.manage`); every role can see the list.

```mermaid
stateDiagram-v2
  [*] --> pending: registered in the tray
  pending --> active: confirmed with a code
  pending --> removed: reset
  active --> removed: removed in the tray or reset here
```

The **Inventory** section shows what the agent reported, in readable sections: hardware (with a
table of disks and how full each one is), operating system, network interfaces, installed software
(search it and page through it; pick 10, 25, 50 or 100 rows, remembered per list), security and the
management agent, each with the time it was reported. Fields a newer agent adds show up with a
plain label. **View as JSON** shows the raw report, with **Copy JSON**.

![Device inventory](images/web-device-inventory.png)

On Windows and Linux devices with Docker or Podman, the **Containers** section lists each engine (how it
runs: system engine, rootless user engine, Docker Desktop or Podman machine; its VM, version and whether
it runs), then the containers (name, image, state, ports, created, compose project or pod) and images.
The agent only reads these and never starts or stops anything. Devices whose agent is older don't show
the section.

### Compliance

Compliance profiles test Windows and Linux devices against rules such as a CIS Benchmark, PCI DSS
or NIST SP 800-53: registry values, account and lockout policy, user rights and audit policy
(Windows), files (presence, permissions, owner, required or forbidden lines, regular expressions),
services, kernel parameters, mount options and kernel modules (Linux), and packages. Each rule can
name the controls it supports in several frameworks at once (for example CIS 1.1.4, PCI DSS 8.3.6
and NIST IA-5(1)). **Start from a template** on the Policies page offers a Windows and a Linux
**Compliance baseline** written for MyDM, mapped to CIS, PCI DSS 4.0 and NIST 800-53, in audit mode. A profile is the **Compliance profile** setting in a policy: in **audit** mode devices only
test and report, in **enforce** mode they also apply the fix each failing rule names (a setting of
another type, such as a registry value or kernel parameter) and keep it in place; a setting the policy
sets itself always wins. Exceptions name a rule, a reason, who approved it and an end date, for every
device of the policy or only listed devices. Devices test after every policy change, every 24 hours
(or the interval you set) and when you click **Check now** on the device page.

The **Compliance** page shows, per profile and platform, how many devices pass, the average score
and the last test; click a profile for the rules failing on the most devices. **Devices not
compliant** lists them with their score. **Import a benchmark** converts XCCDF with OVAL (or one SCAP
data stream), optionally one XCCDF profile such as CIS Level 1, into a profile; rules whose checks
can't be converted are listed with the reason. **Create a policy with this profile** publishes it in
audit mode; nothing reaches devices until you assign the policy to a group. Devices whose agent can't
test profiles (an older release, or the last release for an older OS) and devices without a profile
are counted apart, never as non-compliant.

![Compliance](images/web-compliance.png)

The device page has a **Compliance** section with each profile's state, score, passes and failures;
click one for every rule's result and the value found.

![Compliance on a device](images/web-device-compliance.png)

#### Compliance actions and network quarantine

Tab **Actions** of the Compliance page sets, per device group, what happens to a device that stays
non-compliant: **Tell the user** (a message on the device, optionally your own text), **Quarantine
network** (optionally the VLAN to use) and **Lock the device**, each a number of hours after the
device was first reported non-compliant (0 = at once). A device counts as non-compliant when its
last policy report or a compliance profile's latest result says so. When it is compliant again it
leaves a quarantine the plan put it in by itself, and the steps start over the next time. Devices
that report no compliance, such as an older agent, are never acted on. Notify and lock are the
usual signed **Message** and **Lock** commands; a plan with them needs a role that may send commands.
The tab also lists the devices non-compliant or in quarantine now, with **Release**, and **Run now**
(the server runs a round every 5 minutes). Quarantine a single device by hand with
`mydmctl compliance quarantine <device> [--vlan] [--reason]`; such a quarantine stays until released.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> compliant
  compliant --> noncompliant: report or profile result not compliant
  state noncompliant {
    direction LR
    [*] --> counting: since = first report
    counting --> notified: notify step's hours passed
    notified --> quarantined: quarantine step's hours passed
    quarantined --> locked: lock step's hours passed
  }
  noncompliant --> compliant: compliant again (a plan's quarantine ends)
  compliant --> manual_quarantine: quarantine by hand
  noncompliant --> manual_quarantine: quarantine by hand
  manual_quarantine --> compliant: Release, compliant
  manual_quarantine --> noncompliant: Release, still not compliant
```

The steps run in the order of their hours, each once per non-compliant stretch; the figure shows a
plan with all three. A device that reports no compliance is left where it is.

MyDM never reconfigures switches or access points itself. Your RADIUS server or network access
control (NAC) product asks it, with an API token of the **Read-only** role:

- `GET /api/v1/nac/lookup?mac=<MAC>` (any notation), `?cert_sha256=<device certificate>` or
  `?serial=<serial>` answers `access`: `quarantine` (with `vlan` when the plan names one), `allow`
  (a managed device not in quarantine) or `unknown` (not a managed device: your NAC's own rule).
- `GET /api/v1/nac/quarantined` lists every quarantined device with its MAC addresses and live
  certificate hashes, for products that sync a list (`mydmctl compliance nac-lookup` shows one answer).

An example for FreeRADIUS 3 (adapt paths and names to your setup; checked with Debian 12's FreeRADIUS 3.2 by
`server/deploy/lab-radius-test.py`, 5 Dec 2026): an
`exec` module that sets the VLAN for quarantined devices after authentication.

```
# mods-enabled/mydm_nac
exec mydm_nac {
    wait = yes
    program = "/etc/freeradius/mydm-nac.sh %{Calling-Station-Id}"
    input_pairs = request
    output_pairs = reply
    shell_escape = yes
}
# sites-enabled/default, in post-auth { … }: mydm_nac
```

```sh
#!/bin/sh
# /etc/freeradius/mydm-nac.sh: VLAN for quarantined devices from MyDM (token in a root-only file).
mac=$(printf '%s' "$1" | tr -cd '0-9A-Fa-f')
answer=$(curl -fsS --max-time 3 --cacert /etc/freeradius/mydm-ca.pem \
  -H "Authorization: Bearer $(cat /etc/freeradius/mydm-token)" \
  "https://mdm.example/api/v1/nac/lookup?mac=$mac") || exit 0
case "$answer" in
  *'"access":"quarantine"'*)
    vlan=$(printf '%s' "$answer" | sed -n 's/.*"vlan":"\([A-Za-z0-9._-]*\)".*/\1/p')
    echo "Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = \"${vlan:-quarantine}\"" ;;
esac
exit 0
```

If MyDM can't be reached the script adds nothing, so devices keep their normal network: decide in
your RADIUS policy whether that is what you want.

### Security tools

Which anti-malware, EDR, SIEM and log agents, vulnerability scanners and network access (NAC) clients
run on the fleet, and how fresh their signatures are. The figures count devices that report security
tools, devices running anti-malware and devices with stale signatures. **Coverage** shows, per platform,
how many reporting devices run an active product of each kind; pick when signatures count as stale
(default 7 days) and click **Devices without** a kind to list them. **Products found** lists each
product with its versions, how many copies run, and current or stale signatures; click one for its
devices. A device whose agent doesn't report security tools yet (an older release, or the last release
for an older OS) is counted apart and never as unprotected. On Windows, Defender running in passive
mode next to another anti-malware is shown as passive, not as a fault.

![Security tools](images/web-security-tools.png)

The device page has a **Security tools** section with each product, its version, whether it runs and
its signature version and date.

![Security tools on a device](images/web-device-security-tools.png)

### Admin rights

Users' requests for temporary local administrator rights on Windows and Linux (`desktop.temporary_admin@1`
in a policy turns the feature on), pending ones first. Nobody approves rights for an account with
their own name. With **Two-admin approval of admin rights** on (Settings → Temporary admin rights,
Owner), the first **Approve** keeps the request waiting and a different admin gives the second
approval (**Give the second approval**; the shorter length wins); your own grants from the console
wait for a second admin too. Too many requests from one device (settings there too) are refused at
once with the reason shown to the user. **Approve** (you can change how long and add
a note the user sees), **Deny**, or **Revoke now** for rights already granted; tick **Show finished
requests** for the history. Grants the policy approved at once show "Granted at once by the policy".
A request can carry a queued command (Linux: runs as root once
you approve) or program (Windows: opens on the user's screen with Windows' prompt once you
approve); the row shows it, its location and the program's checksum, and later its exit code and
the end of its output. Your approval covers exactly that command. Pending requests show when they expire (**Request expires after** in the setting, a day by default);
an expired request can't be approved any more.
A Windows or Linux device's page has the same list for that device and **Grant admin rights** to
give an account (`CONTOSO\ann`, `AzureAD\AnnLee`, a Linux user name) rights without a request.
Deciding needs the Owner, Admin or Helpdesk role; everything is in the audit log.

![Admin rights](images/console-admin-rights.png)

A request's status only moves forward (`admin_access_requests.status`, `mdm-db/src/admin_access.rs`
`may_move`). The device decides when rights start and end; the status follows what it reports:

```mermaid
stateDiagram-v2
  [*] --> pending: user asks (or your own grant with two-admin approval)
  [*] --> approved: you grant rights from the device page
  pending --> pending: first of two approvals
  pending --> approved: Approve (signs a grant_admin command)
  pending --> granted: automatic approval on the device
  pending --> denied: Deny
  pending --> cancelled: user withdraws it
  pending --> expired: nobody decided in time
  approved --> granted: device added the account
  approved --> failed: device refused or failed the command
  approved --> expired: grant_admin expired undelivered
  approved --> cancelled
  granted --> removed: time up, given back, or Revoke now
  granted --> failed
  denied --> [*]
  removed --> [*]
```

### Groups

Create device groups and assign policy versions to them with priorities. Saving signs a new group
manifest; picking an older version and saving is a rollback. **Delete group** archives a group
that has no active devices: its enrollment tokens stop working and its assignments, rollout rules
and approvals go, while its history stays in the audit log and its name is free again.

![Groups](images/web-groups.png)

#### Effective policy

When a group has several policies, the **Effective policy** tab (next to **Assignments** on the
group, and next to **Overview** on a device page) shows what the devices end up with after the
policies are merged, the same way the devices merge them:

- **Settings in effect**: every setting that applies, with its value, and **From**: the policy and
  the policy version it comes from, its priority, and a note when a newer version of that policy
  exists but isn't assigned. Click the policy to open it.
- **Overrides**: the other policies that set the same setting and lost, each with its version,
  priority and why it lost: *lower priority*, *same priority, lost the tie* (on equal priority the
  policy with the lowest ID wins) or *set twice in the same policy*. Open one to see only the
  fields whose value differs from the value in effect.
- **History**: under each setting's policy, **History** shows how every field of that setting
  changed across the versions of its policy, one column per version with the fields that changed
  in a version highlighted. It opens on the version in effect and the one before it; **Show the
  full history** adds every version, newest first, including newer versions that are not
  assigned yet (marked *not assigned*). A version without the setting shows *not set*, and
  **Only fields that changed** hides the rest. Policy versions are never deleted, so the history
  is complete; it needs the permission to view policies.
- **Assigned policies**: per policy version, how many of its settings are in effect, overridden,
  or for other platforms.
- On a group, pick **Windows**, **Linux** or **Android** at the top: a policy can mix platforms,
  and each device merges only its own platform's settings. The tab opens on the platform most of
  the group's devices run. Settings for other platforms are listed at the bottom.
- On a device, the merge is for its own platform and group. The **Device** figure says whether the
  device holds this merged policy (**In sync**), still has an older one (**Not yet applied**, it
  picks the new one up at its next sync), or hasn't reported one (**Not reported**, for instance an
  agent that doesn't send a policy hash), and each setting shows the state the device last
  reported.

Search finds settings by name, type, policy or value; **Only settings set by more than one policy**
shows just the conflicts. **Excel** and **CSV** export one row per field with its policy, version,
priority and the overridden values, for review. To change what wins, change the priorities or the
assigned versions on **Assignments** and save. The tab only reads: it never changes a policy.

#### Install plans

With the setting **Install plan check** (`mdm.install_plan@1`) in a device's policy, the device
asks the server before it installs a new version of an app, a store app, an upgrade, a Windows
update, a driver or the agent itself. The server checks each item against the policy the device
holds, the app's approval and halted rollouts, revoked update and driver approvals, and the
device's rollout phase, and answers with an approval signed by the command key and valid for
**Approval valid for** hours (default 24). The device installs only what the answer approves; held
items keep the installed version and are reported **pending** with the reason. Removals, undo,
repairs of drift and versions the device already had are never held.

- **Off** (the default): nothing is asked.
- **Prefer**: the device asks, but installs anyway when the server can't be reached or doesn't
  check plans. Store installs a person asked for are never held.
- **Require**: nothing new is installed without a valid approval, also offline.

The device page's **Effective policy** tab ends with an **Install plan** section: when the device
last asked, until when the answer is valid, and each item with **Approved** or **Held** and why
(for instance *Approval revoked*, *Rollout halted* or *Not yet in this device's rollout phase*).
A device asks at most `install_plans.max_per_device_hour` times an hour (Settings page, default 12).

```mermaid
sequenceDiagram
  participant A as Agent
  participant D as mdm-device
  A->>A: Merge policy, collect new versions
  A->>D: POST /device/v1/install-plans (items, merged hash, nonce)
  D->>D: Check each item, sign plan_approval@1
  D-->>A: approval
  A->>A: Verify signature, device, nonce, hash, expiry
  A->>A: Install approved items, report held ones pending
```

### Policies

Create policies, give each a description, and publish versions. The policy list shows which
platforms each policy reaches. Settings are picked by category (Security, Network, Apps, Device,
Updates, Agent) and show their platforms, a plain "What this does" note, a label and explanation for
every field, the allowed range and default, and plain-language choices instead of raw values ("PIN
without repeating or ordered digits" rather than `NUMERIC_COMPLEX`). "Not managed" leaves a
setting as it is on the device. All of this comes from the setting schemas, so new setting types
appear without a console update. Every version is kept.

A policy can mix Windows, Linux and Android settings. The sidebar on the left lists every setting in
the policy with its platforms; click one to jump to it, or pick a platform at the top of the sidebar
to see only what that platform's devices get. Each setting shows **Applies to**: a setting for one
platform (say, an Android passcode) is sent only to that platform, and a Windows-and-Linux setting
(firewall, applications) can be limited to one of the two with its checkboxes. When the policy is
published, every setting carries its platforms in the signed policy, and each device applies only
its own platform's settings and skips the others without reporting them, so an Android phone in a
group with a mixed policy shows no errors for the Windows or Linux parts. (Versions published before
28 Nov 2026 have no platforms on their settings; devices report the other platforms' settings there
as "unsupported" until the policy is published again.)

![Policies](images/web-policies.png)
![Policy editor](images/web-policy.png)

#### Drafts

Changes you are not ready to send to devices can be kept as a **draft**: **Save draft** in the
policy editor stores them without signing or publishing anything, and the editor also saves them
on its own 30 seconds after your last change. Each policy has at most one draft, shared by everyone
who may edit it; the Policies list marks it with a **Draft** tag and the editor opens it with a note
saying who saved it, when, and which version it started from. **Policy author** accounts can only
save drafts; an Owner or Admin opens the policy and chooses **Publish and sign** to publish the
draft as the next version. A draft is checked when it is saved: problems (a setting listed twice, a
value outside its schema, a file missing from the content store) are listed, and the draft can't be
published until they are fixed. If someone publishes another version after the draft was started,
the draft is marked outdated: compare the two with **Compare and merge**, bring the draft up to
date, save it and publish then. **Discard draft** throws it away. If two people edit the same draft
at once, the second save is refused with a note to reload, so nobody overwrites the other.

```mermaid
stateDiagram-v2
  [*] --> Draft: Save draft or autosave
  Draft --> Draft: Save again
  Draft --> Outdated: Another version published
  Outdated --> Draft: Brought up to date and saved
  Draft --> Published: Publish and sign
  Draft --> [*]: Discard draft
  Outdated --> [*]: Discard draft
  Published --> [*]
```

The states come from `mdm-api/src/policy_drafts.rs`: `outdated` is worked out on every read (the
latest version is above the draft's `base_version`), and publishing deletes the draft in the same
transaction that signs the new version.

#### Compare and merge

**Compare and merge** (on the Policies page, in a policy's sidebar, or **Compare** on a template
card) puts two policies, two versions of one policy, or a policy and a template side by side, for
example your own baseline and a bundled CIS template. Pick a policy (and its version) or a template
on each side; **Swap sides** exchanges them. Settings are matched by their type and setting ID, and
the counts at the top show how many differ, how many only one side has and how many are the same.

Each setting shows whether it differs or exists on one side only, and opens to a table of its fields
with both values; the fields that differ are highlighted and the side you chose is marked. For every
setting pick **Left**, **Right** or **Leave out**. **Start from** fills in every choice at once:
everything with the left or the right winning, only one side's settings, or only what both share.
Compliance profiles are compared field by field, so a changed rule shows as its own row.

**Result** shows how many settings the merged policy has and which platforms it reaches. Save it as
a **New policy** (name and description) or as a **New version of a policy**, which publishes the
merged settings as that policy's next signed version. Groups keep the version they are assigned
until you assign the new one, so nothing changes on devices until you do. Policies kept by the
Settings page (agent timing) can't be the target.

![Compare and merge](images/web-policy-merge.png)

#### Export for review

**Excel** and **CSV** buttons export settings for review: on a policy (the settings in the editor,
including unpublished changes), on each template card, on the comparison and on the merged result.
The export has one row per field: the setting, its type and setting ID, platforms, the field, its
value and description, and the **CIS control** and other framework references (PCI DSS, NIST) where
there are any. Compliance profiles get one row per rule with its check, title and severity. A
comparison export has both sides' values, whether they differ and the merge choice, and the Excel
file has a second sheet with the merged settings. Excel files have a frozen, filterable header row;
CSV files are UTF-8 with a byte order mark so Excel reads every language. Text that a spreadsheet
would read as a formula is exported as plain text.

#### Branding images

The **Branding images** setting (`desktop.branding@1`, Device category) and **Wallpaper
(Android)** (`android.branding@1`) take images: a wallpaper, a lock screen, a Windows screensaver,
a Linux boot logo and the Windows "About" logo. Each image field shows a preview and two buttons:

- **Upload image** takes a PNG or JPEG (or a BMP where the setting allows one). A picture that
  doesn't suit the field is converted in the browser first: logos are fitted into their box, and
  the Windows "About" logo becomes a 120 × 120 BMP.
- **Create a branded image** draws one for you: a soft gradient sky over rolling hills with your
  organization's name in the middle (taken from **Settings → Branding**) and an optional second
  line. Pick the colours (**Green hills** under a blue sky with soft clouds by default, four other
  palettes, or **Brand colour** made from your accent colour) and
  **Other hills** until you like the shape, then **Use this image**. Logo fields offer **Make a
  text logo** instead: the name in your colour, or its initials on a rounded tile for a square logo.
  The images are drawn by the console itself; nothing is downloaded.
- **Start from an industry** above the preview offers ready-made starting points in the same style:
  General, Healthcare, Education, Finance, Retail, Manufacturing, Logistics, Hospitality,
  Government, Technology and Transport. Each has its own colours and a simple line symbol above the
  name (a pulse line, an open book, a rising chart, a shopping bag, a gear, a route, a serving dome,
  a columned building, circuit traces, a train), repeated large and faint across the sky as a
  background icon; **Show the industry symbol** and **Large industry icon in the background** turn
  them off. Logo
  fields use the same symbols: beside the name in a wide logo, on the tile of a square one. The
  symbols are generic drawings, not anyone's trademark.

![Starting from an industry](images/web-branding-industries.png)

Images are stored in the content store like any other file and referenced by their SHA-256. Policy
authors can upload images (only images) without the general content upload permission.

![Creating a branded wallpaper](images/web-branding.png)

### Admin Templates

Windows group policy by name. Import Administrative Template files once: **Import a folder** and
pick a `PolicyDefinitions` folder (on any Windows PC `C:\Windows\PolicyDefinitions`, or the templates
Microsoft and other vendors publish for Edge, Office or Chrome), with the language folders to take
(en-US by default). The server reads them itself; no Windows server is involved. **Browse policies**
shows them in folders as the Group Policy editor does: **Computer Configuration** and **User
Configuration** on the left, each with its Administrative Templates folders and how many policies
each holds; pick a folder to see its subfolders and policies on the right, and a policy to read its
help and registry key. The search box searches the chosen folder and everything below it, or every
imported policy when no folder is chosen, by name, help text or registry key.

In a policy, add the setting **Administrative Templates (Windows)**, then **Add a policy**: browse the
same folders or search, pick (a policy for both is added for the computer or users by the tree you
picked it from), choose Enabled or Disabled, the computer or users where the policy allows both, and its options
as the template defines them (check boxes, numbers with their allowed range, drop-down lists, lists).
**Show registry values** previews what the PC will get. Removing a policy from the list returns it to
Not configured. Security Settings (password and lockout policy, user rights, audit policy, security
options) are the setting **Security settings (Windows)**.

![Admin Templates](images/web-admx-templates.png)
![Administrative Templates in a policy](images/web-admx-policy.png)

### Enrollment

Android QR codes (with optional Wi-Fi) and one-line install commands for Windows and Linux. Tokens are
masked unless you tick **show token**; treat both as secrets.

![Android QR](images/web-enroll-qr.png)
![One-line install](images/web-enroll-oneliner.png)

### Network boot

Install Windows and Linux on machines that start from the network, on five tabs: **Machines**
(approve a waiting machine by the six digits on its screen and pick its boot profile; each install's
steps), **Boot profiles** (cards showing each profile's OS, group and accounts, and the profile
editor), **Enrollment codes** (create, copy or print a code; how often each was used), **Boot
images** and **Hardware** (every machine with its IPv4/IPv6 configuration). A device page has **Reinstall from the
network** to put a known device back. Step by step with screenshots:
[Installing and recovering PCs from the network](NETBOOT.md).

![Network boot page](images/netboot-console-waiting.png)

### Apps

**Installed apps on devices** lists every app the devices report, collated across the fleet and
split by platform (tabs), with how many devices have it and in which versions; click an app for the
devices that have it. System packages (the base OS) are hidden unless you tick **include system
packages**.

**Tracked as** links a Windows or Linux app to a Chocolatey, NuGet or winget package, so it becomes a
tracked app on the App updates page (quarantine, approval and rollout as for any tracked app).
**Link to package** asks staging to search every feed for the installed name (winget by likely
package IDs, since the community repository has no name search) and lists the matches, best first,
with how well each matches. **Track and link** tracks the package with your default approval and
quarantine (Settings, App updates), named after the installed app; you can also type a package ID,
or link to an app already tracked (for example the x86 and x64 entries of one app). Once linked,
the column shows the newest approved version and how many devices run something older. Tick **Only
apps not tracked yet** to see what is left. Searching and linking need Owner or Admin (not limited
to some groups) and are audited; on an offline server, type the package ID.

![Linking an installed app to a feed package](images/web-installed-apps-link.png)

A tracked app takes its **icon and description from the feed** (the package's summary and icon,
updated with each newer version), shown on the App updates page and in the app catalog. Icons are
copied into the server (PNG, JPEG, GIF, WebP or ICO up to 256 KB; SVG icons are skipped), so the
console never loads anything from the internet. Untick **Take the icon and description from the
feed** on a tracked app to keep your own.

**Add to a policy** on a tracked app's page puts its newest approved version into a policy: **Upgrade
where installed** (only devices that already have the app get new versions; it is never installed
fresh, never downgraded and never removed), **Install everywhere** (every device in the groups that
have the policy) or **Offer in the app store**. Approved versions then reach each group by its
rollout rules. Agents older than the upgrade setting report it unsupported and stay compliant.

**Pause and roll back.** On a tracked app's page, **Pause rollout** stops automatic approval and
rollout of new versions for every group (groups keep what they have; manual rollouts still work)
until **Resume automatic rollout**. **Roll back** on an approved version moves every group on it to
the previous approved version (a new signed policy version, as any rollout), rejects the version so
no group gets it again, and pauses. Devices then install the older package; an installer that
refuses to downgrade reports failed, and **Upgrade where installed** never downgrades. **On
devices** shows how many PCs run each version (from linked installed apps). For a Windows update,
approve it with the action **uninstall** to take it back.

**Import a list of packages** tracks up to 200 packages from one feed at once: paste one package ID
per line (anything after the ID and lines starting with `#` are ignored) and pick the approval mode,
or leave the default from Settings. Each line shows **Added**, **Already tracked**, **Blocked** or
**Not a package ID**. Staging checks the new ones on the feed straight away; a package the feed
doesn't have shows its error on its row under Tracked apps. Apps added this way are named after the
package's title on the feed.

The **Blocklist** holds package IDs, or patterns with `*` (`*.portable`, `utorrent`, `*toolbar*`),
on every feed or one, with a reason. Tracking, linking an installed app and importing all refuse a
blocked package, and package searches show it as blocked. Blocking a package already tracked
doesn't stop tracking it: the console names those so you can decide.

Upload Android apps to the catalog (all versions kept) and upload signed agent releases used by QR
provisioning.

**Desktop applications**: upload an MSI, installer EXE, .deb or .rpm. The server reads the package
(product code, package name, version, publisher, and for an MSI whether it is built for all users,
per user or either) and shows a ready `desktop.applications@1` value to add to a policy. Before
uploading, choose **Install for all users** (on by default) and **Remove desktop shortcuts**; you can
still change both afterwards. NSIS, Inno Setup and WiX bundle EXEs (Notepad++, WinMerge and many
others) get their silent switches and installed name filled in; for any other EXE, add its silent
switches and the name it shows under Apps and features.

![Apps](images/web-apps.png)

### App updates

Keeps Windows apps up to date from **Chocolatey or NuGet feeds** and **winget**, without either
being installed on devices, and Linux apps from **apt repositories** (see Package browser).

1. **Feeds** (bottom of the page): add the Chocolatey community repository, a company Chocolatey or
   NuGet feed (with its API key, stored encrypted and never shown again), the winget community
   repository or a private winget REST source.
2. **Track a package**: pick the feed, give the package ID (`notepadplusplus.install`,
   `7zip.7zip`), choose whether new versions are approved **manually** or **automatically**, and the
   **quarantine** in days. The staging service fetches the newest version as the starting point.
3. Each new version then waits out the quarantine, counted from its release on the feed (and at
   least a day after staging first saw it). Staging keeps checking the feed: a version that is
   pulled or unlisted in the meantime is marked **Withdrawn upstream** and never installed. This is
   the guard against malicious or broken releases, which are usually pulled within days.
4. After the quarantine a version is **Ready for approval**, or approved straight away in automatic
   mode. You can approve earlier or despite review notes with a reason. Versions that couldn't be
   converted, whose install script or download host changed since the last approved version, or
   whose installed name is only a guess show **Needs review** with the reasons, the install script
   and the script steps left out (shims, messages).
5. Put the app in a policy as a `desktop.applications@1` setting with `mdm.app_id` set to the app ID
   shown on its page (the **setting** of an approved version is a ready value). The **Groups** table
   then shows, per group, the version it has and its target. Groups roll out **automatically** by
   default; set a group to **Manual** to click **Roll out** yourself, give it **extra days** (rings:
   pilot 0, everyone else 7), or **pin** it to a version. **Move to…** rolls a group back.
6. If an approved version is pulled upstream later, automatic rollout of that app **halts** and the
   page says why. Move groups back if needed, then **Resume automatic rollout**.

Each version of a tracked app (`app_upstream_versions.status`; the engine in
`mdm-api/src/app_updates.rs` runs the automatic steps):

```mermaid
stateDiagram-v2
  [*] --> quarantined: staging sees a new version
  quarantined --> needs_review: converted with review notes, or no ready setting
  quarantined --> ready: quarantine over
  ready --> approved: Approve, or automatic approval
  quarantined --> approved: Approve early with a reason, or Urgent release
  needs_review --> approved: Approve with a reason
  quarantined --> withdrawn: pulled or unlisted upstream, or feed address changed
  ready --> withdrawn
  needs_review --> withdrawn
  quarantined --> rejected: Reject, or the malware scan detected it
  ready --> rejected
  needs_review --> rejected
  rejected --> approved: an Owner approves a scan detection
  approved --> rejected: rolled back
  approved --> retired: nightly cleanup after newer approved versions
  approved --> approved: pulled upstream halts automatic rollout
  rejected --> [*]
  withdrawn --> [*]
  retired --> [*]
```

Every automatic approval and rollout is in the audit log as `system:app-updates` with the rule that
allowed it.

Who can do what: adding or changing feeds and tracked apps (including automatic approval and the
quarantine) is for Owners and Admins; App managers can approve or reject versions; changing a
group's rule, **Roll out** and **Move to…** need permission to publish policies and assign them,
for groups within your scope. Changing a feed's address drops its stored key (unless you give a
new one), halts its apps and withdraws versions still waiting; check the new feed, then resume.
Feed keys need `MDM_FEED_SEAL_KEY` on the server (see `server/README.md`).

**All versions** lists every version of every tracked app with filters: status (unapproved, ready,
needs review, in quarantine, approved, rejected, withdrawn), architecture, pinned or not, feed, app,
and a search over name, package and version; sort by release, first seen, name or status; 10, 25,
50 or 100 rows per page (remembered). Tick versions to **Approve** or **Reject** them together; a
version still in quarantine or with review notes asks for a reason.

Approval per tracked app can also be **automatic once enough earlier versions were approved by a
person** (3 by default) and none was rejected or pulled upstream: the rule and the count are in the
audit log and on the version.

**Windows update approval rules** approve Windows updates automatically after each import of
Microsoft's update catalog: by classification (for example Security Updates), severity and product,
a number of days after release, or only updates that replace one already approved. Each rule is for
every group or one group, makes the update required (with an optional deadline) or optional, and
picks the route (WSUS where possible, WSUS only, or the agent only). The rule with the lowest
priority number that matches decides. Rules never change or repeat an approval a person made or
revoked; untick **On** to pause a rule, and deleting one leaves what it approved in place.

Feeds can go through a proxy: staging uses `MDM_PROXY` (with `MDM_PROXY_USER` and
`MDM_PROXY_PASSWORD`, and `MDM_NO_PROXY` for hosts reached directly); per feed, **Proxy** can be
`none` (direct) or another proxy address.

![App updates](images/web-app-updates.png)
![Tracked app](images/web-app-update.png)

### Package browser

Shows what your feeds offer and lets you pick the apps you allow; each pick becomes a tracked app
with the quarantine, approval and blocklist rules of **App updates**.

- **Allow list**: click into the box or type any part of a name, package ID or tag, or a near
  miss ("nanzip" finds NanaZip). The list below the box ticks and unticks packages and stays open,
  so you can pick several in a row; with nothing typed it shows what you picked. Each feed tab's
  search box suggests that feed's packages the same way, and its first line searches the tab. Suggestions come from tracked apps, the package lists staging keeps of every feed that
  has one (apt and rpm repositories, F-Droid, the Chocolatey and winget community catalogs),
  packages recent searches found and app names devices report (nothing here reaches the internet). Press Enter or click to add a package; pick as many as you like, from any
  feeds, then **Track**. A name devices report without a known package searches the open feed for it.
- **Packages**: one tab per feed. Staging copies the catalog of Chocolatey (NuGet v2) feeds and of
  the winget community repository once a day (names, versions, summaries and tags; no packages:
  a few MB), so those tabs list and search everything at once, offline; **Read the index now**
  copies it again. Settings → App updates turns the copy off or changes how often it runs. Until
  the first copy, and for other NuGet feeds and private winget sources, staging asks the feed
  (winget only answers searches by package ID or name). Tick packages on any
  tab and they join the allow list. Tracked packages and packages the blocklist covers can't be
  ticked.
- **apt repositories** (Debian, Ubuntu, vendor repositories such as Microsoft's or Docker's): add
  them under App updates → Feeds as *apt repository* with the suite (`bookworm`, `noble`), the
  components (`main contrib`), the architecture and the repository's **signing key** (its armored
  `.asc`). Staging reads the signed `Release` file, refuses it unless the key signed it (or it
  expired), checks each `Packages` index and each `.deb` against the SHA-256 the signed files give,
  and stores the package list so the tab lists and searches it at once. **Read the index now**
  refreshes it; otherwise staging rereads it at the feed's check interval. A tracked `.deb` reaches
  devices as a `desktop.applications@1` setting (format `deb`); its dependencies come from the
  device's own repositories, as with any `.deb` in the content store.
- **Presets**: under App updates → Feeds, **Start from a preset** fills in a ready-made feed: Debian
  11, 12 and 13 and Ubuntu 22.04 and 24.04 (each with its updates and security suites), Rocky,
  Alma, EPEL 9 and 10, Fedora 44 and 45 with their updates, Microsoft's, Visual Studio Code's, Docker's and Google Chrome's repositories,
  Chocolatey, winget and F-Droid, with the publisher's signing key and its fingerprint. Check the
  fields, change the architecture or components if needed, then **Add feed**.
- **rpm repositories** (Rocky, Alma, RHEL, Fedora, EPEL, vendor repositories): add them as *RPM
  repository* with the repository's `baseurl` (the folder that holds `repodata/`, as in its `.repo`
  file), the architecture (`x86_64`) and its **signing key** (the `gpgkey` file). Staging reads the
  package list only when `repodata/repomd.xml` carries a valid signature from that key
  (`repomd.xml.asc`) and checks each package against the SHA-256 the list gives. Repositories that
  sign only their packages, not `repomd.xml` (Fedora and EPEL; Rocky, Alma and Microsoft do sign
  it), need **Check each package's signature instead**: staging then accepts a downloaded package
  only when its own OpenPGP header signature is from the key and its contents match the signed
  digest. An internal repository without any key can be read with **Unsigned repository** ticked;
  every version then needs review. A tracked `.rpm` reaches devices as a `desktop.applications@1`
  setting (format `rpm`), installed with `dnf`, `yum` or `zypper`. Details:
  [App store management](APP-STORE.md#searching-a-yum-or-dnf-repository).
- **Windows Update products** (when a Windows update catalog has been imported): the products and
  their classifications with update counts; tick products to list their updates.
- **Import a list of packages**: paste one package ID per line for one feed (`choco list`,
  `winget export` and `apt list` output work as they are).

Worked examples of searching each kind of feed, Google Play and the type-ahead suggestions
(`zip` finds NanaZip and 7-Zip) are in [App store management](APP-STORE.md#finding-apps).

![Package browser](images/web-package-browser.png)
![Package browser: an apt repository](images/web-package-browser-apt.png)

#### From a feed to the app store, step by step

This walkthrough takes three apps from three kinds of source to the app store on devices: 7-Zip
from Chocolatey (Windows), VLC from winget (Windows) and htop from Debian's repository (Linux), plus
an Android APK. The same steps work for any feed and package.

1. **Add the feeds** (App updates → Feeds). Pick the type; the Chocolatey community feed and the
   winget community repository fill in their own name and address, so **Add feed** is all they need.

   ![Adding the Chocolatey community feed](images/web-store-1-feed-chocolatey.png)

   An apt repository also needs its suite, components, architecture and the repository's signing key
   (for Debian 12, the `debian-archive-bookworm-automatic.asc` key from any Debian 12 system's
   `/etc/apt/trusted.gpg.d/`). Staging then reads the signed index; the Package browser shows how
   many packages it holds and that the signature was checked.

   ![Adding Debian 12 as an apt repository](images/web-store-2-feed-apt.png)

   ![The three feeds](images/web-store-3-feeds.png)

2. **Pick the packages** (Package browser). Search a feed's tab and tick what you allow; each tick
   joins the allow list at the top, from as many feeds as you like. winget answers only searches by
   package ID or name.

   ![Chocolatey: 7zip.install ticked](images/web-store-4-browse-chocolatey.png)

   ![winget: VideoLAN.VLC ticked](images/web-store-5-browse-winget.png)

   ![Debian: htop ticked; the allow list holds all three](images/web-store-6-browse-apt-picks.png)

3. **Track them.** Choose how new versions are approved (here **Manual**) and click **Track 3
   packages**. Staging fetches each package at once, converts it into the content store and checks it.

   ![All three tracked](images/web-store-7-tracked.png)

4. **Approve a version** (App updates → All versions). New versions wait out the quarantine; to
   approve one earlier, tick it, click **Approve** and give a reason (it goes into the audit log). A
   version staging hasn't converted yet (no installer shown) can't be approved, and the list says
   which one when you try: VLC waits here because GitHub was rate-limiting the winget manifests,
   and staging retries on its own.

   ![Approving a version](images/web-store-8-approve.png)

   ![A version that has no package yet](images/web-store-8b-not-converted.png)

   ![7-Zip and htop approved](images/web-store-9-approved.png)

5. **Offer it in the app store.** On the tracked app's page, under **Add to a policy**, pick the
   policy and **Offer in the app store: users install it themselves**, then **Add the newest
   approved version**. This writes a `desktop.store_app@1` setting into a new signed version of the
   policy; later approved versions replace it by the group's rollout rules.

   ![Offering 7-Zip in the app store](images/web-store-10-offer.png)

6. **Android apps** come from APKs you upload under Apps → App catalog (which also lists the tracked
   Windows and Linux apps, each with its platform). The server reads the package
   name, version and signer and shows the `android.applications@1` value; add it to the policy with
   **installType** `AVAILABLE` to offer it in the phone's app store (`FORCE_INSTALLED` installs it on
   every phone instead).

   ![An APK uploaded to the catalog](images/web-store-11-android-apk.png)

7. **Check the policy and assign it.** The policy now holds one setting per app; each platform takes
   only its own. Assign the policy to a group (Groups → **Add a policy…** → **Save and sign**).

   ![The app store policy](images/web-store-12-policy.png)

   ![The policy assigned to a group](images/web-store-13-group.png)

Devices pick the change up at their next sync. Users then find the apps in the tray's **App store**
menu on Windows and Linux and in the agent's **App store** screen on Android, with a progress
notification while each app downloads and installs: see [Windows and Linux](WINDOWS-LINUX.md#app-store)
and [Android](ANDROID-MANAGEMENT.md).

### Keys

Signing keys and the key manifest. Online keys (policy, command) are generated here; the trust root
stays offline: **Download draft manifest**, sign it on the offline machine with
`mdm-keytool manifest-sign`, then **Upload signed manifest**. Activate a new key only after devices
have the manifest that announces it; **Revoke** is the emergency path. A role's active key can only
be revoked together with a replacement: create a next key, publish a manifest that lists it, and
**Revoke** then offers to activate it in the same step. The last valid trust root can't be revoked.

### Access

API tokens for scripts and integrations, each with a role, an optional device-group scope and an
expiry. The secret is shown once.

![Access](images/web-access.png)

### Audit

Every admin and device action, newest first, and whether the hash chain still verifies. **Details**
opens what was recorded for an entry as a readable list or table, with **View as JSON**. The list is
paged like the other long lists. The same readable view with **View as JSON** is used wherever the
console shows a policy value, such as after uploading an APK or a desktop package and on the App
updates page.

![Audit entry details](images/web-audit-detail.png)

![Audit](images/web-audit.png)

### Settings

**System → Settings** holds the server-wide settings, one card per area: console sign-in and
sessions (session length, idle timeout, minimum password length, lockout, second-factor window),
credential vault, signing key and device certificate lifetimes, enrollment and device defaults,
branding (product name, organization, accent colour, sign-in message), helpdesk contact, default
language, internet access (outbound proxy) and app update defaults. Change values and press
**Save** on that card; every server service uses them within 10 seconds, without a restart.

- **Changed** marks a value that differs from the default; **Reset** goes back to it.
- **Set by MDM_…** means the server's environment fixes the value: change it there and restart.
- **Not in use yet** marks settings stored for features still being built (helpdesk on devices,
  languages, proxy and app update defaults).
- Secrets such as the proxy password are write-only: the page shows only whether one is set.
- Everyone can read the page; Owners and Admins change it, and only Owners change sign-in,
  vault, signing and proxy settings. Every change is in the audit log and under **Recent changes**.
- **Server configuration** at the bottom lists what stays in the environment (addresses,
  listeners, database, key IDs of the key-encryption keys), read-only and with secrets hidden.

- **Devices: agent timing** sets how often agents check in, retry after a failed sync and put changed settings back, and the offline unlock limits, for every device. **Agent timing per device group** below it gives one group its own values (empty boxes use the value for everyone) and shows where each value in effect comes from; **Values for one device** looks a device up by name, serial number or ID. Devices get the values in a signed policy named *Settings: group name*, which the Policies page shows read-only. A policy you write with its own agent timing wins over it for its groups.

![Agent timing per device group](images/web-admin-settings-groups.png)

- **Two-admin approval** (Changes and approvals): when on, a change to a security setting waits under **Waiting for approval** at the top of the page until a different Owner approves it; the requester can withdraw it. Turning it off needs that approval too, so keep at least two Owners (or an Owner and the bootstrap token).

![Waiting for approval](images/web-admin-settings-approval.png)

```mermaid
stateDiagram-v2
  direction LR
  [*] --> pending: Owner saves a security setting
  pending --> applied: a different Owner approves
  pending --> stale: the setting changed meanwhile
  pending --> denied: a different Owner refuses
  pending --> withdrawn: the requester withdraws it
  pending --> expired: nobody decided in time
  applied --> [*]
```


- **Cleanup** sets the nightly cleanup (when it runs, after how many days replaced update approvals
  are revoked and unused files are listed, and whether those files are deleted, an Owner switch).
  **Cleanup report** under it shows recent runs; **Preview** lists what a run would do now and
  **Run now** runs it. How many approved versions of each app are kept besides the current one is
  set under App updates for everyone and can be changed per app on the tracked app's page.

- **Server sizing** sets the memory the server should stay within (4 GB recommended; the default
  features fit in 2 GB), the number of devices to plan for, and the internet, local network and disk
  speeds (0 uses what the server measures; it can't measure the internet speed). **Memory, disk and
  network by feature** below it shows a bar with one coloured block per feature that is on, the
  target line and the room kept free for peaks, and a list of features with the memory and disk each
  needs. Ticking a feature on or off changes the estimate at once; **Apply recommendations** ticks
  them the way the panel suggests, **Defaults** shows a new install's set and **What runs now** the
  services running at the moment. Each feature says why it should stay on, be turned off or could
  be turned on (memory, disk space or speed, a slow link, another feature it needs) and how it is
  switched. The figures are estimates: the ticks don't change the server.

![Server sizing: memory bar and features](images/web-settings-sizing.png)

- **Export and import** copies the changed settings (never secrets) to a file and back; an import lists what it would change, and what it skips, before you apply it.

Branding and the helpdesk contact also appear on the sign-in page.

![Settings](images/web-admin-settings.png)
