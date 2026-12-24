# Company administrator and MyDM sign-in by default

Spec of 15 Dec 2026, **approved by the owner on 15 Dec 2026 and built on `feature/company-admin`**; security review of the code approved by the owner on 22 Dec 2026. Lab runs (22 Dec 2026, `server/deploy/lab-company-admin-test.py` against `lab.sh up companyadmin`): Windows 11 VM 18/18 (an existing account refused and left alone; the administrator made once the name was free, its password escrowed, the built-in Administrator disabled after it and enabled again when the setting was dropped) and Linux in a container 11/11 (refused, then taken over through the network install's marker, escrowed, in sudo). Not lab-run: a network install with `managed_admin`. Asked for by the owner on 15 Dec 2026: "Configure an admin based on the company name into the os platform default templates by default, with password in credential vault. Also allow signin using mydm username". Security path: local administrator accounts, the credential vault and device sign-in.

<!-- toc:begin -->
**Contents**

- [In short](#in-short)
- [The administrator](#the-administrator)
- [The built-in Administrator](#the-built-in-administrator)
- [Signing in with a MyDM username](#signing-in-with-a-mydm-username)
- [Network installs](#network-installs)
- [New and existing installations](#new-and-existing-installations)
- [Failure cases](#failure-cases)
- [Tests](#tests)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## In short

1. Each Windows, Linux and FreeBSD device in a platform's default group gets one local administrator named after the company. The device makes its own random password, stores it in the credential vault and replaces it on a schedule.
2. People can sign in on Windows and Linux devices in those groups with their MyDM username and password.
3. On Windows, the built-in Administrator account is disabled once the new administrator works (owner, 15 Dec 2026: "also disable default administrator account").
4. Network installs use the same administrator, instead of one typed into each boot profile.
5. Both wizards offer it (owner, 15 Dec 2026: "add to both first-run and upgrade wizard"): the first-run wizard on a new server, with everything ticked, and the upgrade wizard on a server that is already running, where nothing changes until an admin confirms.

Most of it exists: `desktop.credential_rotation@1` creates an administrator and keeps its password in the vault, and `desktop.user_signin@1` signs people in. New are the name, the defaults, a rule that protects accounts already on a device, disabling the built-in Administrator safely, and the boot profile option.

## The administrator

**Name.** Made from the setting **Organization** (`branding.organization`): lower case, accents removed, every other character a hyphen, then `-admin`, at most 20 characters because Windows allows no more. "Acme Pte Ltd" becomes `acme-pte-ltd-admin`. Without an organization name, or when nothing usable is left of it, the name is `mydm-admin`. The organization part is cut, never the `-admin`.

The `-admin` ending keeps the name free for people: a person whose MyDM username equals the company name could otherwise not sign in, because the sign-in refuses an account it didn't make.

The name is written into the policy when the policy is made. Renaming the company later changes nothing on devices, since a new name would add a second administrator to each of them. An admin changes the name in the policy; the old account then stays on devices, without MyDM changing its password any more, and the guide says so.

**Password.** As for every vault account: made on the device, 24 characters, stored in the vault before it is set, never sent from the server to the device. Replaced every 30 days, 8 hours after somebody viewed it, and on request. Viewing needs the permission, a reason and a fresh second factor, and is audited.

**Accounts that are already there.** Today the agent sets a new password on any existing account with the configured name. As a default that could take over a person's own account. A new optional field `existing` in `desktop.credential_rotation@1` decides:

| Value | An account of that name exists and MyDM didn't make it |
| --- | --- |
| `take_over` | Its password is replaced. Used when the field is absent, so policies published before behave as they do now |
| `refuse` | Nothing is changed or stored, and the setting reports `failed` with the reason. The defaults use this |

The agent knows its own accounts from its vault record, and accounts of a network install from a file that only root or SYSTEM can write, left by the first-boot script. An agent whose record was lost with a reinstall finds the account and refuses; the report says how to allow it.

## The built-in Administrator

`windows.security_policy@1` can already disable it (`EnableAdminAccount`), but at once and without looking at whether anybody else can administer the PC. The defaults use a new optional field `disable_builtin` (true or false, absent means false) on the company administrator's `desktop.credential_rotation@1` setting instead. Windows only.

**Order.** The agent disables the account (found by its SID, whatever its name) only when all of this holds, checked on the device in the same round:

1. the vault has stored the company administrator's password and the agent has set it;
2. that account exists, is enabled and is in the Administrators group;
3. nobody is signed in as the built-in Administrator;
4. no other setting wants the built-in account: no `desktop.credential_rotation@1` for `builtin` and no `EnableAdminAccount` in the device's policy. Otherwise it stays as it is and the setting says why;
5. the PC is not a domain controller, where this would be the domain's account.

Until then the setting is `pending` with the reason. Later rounds disable the account again if somebody enabled it, under the same conditions.

**Undo.** The agent notes that it disabled the account. It enables it again when the setting is dropped and at unenroll, but never an account that was disabled before MyDM came.

**Linux and FreeBSD.** The same account there is `root`, which the system itself needs, so it can't be disabled. Network installs already lock its password. On devices that were enrolled another way its password is left alone, because without it the rescue console of some distributions can't be used.

## Signing in with a MyDM username

The default Windows and Linux policies get `desktop.user_signin@1` with its own defaults:

- The person types their MyDM username and password on the sign-in screen. The first person to sign in on a device nobody is assigned to becomes its user and gets a **standard** local account; on an assigned device only that person can.
- Once that account exists, the normal Windows or Linux sign-in is used, so it works offline. An admin who wants shared PCs sets **Any enabled user** and **Always** in the policy.
- It covers the sign-in screen and the text console, never SSH.

"MyDM username" means a **device user** (Device users page) with a password set there. Console accounts, such as an Owner's, are not accepted on devices: a password typed on a PC must not be one that controls the whole server. An admin who also uses a device gets a device user.

**Android and FreeBSD.** Android has no local accounts, so it gets no administrator. Its MyDM sign-in stays off by default, because it locks the phone until somebody with a MyDM password signs in. FreeBSD gets the administrator; MyDM has no sign-in there yet.

## Network installs

Boot profiles get `managed_admin` (true or false; absent means false, so stored profiles keep working). The console ticks it for new profiles and shows the name. It comes from the policies of the machine's device group (the platform's default group when there is none) when the machine asks for its answer file, so a later change of the policy needs no change of the profile. When no policy makes an administrator, the install makes none and says so in its events.

- **Linux:** the installer makes the account locked and adds the profile's SSH keys to it. After enrolling, the agent sets the vault password.
- **Windows:** the installer makes the account as it does now, with an empty password that must be changed at the first sign-in. At enrollment the agent replaces it with the vault password and removes the "must change" mark. Until then the PC is as open as with today's profiles. The stricter choice, a random password nobody knows, would leave nobody able to sign in when enrollment fails, which is what happens with Windows 10 and 11 while the release MSI is unsigned.
- The profile page warns when the profile's group has no policy that keeps this account's password, since the account would then never get one.
- Accounts typed into a profile by hand still work.

## New and existing installations

**New: a step in the first-run wizard.** It comes after **Organization**, because the name is made from the organization's name, and is called **Device administrator and sign-in**:

| Field | Starts as | What it does |
| --- | --- | --- |
| Make a local administrator on every device | ticked | The administrator in the default Windows, Linux and FreeBSD policies |
| Account name | made from the organization's name, can be changed | Checked while typing: at most 20 characters, letters, digits and hyphens, not a reserved name. It follows the organization's name until somebody changes it here |
| Disable the built-in Windows Administrator | ticked | `disable_builtin`; can't be ticked without the first field |
| Let people sign in with their MyDM username | ticked | `desktop.user_signin@1` in the default Windows and Linux policies |

The step says in a sentence each where the password is kept and that console accounts can't sign in on devices. The review lists the four choices.

The wizard runs before the signing keys exist, so it can't publish a policy. The choices are stored in the same transaction as the wizard's other answers, and the setup step `default_policies`, which waits for the keys, puts them into the first version of each default policy. A request that leaves the new fields out, such as an older setup script, gets the ticked defaults. Demo mode, which has no wizard, gets them too. A server set up with the bootstrap token instead of the wizard counts as an existing one.

Choices that were unticked count as **Not now** for the upgrade wizard, so it doesn't ask again.

**Existing:** a published default policy is never changed by MyDM itself (design [Built-in default policy per platform](default-agent-policies.md)), and adding an administrator to running devices should be somebody's decision. So the upgrade wizard gets the check **Company administrator and sign-in** with **Review and publish**, also in `mydmctl`. It shows:

- the account name, which can be changed there;
- each default policy and the settings that would be added, with a tick for each; settings an admin already has are left alone;
- how many devices get them, which devices already have an account of that name, and which agents are too old for `refuse`;
- which Windows devices have the built-in Administrator enabled, with a separate tick for disabling it;
- boot profiles with a hand-made administrator, each with a choice to use the managed one instead.

Publishing makes ordinary new signed versions. **Not now** closes the check for good; the review stays reachable under Settings. Nothing changes on a device before that.

**Older agents** ignore `disable_builtin` and leave the built-in Administrator enabled. They also ignore `existing` and would take over an account of that name. The review leaves out a platform while its default group has such a device with that account, or one whose accounts aren't known, until the agent is updated or the admin ticks that they accept it.

**Rolling back** publishes the previous version. Accounts already made stay on the devices, and the vault keeps their passwords.

## Failure cases

| Case | What happens |
| --- | --- |
| No vault key yet | The account isn't made; the setting's readiness shows the missing key. The agent makes it once the key is active |
| Server out of reach | Nothing changes, the current password stays |
| The company administrator was deleted or disabled by hand after the built-in one was disabled | The next round makes it again, or reports the setting `failed`; the built-in account is enabled again until the company administrator works |
| The company name gives a reserved name | `mydm-admin` |
| The first-run wizard is finished but no keys are made yet | The choices wait with the default policies until the keys exist |
| A device user's account name equals the administrator's | Refused when the user is saved, and shown in the review for users that exist |
| A policy with higher priority manages the same account | That setting's rotation rules must win; today the order of the settings decides, so this is fixed with a test |

## Tests

Name rules with many company names; the first-run wizard with every field ticked, unticked, changed and left out, and the policies it leads to once the keys exist; policies made with and without a company name; `refuse` and `take_over` on Windows, Linux and FreeBSD, also after a crash between storing and setting the password; the built-in Administrator disabled only under its five conditions, enabled again when the setting is dropped or the company administrator stops working; the review with older agents; an unchanged install before anyone confirms; boot files of every installer. Lab runs: a network install of Ubuntu and of Windows 11 that ends with the vault password working, the built-in Administrator disabled on Windows, and a person signed in with their MyDM username.

## Decisions for the owner

Decided by the owner on 15 Dec 2026:

- The wizards suggest the name `<company>-admin`; it can be changed in both.
- Every part is optional, with its own tick.
- Both the first-run wizard and the upgrade wizard offer this, so a running server is never changed without somebody confirming it.
