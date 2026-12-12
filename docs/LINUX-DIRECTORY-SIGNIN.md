# Linux sign-in with directory accounts

People can sign in to Linux computers with their Microsoft Entra ID account, or with an account from another OpenID Connect provider such as Keycloak. MyDM doesn't do the sign-in itself. It installs and sets up a maintained sign-in client and turns it on in the system's sign-in configuration. When you drop the setting, it undoes all of that.

The setting is `linux.directory_signin@1` (contract [§39](contracts/v1.md#39-linux-sign-in-with-directory-accounts-additive-in-v1-6-dec-2026-build-step-4-of-docsdesignidentity-sso-and-sign-in-securitymd-security-review-approved-by-the-owner-6-dec-2026); design: [Linux sign-in](design/identity-sso-and-sign-in-security.md#linux-sign-in)).

<!-- toc:begin -->
**Contents**

- [Which sign-in client](#which-sign-in-client)
- [Before you start: the app registration](#before-you-start-the-app-registration)
- [Adding the setting](#adding-the-setting)
- [What the device does](#what-the-device-does)
- [Admins, SSH and sign-in screens](#admins-ssh-and-sign-in-screens)
- [Checking it worked](#checking-it-worked)
- [Taking it off again](#taking-it-off-again)
- [Troubleshooting](#troubleshooting)
<!-- toc:end -->

## Which sign-in client

| Client | Distributions | How people sign in | Notes |
| --- | --- | --- | --- |
| **Himmelblau** (recommended) | Debian, Ubuntu, Fedora, RHEL and its rebuilds, openSUSE, SLES | Entra password with MFA, then an optional PIN; any OpenID Connect provider | Debian, Ubuntu and Fedora (45) don't carry it: upload its `.deb` or `.rpm` files to the content store and list them under **Packages from the content store**. Stable releases come from Himmelblau's subscription repository; its public repository has nightly builds, signed (check `repomd.xml.asc` or `Release.gpg` and the files' SHA-256 before uploading) |
| **authd** | Ubuntu only | Entra ID, Google or OpenID Connect, with a device code or in the browser | Ubuntu 26.04 carries it; on 24.04 the device needs Canonical's authd PPA. The broker comes from the Snap Store |
| **SSSD idp provider** | RHEL 10, recent Fedora, openSUSE | A device code on another device | Needs a client secret for account lookups. Fails when the tenant blocks the device code flow. With OpenID Connect, Keycloak only |

Local accounts always come first. If the directory can't be reached, local accounts and the MyDM admin account still sign in.

## Before you start: the app registration

1. **Entra ID:** in the Entra admin center, register an app for Linux sign-in (Himmelblau's and authd's guides list the API permissions each needs) and copy its **Application (client) ID**. Himmelblau can also use its built-in default app, so the client ID is optional there.
2. **Keycloak or another provider:** create a public OpenID Connect client with the device authorization grant on. Its issuer is `https://<host>/realms/<realm>`.
3. **SSSD only:** create a client secret. It travels in the signed policy, so anyone who can read the policy sees it. Use an app that may only read users and groups.

## Adding the setting

On **Policies**, add **Sign in with directory accounts (Linux)** to a policy assigned to your Linux group:

| Field | What to put there |
| --- | --- |
| Sign-in client | Himmelblau, authd or SSSD idp provider |
| Directory | Microsoft Entra ID, or another OpenID Connect provider |
| Entra tenant / Issuer URL | `contoso.com` or the tenant ID; or the issuer exactly as the provider announces it |
| Client ID, Client secret | From the app registration (secret only for SSSD) |
| People and groups allowed to sign in | UPNs and (Entra) group object IDs. Empty means everyone in the directory (authd: only the first person who signs in). authd takes people only |
| Admin groups | Groups whose members get `sudo`, by the name the device shows (`getent group`). authd's generic OpenID Connect broker brings no directory groups (its Entra broker does), so with an issuer URL on authd this rule has no members |
| Home folder, Shell | Default `/home/%u` and `/bin/bash` |
| Sign in offline for | Days a cached password works without the directory (SSSD; Himmelblau's offline break-glass). 0 keeps the client's default |
| Sign-in screens, Allow SSH | Where directory accounts may sign in |
| Check with this account | An account the device looks up afterwards, to check the client works |

## What the device does

The agent runs these steps in every round, so the device settles on what the policy asks:

```mermaid
flowchart TD
    A[Setting arrives in the signed policy] --> B{Values pass the checks?}
    B -- no --> F1[failed: nothing changed]
    B -- yes --> C{Distribution and client supported?}
    C -- no --> U[unsupported]
    C -- yes --> D[Install packages: content store first, then the distribution]
    D --> E[Write the client's configuration]
    E --> G[NSS and PAM on with pam-auth-update, authselect or pam-config]
    G --> H[Block directory accounts in sshd and unlisted sign-in screens]
    H --> I[sudo rule for admin groups, checked with visudo]
    I --> J[Enable and restart the client's services]
    J --> K{Service runs and the check account resolves?}
    K -- yes --> OK[applied or compliant]
    K -- no --> F2[failed with the reason, tried again next round]
```

Every file it writes starts with `# Written by the MyDM agent (linux.directory_signin@1)`. MyDM remembers what each file held before, so it can put it back. It never edits the shared PAM files (`common-auth`, `system-auth`) by hand. On SSSD, it refuses to touch an SSSD configuration it didn't write.

## Admins, SSH and sign-in screens

- **Admin groups** get a rule in `/etc/sudoers.d/mydm-directory-signin`, the same mechanism as [temporary admin rights](WINDOWS-LINUX.md#temporary-admin-rights). `visudo` checks the rule first, so a rule sudo would refuse never goes live.
- **SSH** stays closed to directory accounts unless **Allow SSH** is on. The same goes for each sign-in screen not listed. A short block in that service's PAM file (`/etc/pam.d/sshd`, `gdm-password`, `sddm`, `lightdm`, `login`) lets only accounts in `/etc/passwd` through. Local accounts are not affected.

## Checking it worked

- The setting's state on the device page: **Applied** or **Compliant**, or **Failed** with the reason.
- The device's inventory, section **Directory accounts**: the client, its version, whether it runs, how many accounts come from each source, and a table of every account with a home folder (name, source as a label: **Local**, **MyDM sign-in** or the directory client, uid, home folder), local or from the directory.
- On the device: `getent passwd <name>@<domain>` resolves the account, and the sign-in screen accepts it.

## Taking it off again

Remove the setting from the policy, or unassign the policy. In the next round the agent:

1. removes the sudo rule and the PAM blocks;
2. turns the PAM profile off, or selects the earlier authselect profile again;
3. takes the client out of `/etc/nsswitch.conf`;
4. puts the configuration files back, and disables the services it turned on;
5. with **Remove the packages** on (the default), removes the packages and snaps it installed.

Directory accounts' home folders stay. Switching to another client does the same for the old one first.

## Troubleshooting

| Detail shown | What to do |
| --- | --- |
| `this Linux distribution isn't supported` | Use one of the distributions in the table above |
| `authd is for Ubuntu only` | Pick Himmelblau or SSSD on that device's group |
| `no pam-auth-update profile … carries pam_himmelblau.so` | The PAM package is missing; check that `pam-himmelblau` installed (Debian, Ubuntu) |
| `/etc/sssd/sssd.conf is already configured` | The device already uses SSSD for something else, such as Active Directory. MyDM leaves it alone; use Himmelblau there |
| `himmelblaud is not running` | `journalctl -u himmelblaud` on the device; usually the tenant or client ID is wrong |
| `<account> can't be looked up` | The directory isn't reachable, or the account isn't allowed. Check the check account and the allowed groups |
| `visudo refused the admin rule: …` | A group name sudo can't read; use the name `getent group` shows. visudo's own reason follows the colon |
| Sign-in says `PAM_ABORT: Network outage detected` | himmelblaud couldn't reach the issuer when it started and is working offline. Once the provider answers, `systemctl restart himmelblaud himmelblaud-tasks` on the device, or wait for it to notice |
| Himmelblau logs `Authenticated user … does not match requested user` (OpenID Connect) | The provider accepted the password, but the name typed doesn't match the account in the token. The agent tells Himmelblau to take the account name from the `upn` claim, then `email`, then `preferred_username` (`oidc_account_id_claims`); sign in with that name, and with Keycloak add a `upn` claim (a user property mapper from `email`, also in userinfo) to the client |
