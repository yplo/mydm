# The web admin console

The console is served by the server at `https://<server>/` (port 8080 in the lab) and uses only the
public admin API (`/api/v1`), so anything it does can also be scripted.

<!-- toc:begin -->
**Contents**

- [Signing in](#signing-in)
  - [Signing in as another account (Owner or Admin)](#signing-in-as-another-account-owner-or-admin)
  - [The emergency account (Owner)](#the-emergency-account-owner)
  - [Confirm it's you](#confirm-its-you)
  - [Setting up single sign-on (Owner)](#setting-up-single-sign-on-owner)
  - [Single sign-on for web apps](#single-sign-on-for-web-apps)
  - [Signing in silently on managed devices](#signing-in-silently-on-managed-devices)
- [The save bar](#the-save-bar)
- [Pages](#pages)
  - [How a page works, and who may do what](#how-a-page-works-and-who-may-do-what)
  - [Copying values](#copying-values)
  - [On a phone or tablet](#on-a-phone-or-tablet)
  - [Home page](#home-page)
  - [Devices](#devices)
  - [Rename a device](#rename-a-device)
  - [Name devices by themselves](#name-devices-by-themselves)
  - [Let a device back in](#let-a-device-back-in)
  - [Serial number and hardware name](#serial-number-and-hardware-name)
  - [Tell the person, or lock, after a long time without contact](#tell-the-person-or-lock-after-a-long-time-without-contact)
  - [Device users](#device-users)
  - [User groups](#user-groups)
  - [Compliance](#compliance)
  - [Security tools](#security-tools)
  - [Admin rights](#admin-rights)
  - [Scripts](#scripts)
  - [Groups](#groups)
  - [Policies](#policies)
  - [Admin Templates](#admin-templates)
  - [Enrollment](#enrollment)
  - [Waiting devices](#waiting-devices)
  - [Network boot](#network-boot)
  - [Sites](#sites)
  - [Apps](#apps)
  - [Web apps](#web-apps)
  - [App updates](#app-updates)
  - [Driver updates](#driver-updates)
  - [App control](#app-control)
  - [Package browser](#package-browser)
  - [Keys](#keys)
  - [Keys in the server's environment](#keys-in-the-servers-environment)
  - [Certificate authorities](#certificate-authorities)
  - [Blocking a revoked CA](#blocking-a-revoked-ca)
  - [Code signing](#code-signing)
  - [Access](#access)
  - [Roles](#roles)
  - [API documentation](#api-documentation)
  - [Audit](#audit)
  - [Updates](#updates)
  - [Settings](#settings)
  - [Your account](#your-account)
  - [About](#about)
<!-- toc:end -->

## Signing in

![The sign-in page with the helpdesk contact](images/console-signin.png)

**With a MyDM account:** enter your username and password, then the 6-digit code from your
authenticator app (or a hardware token code, or a recovery code). The first time, the console shows a
QR code to scan with your authenticator app (or a key to copy into it) and then gives you 10 recovery codes;
**Copy the codes** and keep them safe. Owners
create accounts under **Settings → Console accounts** and can reset one (new password, second steps set
up again), **Edit** one (name, role, device groups, security key required; a new role or scope signs
the person out), disable or **Delete** one, or import many from a CSV file (columns `username`,
`role`, optional `name`, `device_groups` separated by `;`, `require_security_key`): the console first
checks the file and shows what it would create, then creates the accounts and shows each first
password once. The last enabled Owner account can't be demoted, disabled or deleted. Both forms ask for the password twice and only save once the two match. Ten wrong attempts lock an account for 15 minutes.

**Security keys and passkeys (FIDO2/WebAuthn, including older U2F keys):** under **Your account → Your
sign-in steps → Add security key**, touch the key (or use Windows Hello, Touch ID or a phone
passkey). From then on **Use my security key** signs you in. Accounts created with "require a
security key" can only sign in with their key once they have one. The server must know the
console's address (`MDM_CONSOLE_URL`); open the console at that address (in the lab
`http://localhost:8080`, not `127.0.0.1`).


Once single sign-on is set up, click **Sign in with single sign-on**: you sign in at your identity
provider (any OIDC or SAML 2.0 provider: Keycloak, Authentik, Entra ID, AD FS, Okta…) and come back with a 12-hour
session. Your role comes from your groups there. You can always sign in with a **token** instead (the
bootstrap token from `MDM_ADMIN_TOKENS` if the server has one, or an API token). A link you open in a new tab or window uses the
session of the console tab that's already open, so you don't sign in again. The session is never saved to disk:
once every console tab is closed, the browser is signed out. **Sign out** ends the session on the server and in every
console tab that uses it. A tab where you are signed in as another account keeps that to itself: new tabs open as you.

**Automatic sign-out.** The console signs you out by itself in two cases, and warns you shortly before (setting
**Sign-out warning**, `auth.idle_warn_minutes`, default 2 minutes):

- **Idle timeout** (`auth.idle_minutes`, Owner, default 30 minutes; 0 turns it off): when you haven't clicked, typed,
  scrolled or touched any console tab for that long. The console's own background refreshes don't count, so a tab
  left open on a busy page still signs out. The warning has **Stay signed in**; any click or key press in a
  console tab does the same.
- **Session length** (`auth.session_hours`, Owner, default 12 hours, up to 168): a fixed limit counted from when you
  signed in. It can't be extended: the warning asks you to save your work, and **Sign in again now** takes you
  straight to the sign-in page.

These settings are under **Settings → Sign-in and protection**. All your console tabs follow the same timer and sign out together; the
sign-in page then says why. The server applies the same limits by itself, so an API call with an old session is
refused too. While you are signed in as another account the idle timeout still applies, and the session ends when
that account's time is up, as described below. API tokens and the bootstrap token have no idle timeout.

**Without a second step:** where two-step sign-in is optional (setting **Require two-step sign-in** off), the console
offers to set one up after the password and you can skip it. Tick **Don't ask me again** before skipping and your
account is no longer asked. You can still set one up at any time under **Your account**. If an Owner makes two-step
sign-in required, you are asked again and can't skip; a password reset also brings the question back.

### Signing in as another account (Owner or Admin)

To see the console as another admin sees it, for example when they miss a page or a device group:

1. Open **Settings → Sign in as another account** and press **Sign in as** beside the account. Owners also find the
   button under **Settings → Console accounts**. A reason is optional and goes into the audit log.
2. The console opens with that account's role and device groups. A banner on every page says whose account it is and
   when it ends.
3. Press **Return to my account** when you're done. It also ends by itself after an hour (setting
   **auth.impersonation_minutes**, up to 8 hours; 0 turns the feature off), when you sign out, or when that account
   is changed, disabled or deleted.

You never see or use the other person's password or second step. What you do is real and is in the audit log under
**your** name, with the account you used in `acting_as`. While signed in as someone else you can't change accounts,
roles, API tokens, single sign-on or your own sign-in steps. Owners can use every account; Admins every account except
those of Owners and other Admins. Nobody can use an account that reaches device groups theirs doesn't. It doesn't work
with a token or the emergency account, and only for console accounts: people who use single sign-on have no account here to choose.

### The emergency account (Owner)

The way back into the console when nobody can sign in with their own account: single sign-on is down, every
Owner lost their second step, or the only Owner left. It is just a password, kept on paper or in a file, that
signs in as Owner. Make it before you need it.

1. Under **Settings → Console accounts → Emergency account**, press **Make the emergency account** and type a
   password of at least 16 characters, for example four unrelated words. Spaces and dashes don't count, and MyDM
   refuses passwords that are easy to guess. **Make a strong one for me** fills in a random one, which is safer.
2. [Confirm it's you](#confirm-its-you) with your **own** second step. The emergency account itself never has one.
3. **Print the sheet**, **Save as a file**, or copy the password into a password manager, and lock it away. MyDM can't
   show it again. The file is plain text that anyone can read, so whoever has it can sign in as Owner: move it into a
   password manager or onto a USB stick in the safe, and delete the copy in Downloads. On an iPhone or iPad it is saved
   to the Files app.
4. If the server still accepts a token from `MDM_ADMIN_TOKENS`, the page says so. The server needs at
   least one token there to start, so with the sheet in the safe, replace a token that people know with a new random
   one that nobody keeps, and restart the server.

**Without a token** the server starts only while somebody can sign in with a password: an enabled Owner account, this
emergency account, or on a new installation the first-run wizard. An Owner who comes through single sign-on doesn't
count, since the identity provider may be down. If nobody could sign in, the server doesn't start, and its log says to
set `MDM_ADMIN_TOKENS` to a random value of at least 32 characters. For the same reason you can't remove the emergency
account while it is the only way in.

![The emergency account under Console accounts](images/console-break-glass.png)

**In an emergency**, press **Use the emergency password** on the sign-in page and type the password from the sheet,
or press **Read from a file** and pick the saved file, then **Sign in**. The file is read in your browser and isn't uploaded.
Dashes, spaces and capital letters don't matter, and neither a username nor a second step is asked for. (The normal
form and `mydmctl` take it too, with the username on the sheet.) The session ends after one hour. Repair or make a normal Owner
account first: the emergency account can't view device passwords or recovery keys and can't give approvals.

**Afterwards** every Owner sees a warning on every page, with the time, the address and a link to what was done. It
stays until an Owner signed in with a normal account enters the reason. Then press **Replace password** and print a new
sheet or save a new file: the old password and any session opened with it end at once.

![The warning every Owner sees after the account was used](images/console-break-glass-warning.png)

- Wrong passwords never lock this account. They are in the audit log (`break_glass.sign_in_failed`), and the limits
  and bans per address apply.
- The page reminds you to replace the password after a year (setting **auth.break_glass_max_age_days**, 0 turns
  it off).
- While [a second admin approves roles and accounts](#a-second-admin-for-roles-and-accounts), the emergency account
  can't be made and its password can't be replaced. Turn that setting off together first.
- **Using a saved file again**, for example on a server you installed anew: press **Make the emergency account**, then
  **Read from a file**. The file names the address it was made for, so you can tell the files of several servers apart.
- There is one such account. It can't be edited, get a second step or another role, and doesn't count as the last
  Owner account that must stay.

### Confirm it's you

Some actions ask for your own second step again, so that nobody who finds your console open can do them: making,
replacing or removing the emergency account, viewing a device password or recovery key, resetting a person's password
or sign-in factors, and approving such a request. The form shows only what **your** account has: a code from your
authenticator app or hardware token, your security key, or single sign-on.

If your account has no second step yet, the form says so and sets up an authenticator app right there: scan the QR code,
or on the phone itself open the app or **Copy the key**, and enter the code it shows. Then wait for the app's next code,
since each code works only once, and use that to confirm. From then on your sign-ins ask for a code too. Make recovery
codes afterwards under [Your account](#your-account).

### Setting up single sign-on (Owner)

1. In your identity provider, create a confidential OIDC client with the redirect URI
   `https://<server>/api/v1/auth/oidc/callback`, and have it put the user's groups in the ID token
   (claim `groups` by default).
2. In **Settings → Single sign-on**, enter the issuer URL, client ID and secret, and map IdP groups to
   roles (optionally limited to one device group). The first matching group wins; users in none of
   them are refused, and the refusal is audited.

The client secret is stored encrypted under the server's key-encryption key and never shown again.
The server needs to reach the identity provider; on an air-gapped site that means an on-site provider.

A mapping's group is matched against the groups claim and the roles claim (`roles` by default), so
app roles of your identity provider can be mapped the same way as groups.

#### A certificate instead of the client secret

A client secret is a password that has to be copied between two systems. MyDM can use a key of its
own instead: it makes the key, the private half never leaves the server, and your identity provider
only gets a certificate. This works with Microsoft Entra ID and with any OpenID Connect provider that
supports `private_key_jwt` with a certificate or a public key.

1. Save the provider first (with a client secret, or without one).
2. Under **Client certificate**, click **Make a client key**, then **Certificate** to download it.
3. Upload the file at your identity provider. In Entra ID: **App registrations → (the app) →
   Certificates & secrets → Certificates → Upload certificate**. A provider that takes a public key
   (JWK) instead gets `public_jwk` from `GET /api/v1/oidc/client-keys`.
4. Click **Test**. Entra ID can take a few minutes to know a new certificate. Then click **Activate**.
5. Set **MyDM proves itself with** to **Client certificate** and save. MyDM asks the provider once
   more, and saves only if it accepts the certificate.

Sign-in and the group lookup in Microsoft Graph then both use the certificate. The client secret stays
stored, so you can switch back; delete it at the identity provider once you no longer want that.

The certificate lasts two years. From 30 days before it ends (**Certificates ending soon** in the
settings) the console warns on every page. To replace it: **Prepare next key**, upload the new
certificate beside the old one, **Activate**. The old key is kept so you can go back with **Activate**;
**Retire** it when all is well, and remove its certificate at the provider.

If the provider refuses the certificate, the sign-in page says so. Sign in with a local account or an
API token, and test the key or switch back to the client secret.

#### SAML 2.0

Choose **SAML 2.0** under **Protocol** on **Settings → Single sign-on** when your identity provider
speaks SAML rather than OIDC (AD FS, Shibboleth, older Okta or Entra ID set-ups). One provider is in
use at a time: saving a SAML provider replaces an OIDC one and the other way round.

1. In your identity provider, add MyDM as a service provider (relying party). Easiest: give it
   MyDM's metadata address `https://<server>/api/v1/saml/metadata` (shown on the page once SAML is
   saved). By hand: entity ID `https://<server>/api/v1/saml/metadata`, ACS (HTTP-POST)
   `https://<server>/api/v1/saml/acs`, and MyDM's signing certificate (**Certificate** under
   **MyDM's signing keys**) if it checks request signatures.
2. Have it sign the response or the assertion (or both), and send attributes for groups (`groups` by default) or roles (`roles`), the e-mail address (`email`) and
   the display name (`displayName`). A persistent or username NameID names the person, unless you
   name a **User ID attribute**.
3. In MyDM, enter the identity provider's metadata address (MyDM reads it again every day; it must
   be `https://`, or `http://` only on loopback) or paste its metadata XML, adjust the attribute
   names, and map groups or roles to MyDM roles as for OIDC. **Person is keyed by** →
   **Entra ID tenant and object ID** names Entra people by tenant and object ID as for OIDC.

MyDM starts every sign-in itself (no sign-ins started at the identity provider) and refuses an
answer that isn't signed by a certificate from the metadata or pasted under **Extra identity
provider certificates**, that answers another request or comes twice, that is meant for another
audience or address, or whose times are off by more than two minutes. Refusals are audited
(`saml.response_refused`). Step-up for viewing secrets asks the identity provider to sign the person
in again (`ForceAuthn`).

**Certificate changes.** The identity provider's: the table lists each certificate with its expiry
(red when less than 30 days are left). Its metadata usually lists the next one before the switch,
and MyDM accepts every listed certificate; with pasted metadata, add the next certificate under
**Extra identity provider certificates**. MyDM's own: **Prepare next key** puts the next certificate
into MyDM's metadata; once the identity provider knows it, **Activate** it and **Retire** the old one.
If assertions are encrypted, import the new certificate for encryption too before you retire the old
key: answers encrypted to the old one open only until then.

**Encrypted assertions.** MyDM opens them with the key under **MyDM's signing keys**; they must be
signed as well. **Encrypted assertions** on the page has three choices:

| Choice | What it does |
| --- | --- |
| Accept them when they come (default) | Encrypted and plain assertions both work |
| Offer MyDM's certificate in its metadata | The same, and MyDM's metadata lists the certificate for encryption. An identity provider that reads the metadata by itself may start encrypting at once |
| Require them, refuse plain ones | Plain assertions are refused. Choose it only after an encrypted sign-in worked, and keep a local Owner account or the emergency account at hand |

MyDM takes AES-GCM, and AES-CBC only when the **whole response** is signed; the key must be encrypted
with RSA-OAEP (not RSA 1.5). First download the active key's **Certificate** on the page, then:

- **Microsoft Entra ID** (encrypts with AES-256-CBC): in the Entra admin center open **Enterprise
  applications**, your app, **Single sign-on**, edit **SAML Certificates** and set **Signing option**
  to **Sign SAML response and assertion**. Then open **Token encryption**, **Import certificate**,
  choose the file, and in the certificate's menu choose **Activate token encryption certificate**.
- **AD FS** (encrypts with AES-256-CBC): first have it sign the response too, in PowerShell on the AD
  FS server: `Set-AdfsRelyingPartyTrust -TargetName "MyDM" -SamlResponseSignature MessageAndAssertion`.
  Then **AD FS Management → Relying Party Trusts → MyDM → Properties → Encryption → Browse**, choose
  the file. AD FS checks the certificate's revocation; MyDM's is self-signed, so if sign-ins fail
  there, add `-EncryptionCertificateRevocationCheck None` with the same command.
- **Keycloak**: open the client, turn on **Sign documents** under **Settings**, then **Keys → Encrypt
  assertions** and import the certificate (PEM). Where your version offers a choice of algorithm, take
  AES-256-GCM with RSA-OAEP.

Sign in once in another browser window before you close this one. The reason for a refusal is in the
audit log (`saml.response_refused`).

#### Microsoft Entra ID (Microsoft 365)

1. In the Entra admin center, **App registrations → New registration**: a single-tenant app, platform
   **Web**, redirect URI `https://<server>/api/v1/auth/oidc/callback`. Under **Certificates &
   secrets** add a client secret, or upload
   [MyDM's certificate](#a-certificate-instead-of-the-client-secret).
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
keeps `sub` until you change **Person is identified by** to **Entra tenant and object ID** (or
`PUT /api/v1/oidc` with `"subject_mode": "entra_oid"`; **Subject claim** / `"sub"` switches back).
Changing it makes everyone who signed in before a new person to MyDM, so do it before people use
single sign-on, or expect to match their accounts again. **App roles claim** names the claim that
carries app roles (default `roles`).

**Too many groups (group overage).** When a person is in more than about 200 groups, Entra leaves
the groups out of the token. MyDM then reads them from Microsoft Graph with the app's client secret
or certificate: give the app the **Microsoft Graph → Application permission → GroupMember.Read.All** and grant admin
consent. With neither such a person is refused with a message saying so; map app roles
instead, or set one of them and the permission. Nested groups count. The audit entry of each sign-in says
whether the groups came from the token or from Graph. The same app registration can check people's
groups every day ([User groups](#checking-groups-every-day)). Under **Microsoft Graph (group overage)**:
**Graph tenant ID** (read groups only for tokens of this tenant; empty for any tenant,
`graph_tenant_id` in `PUT /api/v1/oidc`) and **Graph address** (default
`https://graph.microsoft.com`; national clouds use their own Graph address, `graph_base_url`).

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

Owners can also make their own roles: see [Roles](#roles).

### Single sign-on for web apps

MyDM can be the identity provider of your web apps (Grafana, GitLab, Nextcloud, anything that speaks
OpenID Connect). People sign in once, with the MyDM password they use on their devices and an optional
second factor, and every app you registered lets them in. It is off until an Owner turns it on, and
separate from single sign-on **to** this console ([above](#setting-up-single-sign-on-owner)).

1. Under **Settings → Single sign-on for web apps** set **Single sign-on source** to MyDM. The server
   needs its browser address in `MDM_CONSOLE_URL` (with `https://`) and `MDM_KEK`.
2. Under **Settings → SSO apps** choose the kind of app, its name and its host name. The template fills
   in the addresses; check the redirect address, because sign-ins go back only to exactly that one.
3. Pick **who may use it**: every device user, or device groups. A person counts through the groups of
   the devices assigned to them. Nobody can sign in until you choose.
4. Copy the client ID and the client secret into the app. The secret is shown once. The app's page in
   MyDM lists the other values it asks for (issuer, discovery address).

People open the app, or their own page at `https://<server>/sso/account`, which lists their apps,
signed-in browsers and the apps they allowed, and where they add a passkey for web sign-ins.

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant A as Web app
  participant S as MyDM /sso
  P->>A: Opens the app
  A->>S: Sends the browser to sign in (PKCE)
  alt no session yet
    S->>P: MyDM password, then the second factor
  end
  S->>S: May this person use this app?
  S-->>A: Browser returns with a one-time code
  A->>S: Exchanges the code, proving itself with its secret
  S-->>A: Signed ID token with name, email, groups and roles
  A-->>P: Signed in
```

| To do | Where |
| --- | --- |
| Change an app's secret without an outage | **New secret** on the app, enter it there, then **Revoke** the old one. Two work at once |
| Stop an app | Edit it and tick **Paused**. Running sign-ins end |
| Take the right to use it away | Remove the group. The app's sign-ins end; people still allowed sign in again |
| Sign a person out of everything | The person's page under **Device users**, **Web app sign-ins**, **Sign out everywhere** |
| Give roles in the app | Edit the app, **Roles in the app**: names per device group, sent as `roles` |
| Roll the signing key | **Keys for web sign-ins**: **Prepare the next key**, after 7 days **Use now**, a day later **Retire** the old one. **Replace at once** is for a leaked key and signs everyone out |

Apps that keep running after a sign-out notice it at once when they have a back-channel logout address,
otherwise when their access token ends (10 minutes by default). Owner and Admin manage apps
(`sso.apps.manage`), Helpdesk can see them and end sessions (`sso.sessions.manage`), and only roles with
`key.manage` touch the keys. Sign-ins, refused sign-ins and every change are in the audit log.

### Signing in silently on managed devices

People who signed in to their managed Windows or Linux device can open the same web apps without a
sign-in page. The device's sign-in counts for the browser, including its second factor. Edge, Chrome
and Chromium work; Firefox shows the normal page.

1. Give MyDM a second address for browser certificates, for example
   `MDM_SSO_DEVICE_URL=https://sso-device.example.org:8444` and `MDM_SSO_DEVICE_LISTEN=0.0.0.0:8444`, and
   open that port. Use a host name under the same domain as the console. Browsers must reach this address
   directly: a proxy that ends TLS would swallow the certificate.
2. The address gets its own certificate from MyDM's server TLS CA, so devices must trust MyDM's root
   (`desktop.ca_certificates@1`). To use another certificate, set `MDM_SSO_DEVICE_CERT` and
   `MDM_SSO_DEVICE_KEY`. Device certificates also need the device identity CA (**Settings → Certificates**).
3. Under **Settings → Single sign-on for web apps** turn on the silent sign-in on managed devices (Owner).
4. Publish a policy with **Sign in to work apps with the device** (`desktop.device_sso@1`). **Readiness** in
   the policy editor says what is missing on the server.

**Whose account is it?** MyDM decides from its own records, not from the name:

| Account on the device | Signed in to work apps |
| --- | --- |
| Made by [signing in with a MyDM account](WINDOWS-LINUX.md#signing-in-with-a-mydm-account) | Yes, as that person |
| Directory account `name@domain` of the person assigned to the device | Yes, as that person |
| Any other local account, `DOMAIN\name`, `AzureAD\name` | No, the normal sign-in page |

**What people see:** the tray shows **Signed in to work apps as …** with **Open my work apps** and **Sign
out of work apps**. After signing out, work apps ask again until they choose **Sign in to work apps** or
sign in to the device again. Signing out of the web apps in the browser does the same.

**When it ends:** at sign-out from the device, when another user takes the screen (it returns with the
first one), and within seconds when the person is unassigned or disabled, or the device is unenrolled or
not compliant. Open apps notice like at any other sign-out. If a device loses its connection before it can
report a sign-out, the session ends after the idle time (**Settings**). An admin ends it on the person's
page under **Web app sign-ins**; it then stays ended until the person's next sign-in to the device.

**Second factors:** a code or security key used at the device's sign-in or unlock counts for apps that
always ask for one. A person who has a second factor but signed in to the device without it is asked for
it once in the browser (**Second factor** setting). If the device was offline when the factor was used,
only the device checked it. Each app accepts that unless you untick **Accept a second factor that only the
managed device checked**.

Good to know:

- On shared computers, also turn on **Remove the certificate when the person signs out**. The server
  refuses the certificate at once; the key itself is deleted at that person's next sign-in.
- On Linux the key is kept in software in the person's browser key store, and `certutil` is needed
  (`libnss3-tools` or `nss-tools`). Chromium from a snap has its own store and shows the normal page.
- If another policy file on Linux already sets `AutoSelectCertificateForUrls`, the setting is reported
  as failed and nothing is changed: add MyDM's entry to that file yourself.
- Browsers may ask once for access to the local network when the console is on a public address and the
  certificate address on a private one.

## The save bar

While a page holds changes you have not saved (or, for a policy, not published), a bar stays at the
bottom of the window however far you scroll. It names what you changed and how many changes there
are, and holds **Discard changes** and the page's save buttons. The result of saving, or the reason
it was refused, shows in the same place.

**Show changes** lists every change before you save it: the field, its value now and its new value.
Passwords, passphrases and client secrets show only that they change, never their text. For a policy
the list compares the editor, or its saved draft, with the latest published version, so it is what
the next version will change. **Discard changes** goes back to the last saved draft or version.

The bar is on the policy editor, the Settings page (also a device group's own agent timing), single
sign-on, a device user's details, web apps, an app's update rules and compliance actions. Forms you
open to add or edit one entry keep their own **Save** and **Cancel**.

## Pages

The navigation on the left is a tree of six areas, and shows only what your role may use:

| Area | Pages |
| --- | --- |
| **Devices** | All devices, Groups, Enrollment, Network boot (Machines, Hardware, Enrollment codes, Boot profiles, Boot images), Scripts |
| **People** | Device users, User groups, Admin rights, Settings sync |
| **Policies** | All policies, Admin Templates |
| **Apps** | Catalog (all apps, waiting for approval, behind in a group, rollout paused, App Store requests, on devices), Feeds, Games, Web apps, App control (Lists, Training, Events, Requests, Quiet reporting), Agent packages, Driver updates |
| **Security** | Compliance (Profiles, By framework, Services, Evidence, Actions, Import), Security tools, Audit log |
| **Settings** | Everything you configure, with [a tree of its own](#settings) |

Clicking an area opens it at its first page; the arrow beside it opens or closes it without leaving the
page you are on. A number beside a page counts what waits for an admin there (machines at the boot menu,
app control requests). Above each page's title you see which area it is in. Every page has its own
address, so you can bookmark or share it, and addresses from before the tree still work.

Pages with many parts have a second tree beside their content: [Settings](#settings), [a device](#devices)
and [Groups](#groups), each with a search box above it.

At the bottom of the navigation you pick the theme (follow the system, light or dark) and the language;
your name opens **Your account**, and **About** sits below it. QR codes stay black on white in the dark
theme too, so phones scan them from any screen.

Long lists are paged. Under a list are **Previous** and **Next** and the page numbers: the first two, the
last two and the current page with its neighbours, such as 1 2 … 9 10 11 … 19 20. A phone shows fewer of
them. **Rows** picks 25, 50, 100, 500 or 1000 rows per page, and each list remembers its choice in your
browser. Searching a feed that MyDM holds no copy of shows only the pages up to the next one, because the
feed doesn't say how many results it has.

Refreshing the window keeps you where you were: the same page of a list, tab, filter and search, and the same
part of a policy. **Back** does too. A copied link opens the same page, tab and filters, but leaves out what you
typed in a search box. Changes you haven't saved are still lost when you refresh.

Where rows can be ticked (**All versions** of app updates, suggested apps in App control, the package
browser), your selection stays while you move between pages. A bar shows how many rows are selected and how
many of them are on other pages, with **Clear**. The checkbox in the table's header ticks the page you see;
once the whole page is ticked, **Select all … matching** ticks every row the filters match (in the package
browser up to 200, the most that can be tracked at once). Changing a filter in **All versions** clears the
selection. An action covers the whole selection, and asks first when that reaches beyond the page you see;
approving many versions that way leaves out those already decided, withdrawn or without a package yet.

### How a page works, and who may do what

The **info icon** beside a page's title opens a diagram of what the page is for, from the first step to the
last: how an app gets tracked and approved, how a device is enrolled, how a policy reaches devices, and so
on. The home page, **Security tools** and the **Audit log** have none.

- A **green** box is a step you can do.
- A **red, dashed** box is one you can't. It names the roles that can.
- A **grey, rounded** box happens without an admin: the server, the device or the person using it does it.

Below the diagram the same steps are listed with a sentence each, the permission your role lacks, every role
that can do it, and a link to the page where it is done. If your account is limited to some device groups,
steps that affect every group say so.

The diagram reads your role and all other roles, custom ones too, from the server. So every console account
can see what roles exist and what they allow, but not who has them. `mydmctl roles rights` prints the same.

![How apps get tracked and approved, as an App manager sees it](images/console-process-apps.png)

![What happens when ransomware is suspected, as Helpdesk sees it](images/console-process-ransomware.png)

### Copying values

Values you often need elsewhere have a small copy button beside them: host and user names, serial numbers,
asset tags, network addresses, IDs, fingerprints, and every password, token or code the console shows. In lists
the button appears when you point at the cell or reach it with the Tab key. On a phone, open the device or person
to copy from its page. Shortened fingerprints are copied whole. The console confirms with the field's name, never with the
value, and says so when the browser refused to copy.

A stored password still has to be shown first, with your second step where it asks for one, and viewing it is
recorded as before. A copied password stays on your clipboard until you copy something else.

### On a phone or tablet

The console works in a phone's browser too; nothing needs installing and every page is there.

- The navigation is behind the menu button at the top left. Picking a page, tapping beside the menu
  or Escape closes it.
- Lists show one card per row: the name first, then each value with its column's name.
- The neighbouring pages of the same area are a strip of tabs above the page.
- The trees of **Settings**, a device and **Groups**, and the settings of a policy, fold behind a button above the page.
- Tabs scroll sideways, and dialogs open from the bottom of the screen.
- A diagram behind an info icon keeps its size: move it with your finger.

On a tablet or in a narrow window tables stay tables; one that is too wide scrolls sideways by itself.

| Menu | Devices | Apps | Add to a policy |
| --- | --- | --- | --- |
| ![The menu on a phone](images/console-phone-menu.png) | ![The device list on a phone](images/console-phone-devices.png) | ![The app catalog on a phone](images/console-phone-apps.png) | ![Adding an app to a policy on a phone](images/console-phone-add-to-policy.png) |

### Home page

The console opens on **Devices → Overview** (`#/dashboard`): how many devices there are, how many
are compliant or not by their last policy report, how many report nothing yet (never counted as not
compliant), how many weren't seen for a while (**Settings → Enrollment and devices → Not seen for**,
default 7 days) and how many were never seen since they enrolled: pending enrollments and devices
that never synced, which is normal right after an enrollment and not a fault. Below, the devices by platform and
by their last report, and each compliance profile's rate per platform and per device group; Windows,
Linux and FreeBSD devices that report no profile result are named apart. Everything counts only the
devices in your device groups, and the page needs the permission to view devices. The trend over
time is under **Compliance → Over time** (see [Compliance](#compliance)).

Figures at 0 are hidden, except the total number of devices.

Every figure opens what it counts. A device tile, a platform row and a row of
**Last policy report** (Pending too) open **All devices** filtered to exactly those devices, so the
list's total is the number you clicked: the server applies the same rules as the home page. A
compliance profile row opens **Compliance → Profiles** with that profile's row for that platform
open, showing its failing rules. The whole tile or row is the link: click or tap anywhere on it, or
reach it with Tab and press Enter.

**Needs attention** sits under the figures. Each tile opens the page that lists the same items, and
each shows only when it has something to review and you may open that page. With nothing to review
the section says **Nothing needs your attention**, which covers only the pages you may open; if you
may open none of them, the section is left out.

- **Certificates and keys** (permission to view keys): certificate authorities in use that end
  within **Warn before a certificate authority ends**, active signing keys that end within **Warn
  before a signing key ends** (default 60 days), certificates of the server itself that can't be
  renewed or come from files and end soon, and device, edge and staging certificates ending
  soon or ended. They come from the same certificate health as **Settings → Certificate
  authorities** and **Signing keys**. [Keys in the server's environment](#keys-in-the-servers-environment)
  past their lifetime have a tile of their own.
- **Approvals waiting**, one tile per kind, each with the permission of its own list: admin rights
  requests (**People → Admin rights**), password views waiting for a second admin (**Devices →
  Password views to approve**, permission to view admin passwords), App Store requests (**Apps →
  Catalog → App Store requests**), app control requests (**Apps → App control → Requests**), settings changes waiting for
  a second Owner (top of **Settings**), changes of roles and accounts waiting for a second Owner
  (**Settings → Roles**) and script versions waiting for a second admin (**Scripts**,
  permission to approve scripts). Requests bound to a device count only devices in your groups.
- **Commands failed** within **Settings → Enrollment and devices → Failed commands shown for**
  (default 7 days): commands a device ran and that failed, or refused. Commands an older agent
  doesn't know are unsupported and never counted. **Devices → Failed commands** lists them, newest
  first (`mydmctl devices failed-commands`).

### Devices

The figures at the top count all devices, the compliant and non-compliant ones, and those not seen
for a day. Below them, all enrolled devices with serial number, asset tag, platform, group, management mode, compliance and
last check-in. Search by name, serial, asset tag or IMEI. Retired devices (unenrolled, wiped or
replaced by a new enrollment of the same hardware) are hidden.

Filter the list by **Group**, **Platform**, **Last policy report** (Compliant, Not compliant, Pending, or Not
reporting when the device sent none), **Last seen** (within or beyond **Settings → Enrollment and
devices → Not seen for**, or never), devices without a user, devices whose downloads wait and devices
without compliance profile results. The
filters are part of the page's address (for example `#/devices?compliance=non_compliant&platform=windows`),
so a link, a bookmark, a reload and **Back** keep them. Each active filter is named above the list
with a **×** that clears it; the figures at the top then count only the filtered devices. Those
figures open the list too: **Compliant**, **Not compliant** and **Not seen for** add their own filter
to the ones set (**Not seen for** uses the same setting as the home page). Other pages open the list
with filters of their own (the Services and Security tools figures below, and **In sync**, **Not yet applied** and **Not reported** on a group's Effective policy tab); they are named and
cleared the same way.

Across the console a number that counts devices, results or other things opens the list of exactly
those things, and the name of a device, group, policy, app, person or script opens its page. A name
or number stays plain text where your role can't open that page, and for something deleted. In a
table whose rows open something when clicked, the name is a real link too, so Tab, Enter, a middle
click and **Open in new tab** work. The device page shows the serial
number, IMEIs (every SIM slot) and the asset tag: read from the device's firmware where set, or
typed in by an admin (**Edit**), which then wins.

Click a device for its page. The commands (sync, lock, restart, message and so on) are at the top; below
them a tree lists the device's sections, with **Find on this device** above it. Only sections that fit the
device and your role are there:

| Group | Sections |
| --- | --- |
| **Status** | Overview (details and the commands sent), Settings on the device (the per-setting report), Effective policy (every setting the device should hold, the policy and version it comes from and what it overrode, see [Effective policy](#effective-policy)), Compliance, Inventory |
| **Security** | Security tools, Windows services, App control |
| **People and accounts** | User sign-in (accounts and sign-in factors), Local accounts (password reset; on Android, Passcode reset), Temporary admin rights, Settings sync |
| **Passwords and codes** | Local admin passwords (show with a reason and a fresh second factor, rotate now, version history, rollback warning; on Android, Credential vault), BitLocker recovery keys, Offline and break-glass codes |
| **Actions** | Scripts, Reinstall from the network |

Each section has its own address (`#/device/<id>/inventory`), so you can send a colleague straight to it.

#### Removal requests

People can ask, on their device, to take it out of management: from the tray menu on Windows and Linux,
from the status screen on Android, or with `mydm-agent request-removal` (also on FreeBSD). Nobody can
until a policy has the setting **Removal requests**. There you also write instructions, such as where to
hand the device in, and choose how long the device warns before it leaves (5 minutes by default).

Requests wait under **Devices → Removal requests**; the menu shows how many. An open one is also at the
top of the device's page. You need the permission to wipe devices (`device.wipe`, the Admin role or
higher) to decide:

- **Approve** sends the same signed command as **Unenroll**, with the same choices for Windows and Linux.
  The device tells the person, waits, and leaves.
- **Decline** with a note the person sees. They can ask again after 24 hours.
- **Take approval back** works until the device has left.

Requests from personal phones can be approved automatically (**Who decides** in the setting). Every other
device always waits for an admin. The states and what moves a request between them are in the
[design](design/removal-requests.md#life-of-a-request).

![Devices](images/console-devices.png)
![Device detail](images/console-device.png)

The **User** column shows whom each device is assigned to; the search also finds devices by the
user's name, username or email, and **Only devices without a user** lists the ones nobody has yet.
On the device page, **User** links to the person; **Assign** or **Change** picks one by search, and
**Remove** unassigns the device.

**Local accounts** on a Windows or Linux device page lists the accounts of people on that device and
resets a forgotten password. **Reset password** asks for a reason and your own fresh second factor,
then shows a temporary password **once**: read it out to the person after checking who they are. They
must choose their own at the next sign-in. The list below shows each reset: **Waiting for the
device**, **Set on the device**, **Changed by the person**, **Ran out unused** (after 24 hours by
default the device replaces it with one nobody knows), **Failed** with the reason. A device that is
offline gets it when it is back, within 7 days; MyDM doesn't store the password, so if it is lost,
reset again.

- **Administrator accounts** wait for a second admin, who approves on the same page with their own
  second factor; then you press **Send now**. Turn this off under Settings, **Second admin for
  administrator accounts** (Owner).
- **Also reset the person's sign-in factors and recovery codes** does both in one step, for someone who lost the
  phone and forgot the password (needs the right to reset sign-in factors too).
- **Not here:** accounts the credential vault manages (rotate them there), Microsoft accounts and
  accounts from Entra ID, a domain or another directory (reset them at the identity provider), and
  the person's MyDM password (Device users).
- **What the person loses:** passwords saved in Windows and files encrypted with EFS were protected
  by the old password and can't be opened after a reset; on Linux the login keyring keeps the old
  password.
- **Android:** fully managed phones have **Reset passcode** instead. It removes the passcode and asks
  for a new one; until then anyone holding the phone can open it.

Owner, Admin and Helpdesk can reset (permission `device.password_reset`); every step is in the audit
log, without the password. Devices with an older agent say so instead of listing accounts. States:
[design](design/remote-unlock-and-password-reset.md#as-built-online-reset).

### Rename a device

**Rename** on a device's page gives it a name of your own, up to 64 characters. The name shows everywhere
in MyDM and stays when the device reports in again. The overview then also shows **Name on the device**, the
one it reports, and search finds the device by both. Leave the name empty to go back to the reported one.
Owners, Admins and Helpdesk can rename devices.

On Windows, Linux and FreeBSD, tick **Also change the computer's own host name** to rename the computer
itself:

- Use letters, digits and hyphens: at most 15 characters on Windows, 63 on Linux and FreeBSD.
- Windows uses the new name after a restart. Tick **Restart the PC as soon as its update schedule allows**
  or let the person restart later. Linux and FreeBSD use it at once.
- The device does it at its next sync. The result is under **Commands** on the overview.
- MyDM leaves some computers as they are and says why in the result: PCs in an Active Directory domain,
  computers with a Kerberos keytab, Kubernetes nodes and Proxmox VE hosts.
- If the box can't be ticked, update the device's agent first.

An Android phone's own name can't be changed from MyDM; only the name shown here changes.

### Name devices by themselves

MyDM names new devices by the initials of their user and their model, such as *ML-Pixel-9*. This **default rule** is on from the
start and covers every device whose policies have no naming rule. Under **Devices → Device naming** you can change
its template, turn it off, and see every rule with its devices.

To name some devices differently, give their group a policy with the setting **Device naming**. Under
**Policies → Start from a template** there is a ready-made one for each of these, or write your own template:

| Ready-made | Template | Example |
| --- | --- | --- |
| Initials and model | `{initials}-{model}` | ML-Pixel-9 |
| Initials and serial number | `{initials}-{serial:6}` | ML-3K2A91 |
| Organization, department and serial number | `{org}-{dept}-{serial:6}` | EXA-FIN-3K2A91 |
| Team, initials and model | `{team}-{initials}-{model}` | SAL-ML-Pixel-9 |
| Model and serial number | `{model}-{serial:6}` | Latitude-7440-3K2A91 |
| Platform and serial number | `{platform}-{serial:8}` | Windows-7F3K2A91 |
| Department and number | `{department}-{n:3}` | Finance-007 |
| Group and number | `{group}-{n:3}` | Sales-012 |
| Asset tag | `{asset}` | A-1042 |
| Initials and model, upper case | `{upper}{initials}-{model}` | ML-PIXEL-9 |
| Initials and model, lower case | `{lower}{initials}-{model}` | ml-pixel-9 |
| Initials, maker and short model, lower case | `{lower}{initials}-{maker}-{shortmodel}` | ml-dell-7440 |
| Model and serial number, upper case | `{upper}{model}-{serial:6}` | LATITUDE-7440-3K2A91 |
| Model and serial number, lower case | `{lower}{model}-{serial:6}` | latitude-7440-3k2a91 |
| User and model | `{user}-{model}` | Mei-Lin-Pixel-9 |
| Username and model | `{username}-{model}` | mei.lin-Pixel-9 |
| User and platform | `{user}-{platform}` | Mei-Lin-Windows |

- On a new installation the [built-in default policies](#built-in-default-policies) carry the setting too, so devices
  in the default groups follow those, not the default rule.
- Choose from the suggested templates or type your own, on the page and in the policy editor alike. Both show
  example names for a made-up laptop and phone.
- In a policy, turn off **Name devices by themselves** to keep the default rule away from a group.
- The preview shows what the devices would be called. A device that waits says what for, such as its user.
- New devices are named within a minute. Those already enrolled keep their names until you choose
  **Preview and apply → Rename these devices**.
- `{initials}` is the first letter of each part of the user's name. Prefer it to `{user}` and `{username}`: a
  computer's name is visible to others on the network, and a full name shows who uses it.
- `{org}`, `{dept}` and `{team}` are short forms of your organization, the user's department and the device group:
  *Human Resources* becomes *HR*, *Finance* becomes *FIN*. Choose your own under
  **Settings → Branding → Short names**, such as `Human Resources = PEOPLE, Example Pte Ltd = EX`.
- `{maker}` and `{shortmodel}` are short forms of the maker and model: *ASUSTeK COMPUTER INC.* becomes *ASUS*,
  *ROG Flow Z13 GZ302EA_GZ302EA* becomes *Z13*, *Pixel 9* stays. Some PCs report a name that says little, such as
  *Venus series*. Give that one a short form under **Short names** too, such as `Venus series = UM780`. Leave out commas
  in the long name: *VMware, Inc.* is `VMware Inc.` there.
- **A text for what is unknown:** `{initials|pc}` uses *pc* when the device has no user, so the device needn't wait for
  one. Once it has a user, its name follows. It works with every placeholder except `{n}`, and comes last:
  `{user:8:lower|pc}`.
- **No repeated beginning:** `{hostname:once}` leaves out what the name says already. `{lower}{initials}-{hostname:once}`
  makes *ml-pc1* of a computer called *PC1* and also of one called *ML-PC1*. Without `:once` the second is *ml-ml-pc1*.
- **Letters** makes the whole name upper or lower case (`{upper}` or `{lower}` at the start of the template). For one
  placeholder write `{model:upper}` or `{user:8:lower}`.
- Names have only plain letters and digits (ASCII), hyphens, dots and underscores. *Zoë* becomes *Zoe*, and other
  signs become a hyphen, also those in your template. For a user's name in another
  script the username is used instead.
- A template whose own text, serial numbers and counters can't fit is refused: 64 characters for a name in MyDM,
  15 for a Windows computer name when the host name changes too. Longer names are shortened, and the examples say so.
- A name you give a device yourself always wins. Clear it to hand the device back to the rule.
- The name follows when the device gets another user, group or asset tag. The same name twice gets `-2`.
- **Also change the computer's own host name** changes it once per device, made to fit: at most 15 characters
  on Windows, with serial numbers and counters kept whole. The rules of [Rename a device](#rename-a-device)
  apply.

Changing the default rule and applying a rule need the permissions to edit groups and to send commands (Owners and
Admins). Rules in policies need the permission to publish policies.

### Let a device back in

A device renews its certificate by itself, also after being switched off for months. Once the
certificate ended more than 180 days ago the server refuses it, and the device says **Re-enrollment
needed**. It keeps its settings and goes on asking.

Such a device shows as **Devices asking to come back** under **Needs attention** on the home page, and on
its own page with the date its certificate ended and the address of its last try. If you know where the
device is, press **Let it reconnect** (Owner, Admin, Helpdesk). At its next try within 7 days it gets a
new certificate and goes on as the same device, with its group, user and history. Press **Sync now** on
the device to try at once. **Take back** withdraws an unused permission.

The device proves that it still has the private key of its old certificate. It can't prove who holds it,
so leave a lost or stolen device refused, and send **Wipe**: a wipe or unenroll reaches it anyway. A
retired device, or one whose certificate was revoked, has to be enrolled as new.

### Serial number and hardware name

The device page's **Overview** names the hardware as its firmware (BIOS or UEFI) does, for example
"Micro Computer (HK) Tech Limited Venus series" or "LENOVO ThinkPad X1 Carbon Gen 9". A PC built from
parts often names only its mainboard.

Some makers leave a placeholder such as `Default string` or `To be filled by O.E.M.` where the serial
number belongs. The agent then reports the mainboard's serial number, or the system UUID when there is
none, and the page says so below the number. The console hides such placeholders, also in the
inventory of older agents (**View as JSON** shows what the device sent). MyDM never takes two PCs for the same one because they
share a placeholder. A network install recognizes such a PC by its UUID or MAC address, since a PC
doesn't give its mainboard's serial number when it boots.

### Tell the person, or lock, after a long time without contact

Add the setting **Long time without contact** to a policy. **Tell the person after** (30 days) shows a
notice on the device with the date of its last contact and asks the person to connect it or to ask IT.
It works on Windows, Linux, FreeBSD and Android.

**Lock the phone after** is off until you set it, and works on fully managed Android phones. The phone then shows only
that message, your helpdesk number and **Try again**. It opens by itself at its next contact. Without a
network, tap the title seven times and enter an **unlock code** for *Leave lost mode* from the device's
page; it then stays open until the phone has had contact again. The person always sees the notice for at
least 7 days first. A phone without an offline secret never locks, because no code could open it.

Think of your own server before you set a lock: if it can't be reached for that long, every phone with
this setting locks. That is also why MyDM never wipes or releases a device for lost contact.

The time counts while the device is on or asleep. For each time it was switched off at most 7 days
count, so a wrong clock can't lock a phone.

### Device users

The people who use your devices, separate from the console accounts under Settings. Devices
enroll without a user: create users here afterwards (username, name, email, department, employee
ID, notes), or **Import from a CSV file** whose first row names the columns (`username` is
required; `name`, `email`, `department`, `employee_id` and `notes` are optional, commas or
semicolons). Users already here are left unchanged, and rows that aren't valid are listed with the
reason. Open a user to see their devices, **Assign a device** (search, or pick one that nobody has),
**Unassign** one, edit the details, disable or delete them. The list also links to each device's
group, and a device's page links back: its user and its group are under its name, whichever part of the
page is open. Names stay plain text for an account that may not open them. Deleting a user leaves their devices
enrolled and unassigned. When the same hardware enrolls again, the new record keeps its user.
Owner, Admin and Helpdesk can change users; every role can see them. A person who signed in
through your identity provider (work account at enrollment or on the sign-in screen, or the single
sign-on page) also shows the **Identity provider groups** from that sign-in, in the list (the first
three) and on their page (all of them, with when they were read; `idp_groups` and
`groups_synced_at` in `GET /api/v1/end-users`).

![Device users](images/console-device-users.png)
![A device user](images/console-end-user.png)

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

![Device inventory](images/console-device-inventory.png)

The **Containers** section of Windows and Linux devices shows:

- **Kubernetes clusters** the device is a node of (K3s, RKE2, kubeadm, MicroK8s, k0s, MicroShift and
  others) or that run on it (kind, k3d, minikube, Docker Desktop, Rancher Desktop), with version and state.
  For a control plane node also the cluster's nodes, Helm apps, workloads and pods. A worker node can't
  list those: enroll the control plane node to see them.
- **Engines:** Docker, Podman, containerd, CRI-O, LXC, LXD, Incus, systemd-nspawn and Apptainer, with how
  each runs (system engine, a person's rootless engine, Docker Desktop, Rancher Desktop, Podman machine,
  part of a cluster), its VM and version.
- **Containers** (name, image, state, ports, created, project or pod) and **images**.

**Not answering, last known lists** means that the engine or cluster runs but didn't answer, for example
while it restarts: the lists are the ones it gave last. The agent only reads all this and never starts or
stops anything, and it never reports environment variables, Helm values or Kubernetes secrets. Devices
whose agent is older show Docker and Podman only, or no section at all.

### User groups

**People → User groups** holds policies that follow people. Every device whose device user is in the group gets the group's policies beside those of its own device group, whatever device group that is. When the person leaves the group, or the device goes to somebody else, the device drops them at its next sync.

![The Sales group: its people, the identity provider's group that fills it, the devices it reaches and its policies](images/console-user-groups.png)

1. Name a group and press **Create**.
2. **Add a person** by name, or enter a **group of the identity provider** (for Microsoft Entra ID its object ID). The box suggests groups MyDM saw at people's sign-ins. Before saving, the console says how many people join or leave and how many devices get or lose the group's policies.
3. Under **Assignments**, add policies and press **Save and sign**. A policy's own page offers the same under **User groups**. When the policy can't go to user groups, it says there why: it is on device groups already, or it has settings about the device itself.

What to know:

- **Priority decides**, as between any two policies. New assignments start at 200 here and at 10 for device groups, so the person's setting wins. Give a hardening policy that must win a higher number. A device's **Effective policy** names the user group a setting came from.
- **A policy goes to device groups or to user groups, not to both**, and has the same version in every user group. To use one in both, stack a second policy on it.
- **Settings about the device itself** can't come through a user group: disk encryption, agent settings, update servers, kiosks, sign-in and administrator accounts, and drivers. The console says which setting is in the way.
- **Agents before 26.12.17** get only their device group's policies. The device's page says so.
- **MyDM learns a person's groups when they sign in.** Somebody taken out of a group at the identity provider keeps its policies until their next sign-in, or with Microsoft Entra ID until the [daily check](#checking-groups-every-day). **Settings → Device users → Groups from the identity provider count for** sets a limit in days, after which groups that neither confirmed stop counting. People added by hand stay.
- **Helpdesk** can't assign a device to a person whose user groups carry policies, because that changes what the device gets. An Owner can allow it under **Settings → Device users**. Admins limited to some device groups can't use user groups.
- A group with policies can't be deleted: take the policies off first. Disabled people are in no group.

#### Checking groups every day

With Microsoft Entra ID, MyDM can ask once a day which groups each device user is in, so leaving or joining a group counts before the person signs in again. It is off until an Owner turns it on.

1. In the Entra admin center, open the app registration MyDM signs in with, **API permissions → Add a permission → Microsoft Graph → Application permissions**, and add:
   - **GroupMember.Read.All**: which groups people are in. Needed.
   - **User.Read.All**: whether an account is disabled. Without it groups are checked all the same.
2. Press **Grant admin consent**. The app also needs a client secret or a [client certificate](#a-certificate-instead-of-the-client-secret), set up in MyDM's single sign-on settings.
3. In MyDM, turn on **Settings → Device users → Check groups at Microsoft Entra ID every day**.
4. **People → User groups** shows when the last check ran, what it changed and when the next one comes. **Check now** starts one at once. If something is in the way, such as a missing permission or an expired secret, it says what.

What to know:

- It covers device users who signed in to MyDM through Microsoft Entra ID, not console accounts (their role is worked out at each sign-in) and not people added by hand or from a CSV file.
- **Somebody deleted at the directory** loses the identity provider's groups, and the devices drop those policies. If an unusually large part of the people can't be found, MyDM changes nothing and says so.
- **Somebody disabled at the directory** is only marked on their page. Disable the person in MyDM to take the policies away.
- **App roles** can't be checked this way: they stay as they were at the last sign-in. Fill user groups from groups, by object ID.
- If Microsoft doesn't answer, everybody's groups stay as they are, and MyDM tries again an hour later.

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
compliant** lists them with their score. The figures open what they count: **Not compliant** and a
profile's **Compliant**, **Not compliant** and **Could not check** numbers open the results list
filtered to that profile, platform and state (named above the list, each with a **×**, and kept in
the address, such as `#/compliance?profile=cis-windows11-l1&platform=windows&state=non_compliant`);
**Windows and Linux devices without results** opens **All devices** with those devices. The same
filters are in `mydmctl compliance results` (`--profile`, `--platform`, `--state`). **Import a benchmark** converts XCCDF with OVAL (or one SCAP
data stream), optionally one XCCDF profile such as CIS Level 1, into a profile; rules whose checks
can't be converted are listed with the reason. **Create a policy with this profile** publishes it in
audit mode; nothing reaches devices until you assign the policy to a group. Devices whose agent can't
test profiles (an older release, or the last release for an older OS) and devices without a profile
are counted apart, never as non-compliant.

![Compliance](images/console-compliance.png)

**Compliance → Failing rules** lists the rules failing on the most devices across all profiles, with
each rule's title, the devices failing it and the share of the devices that report its profile.
Narrow it to one profile, device group or platform. Click a rule for the devices behind it, with the
value each found; click a device to open it. Devices that report no compliance results are named in
a note above the list and are never counted as failing. **Export** saves the list (with the scope
and the devices not reporting) as an Excel file, and **Export devices** a rule's devices.

**Compliance → Over time** shows the compliant share per day: of the devices' last policy report, or
of one compliance profile, for all your groups or one, one platform or all, over the last 30, 90 or
365 days, as a line (point at a day for its numbers; dots mark the days on the 30-day range) and as a
table. Only devices that reported count in the share; those that didn't are listed apart and never
counted as failing. Devices that reported another state (pending, or a test that ended in an error)
are in the **Unknown** column and lower the share, as on the home page, which shows the same share
for today. The server writes one
summary a day, after the cleanup hour (**Settings → Cleanup**), so the trend starts on the day this
release was installed, empty until then. It keeps two years (**Keep the compliance trend for**).
`mydmctl compliance trend` gives the same numbers.

The device page has a **Compliance** section with each profile's state, score, passes and failures;
click one for every rule's result and the value found.

![Compliance on a device](images/console-device-compliance.png)

#### Compliance actions and network quarantine

**Security → Compliance → Actions** sets, per device group, what happens to a device that stays
non-compliant: **Tell the user** (a message on the device, optionally your own text), **Quarantine
network** (optionally the VLAN to use), **Pause work apps (Android)** and **Lock the device**, each a number of hours after the
device was first reported non-compliant (0 = at once). A device counts as non-compliant when its
last policy report or a compliance profile's latest result says so. When it is compliant again it
leaves a quarantine the plan put it in by itself, and the steps start over the next time. Devices
that report no compliance, such as an older agent, are never acted on. Notify and lock are the
usual signed **Message** and **Lock** commands; a plan with them needs a role that may send commands. Pause work apps suspends the apps a person can open in the work profile (on a fully managed phone, every app that isn't part of the system), never the MyDM app, so the person still sees what to fix; the phone shows a notification, apps installed meanwhile are paused too, and the apps come back by themselves once the phone is compliant again, even if the plan was changed or removed. Windows and Linux devices skip the step. **Pause work apps** and **Resume work apps** on an Android device's page do the same by hand.
The page also lists the devices non-compliant or in quarantine now, with **Release**, and **Run now**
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
    quarantined --> apps_paused: pause step's hours passed (Android)
    apps_paused --> locked: lock step's hours passed
  }
  noncompliant --> compliant: compliant again (quarantine ends, apps resume)
  compliant --> manual_quarantine: quarantine by hand
  noncompliant --> manual_quarantine: quarantine by hand
  manual_quarantine --> compliant: Release, compliant
  manual_quarantine --> noncompliant: Release, still not compliant
```

The steps run in the order of their hours, each once per non-compliant stretch; the figure shows a
plan with all four. A device that reports no compliance is left where it is.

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
(default 7 days) and click **Devices without** a kind to list them. Every figure opens **All devices**
with exactly the devices it counts: the tiles, each coverage count (the devices running that kind on
that platform), its **n without** line (those reporting but lacking it) and **Stale signatures** (at
the staleness you picked). **Products found** lists each
product with its versions, how many copies run, and current or stale signatures; click one for its
devices. A device whose agent doesn't report security tools yet (an older release, or the last release
for an older OS) is counted apart and never as unprotected. On Windows, Defender running in passive
mode next to another anti-malware is shown as passive, not as a fault. More on other products than
Defender: [Antivirus products](ANTIVIRUS.md).

![Security tools](images/console-security-tools.png)

The device page has a **Security tools** section with each product, its version, whether it runs and
its signature version and date.

![Security tools on a device](images/console-device-security-tools.png)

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

### Scripts

The script library: PowerShell, shell and Python scripts with versions, approved by a second admin before they run; running a script or a free command on a device or a group, policy scripts at startup, sign-in or on a schedule, and the run history with each device's output (viewing output is audited). Guide: [SCRIPTS.md](SCRIPTS.md).

![Scripts](images/console-scripts.png)

### Groups

The tree beside the page lists your groups, with **Find a group** above it and the box for a new group's
name below it. Open a group to assign policy versions to it with priorities. Saving signs a new group
manifest; picking an older version and saving is a rollback. **Delete group** archives a group
that has no active devices: its enrollment tokens stop working and its assignments, rollout rules
and approvals go, while its history stays in the audit log and its name is free again.

![Groups](images/console-groups.png)

#### A policy on every device group

For a policy every device should have, such as your organization's own root CA, open the policy and
pick **Every device group** in the list under **Device groups** and press **Put on every device
group**. Every group gets its latest version, also groups you make later, and devices without a group get it through the built-in group
**Devices without a group**. User groups don't.

The **Device groups** card then says that every group has the policy. There you also change it for
all groups at once:

- **Version:** publishing a new version moves no group. Choose **Move every group to v…**; an older
  version is a rollback.
- **Priority:** the same in every group, 10 at first. Give a group's own policy a higher one where
  it should win.
- **Exceptions:** a group on this list loses the policy. You can then assign it to that group by
  hand with a version and priority of its own.

A group's page shows such a policy with its version and priority locked. **Stop, groups keep it**
ends it without a change on any device: the groups keep an ordinary assignment, and new groups no
longer get the policy. **Take it off every group** also removes it from all but the exceptions, and
devices undo its settings. The policy can't be deleted before. Only admins who aren't limited to
some device groups can change this. On the command line: `mydmctl policies all-groups-set`.

#### Default groups

Every installation has one default group per platform: **Windows (default)**, **Linux
(default)**, **Android (default)** and **FreeBSD (default)**. A device enrolled with a token that
names no group joins its platform's default group, so it gets that platform's built-in default
policy (see [Built-in default policies](#built-in-default-policies)) instead of no policy at all.
A token with a group still puts the device in that group. Assign more policies to a default group
like to any other group; it can't be deleted.

#### Effective policy

When a group has several policies, **Effective policy** (a tab next to **Assignments** on the
group, and a section of a device's tree) shows what the devices end up with after the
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
- On a group, **Devices** counts the group's devices of that platform that hold the current
  merged policy (**In sync**), an older one (**Not yet applied**) or none yet (**Not reported**),
  and lists the devices by the merged policy they last reported, up to 50 each, with links to
  them (the names need the permission to view devices).
- When people of these devices are in [user groups](#user-groups), not every device should hold the
  same merged policy. Each is measured against its own, and a table names the groups each merged
  policy comes from, such as *Office, with user groups Finance*, with how many devices hold it.
  **Show the settings** shows what those devices end up with, each setting with the user group it
  comes from. A device whose person left a user group counts as **Not yet applied** until it syncs.
  The tab of a user group shows the same for the devices it reaches, in every device group.
- On a device, the merge is for its own platform and group. The **Device** figure says whether the
  device holds this merged policy (**In sync**), still has an older one (**Not yet applied**, it
  picks the new one up at its next sync), or hasn't reported one (**Not reported**, for instance an
  agent that doesn't send a policy hash), and each setting shows the state the device last
  reported.

Search finds settings by name, type, policy or value; **Only settings set by more than one policy**
shows just the conflicts. **Excel** and **CSV** export one row per field with its policy, version,
priority and the overridden values, for review. To change what wins, change the priorities or the
assigned versions on **Assignments** and save. The tab only reads: it never changes a policy.

![Effective policy of a group](images/console-group-effective.png)
![Effective policy of a device](images/console-device-effective.png)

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

A device's **Effective policy** section ends with an **Install plan** section: when the device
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
platforms each policy reaches. **Add a setting** opens the setting types by category (Security, Network,
Apps, Device, Updates, Agent and more) with a search and a platform filter. Settings show their platforms, a plain "What this does" note, a label and explanation for
every field, the allowed range and default, and plain-language choices instead of raw values ("PIN
without repeating or ordered digits" rather than `NUMERIC_COMPLEX`). "Not managed" leaves a
setting as it is on the device. All of this comes from the setting schemas, so new setting types
appear without a console update. Every version is kept.

A policy can mix Windows, Linux and Android settings. The list beside the policy has every setting in
it by category, with its platforms; click one to jump to it, close categories you don't need, search, or
pick a platform at the top to see only what that platform's devices get. Each setting shows **Applies to**: a setting for one
platform (say, an Android passcode) is sent only to that platform, and a Windows-and-Linux setting
(firewall, applications) can be limited to one of the two with its checkboxes. When the policy is
published, every setting carries its platforms in the signed policy, and each device applies only
its own platform's settings and skips the others without reporting them, so an Android phone in a
group with a mixed policy shows no errors for the Windows or Linux parts. (Versions published before
28 Nov 2026 have no platforms on their settings; devices report the other platforms' settings there
as "unsupported" until the policy is published again.)

When every setting of a policy works on, say, Windows but some are also sent to other platforms, the
policy's page says so and offers **Limit to Windows**, which sets **Applies to** on all of them at once.
Publish, then use **Move to** under **Device groups**. Policies made from the compliance, CIS and
Microsoft baseline templates before those named their platforms show this; leave it if the wider reach
is what you want.

![Policies](images/console-policies.png)
![Policy editor](images/console-policy.png)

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
date, save it and publish then. **Discard draft** throws it away. While a policy has unpublished
changes, these buttons are in the [save bar](#the-save-bar). If two people edit the same draft
at once, the second save is refused with a note to reload, so nobody overwrites the other.

**Without a change there is nothing to publish.** If the next version would say the same as the
published one, **Publish and sign** and **Save draft** are grey and the page says **No changes since
v20**. Something you changed and changed back counts as no change, and so does an app that waits for
its approval: it goes into a new version by itself. Sometimes the page says that a new version would
change something although nobody edited the policy: it was renamed, an app's details or an app list
changed, or a policy it is built on has a newer version. A new signing key needs no new version,
because MyDM signs the policies again itself. Only if it refuses to, after a key was revoked, the page
offers **Sign again with the current key**. Look at the settings before you use it.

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

#### Readiness

**Check readiness** at the bottom of the policy editor checks the settings in the editor against
the devices they would reach: the devices of the groups the policy is assigned to, or every device
you may see while it isn't assigned. For each setting it counts the devices that are **Ready**, that
**Will be set up** first, that are **Blocked** and that are **Not reported**, and **Show devices**
lists the blocked ones with what is missing and how to fix it (for example *TPM: the device reports
false · Turn on the TPM in the PC's firmware settings*). What the server lacks comes first: a
missing vault key, signing keys, content store, staging, identity provider or recent backup.

The check works only from what devices last reported (their inventory, at most 30 days old), so it
asks no device and changes nothing, and it never stops you publishing. A device that doesn't
report something a setting needs (an older agent, or an OS that has no such fact) is counted under
**Not reported**, never as blocked. Each setting type declares what it needs in its schema
(`x-requires`): an OS version, a Windows edition, a fact such as a TPM, or a server check; every
setting is also checked against the setting types the device's agent says it can apply. A
device's **Effective policy** section shows a **Readiness** section when something keeps the device
from one of its settings. The same report is `mydmctl policies readiness <policy> [--draft]`.

```mermaid
flowchart TD
  S[Setting and device] --> P{Setting reaches the device's platform}
  P -- no --> X[Left out]
  P -- yes --> R{Each requirement that applies}
  R -- the device doesn't report the fact --> N[Not reported]
  R -- not met, can be set up automatically --> U[Will be set up]
  R -- not met --> B[Blocked, with the fix]
  R -- met --> OK[Ready]
```

The worst requirement decides the setting's state, in the order blocked, not reported, will be set
up, ready (`mdm_core::readiness::State::worst`).

#### Automatic setup of what settings need

Some settings need a package that a Linux device may not have: the firewall needs `nftables`, and
unlocking an encrypted drive with the TPM needs `tpm2-tools` and, on newer Debian and Ubuntu
releases, `systemd-cryptsetup`. The setting **Automatic setup of what settings need**
(`mdm.device_setup@1`) decides what the agent does when one is missing:

- **Report it only** (default, also without the setting): nothing is installed. The readiness report
  names the missing package.
- **Install it after an admin approved it:** the setting waits as *pending*. On the device, open
  **Effective policy → Readiness** and choose **Set up**, or run
  `mydmctl devices setup <device> [--recipe nftables]`. This needs the permission
  `device.setup`, which Owner and Admin have.
- **Install it automatically:** the agent installs it within the hours that
  **Business hours and update timing** allows, then applies the setting in the same round.

The agent knows only these packages. A policy can allow them, never name another one. They come
from the repositories the device already uses, so an offline site needs its own mirror; without one
the report shows the package manager's message, and the agent tries again after 1, 4 and then every
24 hours. Once no setting needs a package any more, the agent removes it again if it installed it and
nothing else uses it. Packages that were there before are never removed. Systems built or updated as
an image (Yocto, Bazzite and other bootc systems) are left alone: put the package into the image.

The states a device reports, and what moves them, are drawn in the
[design](design/dependency-checks-and-automatic-setup.md#states). The audit log has an entry for the
approval (`device.setup_approved`) and for what the device installed (`device.setup_done`).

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

**Everything, stricter wins** goes further. It merges inside a setting, value by value, and matches
settings of the same type even when their IDs differ, as long as they reach the same platforms. The
**Result** column shows each value and which side it came from:

- Passwords, lockout, screen lock, encryption and restrictions: the longer, shorter, or switched-on
  value, whichever is stricter. "Never" counts as the weakest.
- Windows user rights: the right given to fewer accounts. "Deny" rights go to the accounts of both
  sides, and auditing covers what either side audits.
- Registry values, policy values and kernel parameters: MyDM can't know what each one means, so the
  compliance checks of the two sides decide. The value that meets both sides' checks wins.
- A value only one side sets is taken.

Where neither value is clearly stricter, the row has a **Left**/**Right** choice and a note at the top
counts what is open; the left value is used until you choose. Settings that can't be mixed, such as a
Wi-Fi network, are chosen as a whole. Only settings of the same type are compared: a password length
in `desktop.password@1` and one in `windows.security_policy@1` both stay. This happens once, when you
save. Two policies assigned to one group still follow their priority.

![Stricter wins](images/console-policy-merge-strict.png)

**Result** shows how many settings the merged policy has and which platforms it reaches. Save it as
a **New policy** (name and description) or as a **New version of a policy**, which publishes the
merged settings as that policy's next signed version. Groups keep the version they are assigned
until you assign the new one, so nothing changes on devices until you do. Policies kept by the
Settings page (agent timing) can't be the target.

![Compare and merge](images/console-policy-merge.png)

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

![Starting from an industry](images/console-branding-industries.png)

Images are stored in the content store like any other file and referenced by their SHA-256. Policy
authors can upload images (only images) without the general content upload permission.

![Creating a branded wallpaper](images/console-branding.png)

#### Built-in default policies

MyDM comes with one default policy per platform, **MyDM agent (Windows)**, **MyDM agent
(Linux)**, **MyDM agent (Android)** and **MyDM agent (FreeBSD)**, each assigned at priority 0 to
its platform's [default group](#default-groups). They do only what the MyDM agent itself needs:

- the agent app (Android) or the tray (Windows, Linux) loaded with its default settings
  (`mdm.agent_ui@1`);
- on Windows, also the agent watchdog (`mdm.agent_protection@1` with **Restart the agent if it is
  stopped**): a scheduled task starts the agent's service again and sets it back to automatic.
  The service lock is off, so local administrators can still stop the service; turn it on in the
  policy if you want that.
- the network troubleshooter (`mdm.network_recovery@1`, every step on): when the agent has lost
  MyDM for an hour, it finds out why and relaxes MyDM's own network settings until MyDM answers
  ([Network troubleshooter](NETWORK-TROUBLESHOOTER.md));
- device naming by user and model (`mdm.device_naming@1`): change its template there or turn it off for
  that platform ([Name devices by themselves](#name-devices-by-themselves)).

The agent is installed by the enrollment itself (the one-line script, the MSI or package, or the
Android QR code); the default policy keeps it loaded and running. The policies carry a
**built-in default** tag. Edit them and publish new versions like any policy, add settings to
them, or assign other policies with a higher priority to the default group: what you change stays,
MyDM never publishes over it. **Delete policy** is not offered for them, so they aren't lost by
accident.

They are made once signing keys exist: on a new installation as soon as its keys are set up, on
an upgraded one at the first start of the new release (see [Upgrading](UPGRADING.md)).

#### MyDM roots on every device

The built-in policy **MyDM roots** puts MyDM's root certificates, every root in use of both key
families, into the trust store of Windows, Linux and FreeBSD devices (`desktop.ca_certificates@1`,
the machine's root store) and Android devices (`android.ca_certificate@1`, the user CA store), so
browsers, Wi-Fi and VPN clients trust MyDM's servers. MyDM keeps it current: when a root is
registered, switched to or retired, it publishes a new version, and devices add or remove the root
at their next sync.

It is assigned to every device group, the default groups and your own, at priority −1000, below
any policy you assign, and stays assigned when you change a group's policies. Devices without a
group (enrolled before the default groups existed) get it through the built-in group **Devices
without a group**: they stay without a group, but receive that group's policies. Assign more
policies there to reach them too, or move them into a group. For those devices the group counts
wherever a device's group decides what it gets: the policies and the app, image and script files
they name, Windows update approvals for the group, sign-in settings, readiness, and the trial group
of agent and Windows update rollouts. They are not listed as the group's members, and admins whose
role is limited to some groups don't see them. The policy can't be edited or
deleted, and the group can't be deleted. FreeBSD has no trust store setting yet.

#### MyDM connection on every device

The built-in policy **MyDM connection** (`mdm.server_access@1`) keeps the agent able to reach MyDM
whatever firewall, DNS, route or VPN settings other policies set: outbound only, only to MyDM's own
addresses. Like **MyDM roots** it is on every group and on **Devices without a group**, but at the
highest priority, and it can't be edited, unassigned, deleted or relaxed by an exception. Where its
addresses come from (resolved, pinned or both), hosts entries and routes are set on **Settings →
Devices: reaching MyDM**; see [Network troubleshooter and the MyDM
connection](NETWORK-TROUBLESHOOTER.md#the-mydm-connection-policy).

#### Stacked policies

A policy can be built on templates and other policies, with exceptions that relax what they set,
and a policy's **Dependencies** show what is built on it: see [Stacked policies](STACKED-POLICIES.md).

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
options) are the setting **Security settings (Windows)**. For a user right, pick the accounts and
groups under **Granted to** by name; the names are Windows' English ones, whatever language a PC uses.
MyDM stores their SIDs, which are the same on every PC for Windows' own accounts and groups. For
another account or a domain group, type its SID (`*S-1-5-21-…`). A local account has a different SID
on each PC, so a right given to it that way only works on that one PC.

![Admin Templates](images/console-admx-templates.png)
![Administrative Templates in a policy](images/console-admx-policy.png)

### Enrollment

Android QR codes (with optional Wi-Fi) and one-line install commands for Windows and Linux. Tokens are
masked unless you tick **show token**; treat both as secrets. When the Windows agent on the server has
no signature, an error stands in place of the Windows command, since the install script would refuse
it: [When the Windows agent is not signed](WINDOWS-LINUX.md#when-the-windows-agent-is-not-signed).

![Android QR](images/console-enroll-qr.png)
![One-line install](images/console-enroll-oneliner.png)

### Waiting devices

A waiting device is prepared before the device exists or is handed out: its name, platform, group,
user and, for company Android phones, the management mode. **Devices → Waiting devices → Add waiting
device** shows a **pairing code** such as `ABCD-EFGH-JKMN` once, with the QR code or the command for
that platform. The device that enrolls with it takes over what you prepared: the name becomes its
asset tag, and its policies apply from the first sync.

| Status | Meaning |
| --- | --- |
| No code yet | Added by demo mode; choose **New code** |
| Waiting for its device | The code works until the time shown |
| Code expired | It ran out or was revoked; choose **New code** |

- A code enrolls one device, on the platform (and in the mode) you chose, and lasts 24 hours. Change
  that under **Settings**, **Pairing code lifetime** (1 hour to 30 days).
- People can type it wherever the agent asks for an enrollment token, in lower case or without the
  hyphens. Treat it as a secret all the same.
- Lost the code? **New code** makes another one and ends the one before. **Delete** ends it too.
- Waiting devices don't count in the device list, in compliance or in updates.
- Personal phones aren't prepared this way: they enroll from a link.

Seeing the list needs the permission `enrollment.view`, everything else `enrollment.create`, and
choosing a user `user.manage`. On the command line: `mydmctl devices waiting list|add|code|delete`.

### Network boot

Install Windows and Linux on machines that start from the network, on five pages under **Devices → Network boot**: **Machines**
(approve a waiting machine by the six digits on its screen and pick its boot profile; each install's
steps), **Boot profiles** (cards showing each profile's OS, group and accounts, and the profile
editor), **Enrollment codes** (create, copy or print a code; how often each was used), **Boot
images** and **Hardware** (every machine with its IPv4/IPv6 configuration). A device page has **Reinstall from the
network** to put a known device back. Step by step with screenshots:
[Installing and recovering PCs from the network](NETBOOT.md).

![Network boot page](images/console-netboot-waiting.png)

### Sites

Branch sites, the device groups at each, and their edges: content caches on the branch network that devices download from first. Add a site, add an edge (its join token is shown once), watch each edge's state, cache and device reports, revoke it. Guide: [BRANCH-SITES.md](BRANCH-SITES.md).

![Sites](images/console-sites.png)

### Apps

Everything about apps is on one page, in the order you use it:

1. **Settings → App feeds**: add the feeds apps come from and **Refresh** them (see below).
2. **Apps → Feeds**: pick a feed (each shows its number of apps) and, on an app, **Track app** to
   keep it in the catalog with its new versions, or **Add to policy** to track it and put it in a policy (if no version is approved yet, it goes
   in once one is). Below: the allow list for several sources at once, application templates, and
   uploads of an Android app or a desktop package.
3. **Apps → Catalog**: each app once, with its packages from every feed inside ([guide](APP-STORE.md)), with filters (name, platform, form, category, blocked, not in a
   policy, seen on devices; the form is package, Helm chart or container image, shown when the catalog holds more than one; the category is the app's own, filled from the feed's index or set on
   its page, without regard to case, apps without one under **Other**), the feed each app comes from, **Add to tracked apps** (opens **Feeds**, where you
   pick apps to track or upload a package), the policies that use each app, **Add to policy**, and **Block** or
   **Unblock** and **Untrack** in the row's **…** menu. Open an app for its details, versions, quarantine, approval and rollout per group.
   Above the list: what waits for approval, is behind in a group or is paused, the App Store
   requests, and **On devices**, the apps your devices have installed
   ([below](#installed-apps-on-devices)). Tick apps to change [several at once](#several-apps-at-once).
4. **Add to policy** (on a catalog row or an app's page): pick a policy and how the app reaches
   devices. This publishes a new signed version of the policy.
5. **The policy's page**: assign the policy to device groups (**Device groups** section). The
   policy's **Apps and settings** section is one list: its apps first, then its other settings. Each entry says
   whether it is **Live**, **Changed**, **New** or **Removed** against the published version. An app's row says in a few words
   what happens on devices, **Change** opens [its four questions](#what-happens-with-an-app-on-devices), and the **…** menu has
   **Configure rollout**, **Pause** or **Resume**, **Urgent push** and **Remove**. Tick several apps to change them at once.
   An app you remove stays listed as **Removed when you publish**: until then the change is a draft, and
   devices keep the app. The catalog says so under the policy too. After publishing, move the device
   groups to the new version. If MyDM publishes a version meanwhile, for instance with an app that was
   just approved, your draft takes that along and can still be published.
   An app added before any of its versions was approved is listed there at once, first in the list, from
   whichever feed it comes, and has an hourglass in the page's side list. It can be changed like any other app: what you
   choose is kept and used once a version is approved. **All policies** says how many apps are pending in each policy. Its state says when its quarantine ends and whether it then needs your approval. **Review**
   opens its page, **Approve early** approves it now (it asks for a reason), and the bin takes it off
   the list. Once approved it goes into a new version of the policy by itself; then move the device
   groups to that version. **Not added** means that this failed, with the reason: fix it and use **Add
   to policy** again.

   Apps you don't track keep the full form of their setting, and other settings open with a click on their name.

![From a feed to a policy, step by step](images/console-apps-flow.gif)

#### Several apps at once

Tick apps in **Apps → Catalog**, or the box in the table's head for all that the filters show. A bar
with these buttons appears:

| Button | What it does |
|---|---|
| **Add to policy** | Adds the apps to one policy as one new version. You see which package goes in for each platform and can change it. Apps without an approved version go in once they have one |
| **Remove from policy** | Shows which policies, device groups and devices this concerns and whether devices uninstall the apps. Then it publishes one new version of each policy. Untick a policy to leave it as it is |
| **Approval rule** | How new versions are approved: **Server setting**, **Manual**, **Automatic after the quarantine** or **Automatic straight away** |
| **Urgent deployment** | Approves the newest version of each app now, whatever is left of its quarantine, and gives it to every group that has the app, except pinned ones. It happens once, asks why, and shows the versions, groups and devices first |

![Three ticked apps and the bar with what to do with them](images/console-apps-selected.png)

- **Ticks stay** while you go to another page of the list, change the filters or open an app and come
  back. The bar says how many are on other pages. Reloading the console clears them.
- **Is it live?** Adding and removing publish the new version, they don't save a draft. Devices follow
  once their group has that version: tick **Give the new version to the device groups** in the
  dialog, or assign it on the policy's page. The dialog says at the end which groups have it and
  which don't yet. Groups held on an older version stay there.
- **Automatic straight away** means that nobody checks a version before your devices install it. Only
  the malware scan, if it is set up, and versions marked **Needs review** still stop one. Use it only
  for apps whose maker you trust that far.
- **Helm charts and container images** are left out, except that you can set charts back to
  **Manual** and remove them from policies. Decide the rest on the app's page.
- An app that can't be changed is listed with the reason; the others are changed all the same.
- On the command line: `mydmctl apps add-many`, `remove-from-policies`, `approval-rule` and
  `urgent-many` ([guide](ADMIN-CLI.md)).

![Removing apps: the policies, groups and devices it concerns](images/console-apps-remove.png)

#### An app's page

The page starts with what you set: the policies, the details, the approval rules, the versions and the
groups. Which devices have the app, where it came from and app control are at the end. Click a
section's title to open or close it. A closed section says in a few words what is in it, and one that
needs you starts open. Your browser remembers which ones you opened.

```mermaid
flowchart LR
  feeds[Settings: App feeds<br/>add and refresh] --> add[Apps: Feeds<br/>pick a feed, Add]
  add --> catalog[Apps: Catalog<br/>the app's page]
  upload[Feeds: upload an APK<br/>or a package] --> catalog
  add -->|Add to policy| policy
  catalog -->|Add to policy| policy[Policy<br/>apps in this policy]
  policy -.->|no version approved yet| pending[Listed as pending<br/>nothing on devices]
  pending -->|version approved| policy
  policy -->|Assign to group| group[Device group]
  group --> devices[Devices install at their next sync]
```

**Block** stops an app from running on its devices through app control: the app goes on a block
list of its platform (the first one, or a new list named `Blocked apps (<platform>)`), the list is
published, and every policy whose app control setting uses the list gets a new version, with the
groups that had its newest version moved to it. Linux and Android apps are blocked by package name;
a Windows app by its publisher and name as PCs report them, so it can be blocked once a PC has it
installed (otherwise block it under **App control** by file hash or from training). A list with
other unpublished changes keeps the change in its draft until you publish it under **App control**.
A list no policy uses yet blocks nothing until you add it to a policy's **App control** setting.
**Unblock** takes the app off every block list the same way. The system's own packages (shells,
the C library, package managers, the agent) are never blocked.

**App details** belong to the app: its name, category, publisher and description are on the app's
page under **Details**, where **Edit details** changes them. Apps from a feed start with the feed's
category and publisher; once you edit them, feed refreshes leave them alone. Every policy setting
that names the app takes them when the policy is next published, so the store, the device and the
reports show the same name and category everywhere. In the policy editor these fields, and the
package's hash, size, architectures (and on Android its version code and signer), are shown
read-only with a link to the app's page; they come from the app and the uploaded file.

The other pages under **Apps** are **Feeds** (also the import of a list), **Web apps**, **App control** and
**Agent packages**. The app blocklist is under **Settings → App updates**, and the approval rules for
Windows updates are under **Settings → Windows update catalog**. Older addresses (`#/app-updates`, which opens **Waiting for
approval**, `#/packages`, `#/web-apps`, `#/app-control`) open the matching page, `#/apps/installed` opens the catalog's view **On devices**, and `#/app-update/<id>` opens the app's page.

![Apps: the catalog](images/console-apps.png)

#### App feeds and Refresh

**Settings → App feeds** lists every feed with how many apps it provides and when its list was
last read. **Refresh** reads the list again in the background: the row shows **Refresh queued**,
then a progress bar while staging downloads the index (bytes so far, of the size the feed
announced) and while it stores the packages (count so far, of the total), then the new app count.
The page follows by itself; you can leave it. Refreshed apps show at once under **Apps →
Feeds**. Feeds whose packages can only be searched (NuGet v3 feeds, private winget REST sources)
have no list to refresh; the Chocolatey and winget community catalogs need **Settings → App
updates → Copy feed catalogs** on. A paused feed isn't refreshed.

How a feed's list moves (`feed_indexes`: `requested_at`, `started_at`, `refreshed_at`; staging's
`refresh_indexes` and `refresh_catalogs` in `mdm-staging/src/lib.rs` run it):

```mermaid
stateDiagram-v2
  [*] --> queued: Refresh, or the feed's check interval
  queued --> downloading: staging starts the read
  downloading --> storing: index read and checked
  storing --> idle: packages stored, count updated
  downloading --> idle: error (shown on the feed)
  idle --> queued: Refresh
```

Feeds added from a preset are marked **public**, so the malware scan may look their packages up on
VirusTotal; a feed you add yourself with a credential stays private.

![App feeds in Settings](images/console-settings-feeds.png)

#### Installed apps on devices

**Apps → Catalog → On devices** lists every app the devices report, collated across the fleet,
with how many devices have it and in which versions. Click a version, or the number of devices, for
the device list with only those devices; click the app for their names. Search by name, or pick a platform. **Show** narrows the list to the apps
**Not in the catalog** or **Not tracked yet**. Each app shows its own icon once a device has sent it (agents from the next release
on; at most 20 new icons are asked for at a time), else MyDM's drawing for its name. Icons come from
the devices, so they appear only in lists of installed apps, never in the catalog, a policy or an App
Store; **Settings → Icons of installed apps** turns them off. System packages (the base OS) are hidden unless you tick **Include system
packages**. Every program in a Windows PC's installed apps is listed. On Linux and FreeBSD a package
is listed as an app when it puts a program in the desktop's menu (Linux, agents from the next release
on), when MyDM knows it as an app, or when it is in your catalog or linked; the rest counts as system
packages. Once an installed app linked to a tracked app has a catalog category, a **Category**
list filters by the category of the catalog app each installed app is linked to; apps not linked
count as **Other** (`GET /api/v1/installed-apps/links` carries it as `category`).

![The view On devices in the catalog, with the menu of an app](images/console-installed-apps.png)

A version opens the device list with only the devices that have it:

![The devices with one version of an app, opened from that version](images/console-devices-app-version.png)

Each app has the button that fits it best, and the rest in its **…** menu:

| Button | What it does | When it shows |
| --- | --- | --- |
| **Track** | Tracks the package MyDM found and links the app to it | A package fits, and you don't track it yet |
| **Link** | Links the app to a package you track already | The package that fits is tracked |
| **Add to catalog** | Files the app without a feed (Windows apps by name, others by package) | The catalog doesn't have it |
| **Link to package**, **Other package** | Searches your feeds for a package | Windows and Linux apps that aren't linked |
| **Block** | Adds the app to the catalog and blocks it | The catalog doesn't have it |
| **Remove via policy** | Uninstalls it, see [below](#remove-an-installed-app-through-a-policy) | Apps MyDM can remove |

The column **In the catalog** shows what an app is there. Linking ties a Windows or Linux app to a
Chocolatey, NuGet or winget package, so it becomes a tracked app (quarantine, approval and rollout
as for any tracked app).
MyDM compares each app with your tracked apps and with the package lists of your feeds and shows
what it found, for example "Looks like 7-Zip" with the package, its feed and version. For winget it also
compares the key the installer left in Windows and the maker the installer names, so an app is found even
where winget files it under another maker. **Probably the same app** means that the name and version are the
same but the feed names another maker. **Track** tracks
that package and links the app to it; where you track the package already, **Link** only links them. Nothing
is tracked until you press the button, and a match by name can be a different app, so check the
package first. **Other package** (or **Link to package** where nothing fits) asks staging to search every feed for the installed name (winget by likely
package IDs, since the community repository has no name search) and lists the matches, best first,
with how well each matches. **Track and link** tracks the package with your default approval and
quarantine (Settings, App updates), named after the installed app; you can also type a package ID,
or link to an app already tracked (for example the x86 and x64 entries of one app). Once linked,
the column shows the newest approved version and how many devices run something older. Pick **Show: Not tracked yet** to see what is left. Searching and linking need Owner or Admin (not limited
to some groups) and are audited; on an offline server, type the package ID.

The software list of a device's page (**Inventory**) has the same column for the apps of that device, with
**Track**, **Link** and **Link to package** in it.

![Linking an installed app to a feed package](images/console-installed-apps-link.png)

#### Remove an installed app through a policy

**Remove via policy** uninstalls an app from the devices of a policy and keeps it uninstalled. The
button is in the **…** menu of an app in **Apps → Catalog → On devices**, and in the
software list of a device's page. The app needn't be in your catalog or come from a feed.

1. Press **Remove via policy** at the app and choose the policy.
2. Check what it reaches: the devices with that policy that have the app now, and on Windows the
   installed name it looks for. **Also other versions** replaces the version in the name by any text, so
   *WinMerge 2.16.60 x64* also finds *WinMerge 2.16.40 x64*. Each app found that way is listed.
3. **Apply it now to** gives the policy's groups the new version right away. Untick it to publish the
   version only, and move the groups later on the policy's page.
4. Press **Remove app**. Devices uninstall it at their next sync, and again if someone puts it back.

![Remove an installed app: the policy, the devices that have it and the group that gets it now](images/console-remove-app-policy.png)

| Devices | How the app is removed | Not removed |
| --- | --- | --- |
| Windows 10 and later | Windows Installer, or the quiet uninstaller the program registered | Programs whose uninstaller asks questions, unless you give switches (below) |
| Linux | `apt-get`, `dnf`, `yum` or `zypper`; packages that need the app go with it | Parts of the system, see below |
| FreeBSD | `pkg delete` | Parts of the system, see below |
| Android | Uninstalled and blocked | Apps that belong to the system |

On Linux and FreeBSD, MyDM takes a package for an app when it has a program in the desktop's menu, when
MyDM knows it, or when it is in your catalog. It takes everything else for a part of the system and
refuses to remove it. To remove a command-line tool, link it to its package
first, with **Link to package** in **Apps → Catalog → On devices**; that puts it in the catalog.

**Windows programs whose uninstaller asks questions**, such as VLC and Google Chrome, stay unless you say
which switches make their uninstaller silent. The dialog asks for them when a device needs them, and fills
them in where MyDM knows them (`/S` for the common NSIS uninstallers). Tick **Run its uninstaller as SYSTEM
with these switches** to confirm. The device then:

- runs it only when the program is installed for the whole PC and ordinary users can't change its files or
  its entry in the registry. A program that leaves its folder open to everybody, as Steam does, stays, and
  the device's page says why;
- stops it after 30 minutes, and tries a failed one again after a day;
- counts the program as removed only when Windows no longer lists it.

Look the switches up at the program's maker and try them on one device first: a wrong switch can leave the
uninstaller waiting for an answer nobody sees. To add switches to a program the policy removes already,
press **Remove via policy** again. Agents older than this release report *no silent uninstaller*.

**Antivirus trials** such as Norton, Avast, AVG, Kaspersky, ESET, Bitdefender and McAfee refuse to be removed silently,
as a protection against malware. For them, and for any program without switches, tick **Where it can't be
removed silently, ask the person at the PC to uninstall it**. On each PC:

1. A message says that IT wants the program removed, once a day while it is there.
2. The person opens **Remove Norton 360…** in the MyDM menu near the clock. Windows asks for an administrator,
   so somebody without those rights needs IT to type a password.
3. They follow the program's own uninstaller and restart the PC if it asks.
4. At the next sync MyDM checks that the program is gone. Until then the policy shows as pending there.

To remove them from many PCs at once, start a policy from the template **Remove antivirus trials (Windows)**.
[What was tried with each product](ANTIVIRUS.md#remove-a-trial-that-came-with-the-pc) is in the antivirus guide.

If McAfee's uninstaller fails, tick **Offer McAfee's own removal tool instead**. MyDM downloads the tool from
McAfee and keeps it only when McAfee signed it. The first time, the dialog says that it is downloading; press
**Remove app** again a minute later. The tool asks the person to type the characters of a picture. Without
internet on the server, download it on another PC and give it to MyDM with
`mydmctl apps removal-tools mcafee --file MCPR.exe`.

If the policy installs or updates the app today, that entry is taken out of it. If another policy of the
same group does, MyDM refuses and names that policy, because devices would install and remove the app in
turns. MyDM's own agent is never removed this way; [unenroll the device](#devices) for that. To stop
removing an app, delete its entry (**Remove apps**, or the app's entry with **Uninstall and keep it
uninstalled**) from the policy. That doesn't install the app again. Publishing needs `policy.publish`,
applying it to groups also `group.assign`.

**Games** lists the games that Steam, Epic Games, GOG, the Xbox app and Android have installed, which the
list of installed apps often doesn't have. It is off at first: turn on **Report installed games** under
**Settings → Enrollment and check-in → Agent timing**, for everyone or for one device group. Devices then
report their games with their next inventory and tell their people so, in the tray's information window
and on the phone's status screen. Personal phones never report games. Accounts, play time and who
installed a game are never sent. The page keeps three things apart: devices with games, devices that
don't report (older agents, or the setting is off for them), and launchers whose list could not be read.

![Games on devices](images/console-games.png)

**Block** adds the game to one of your app control block lists; publish the list to send it to devices.
On Windows and Linux that is a rule for each folder the game is in. A folder rule follows the place, so
someone who can write to another folder can move the game there; tick the launcher as well to stop it
and new installs. A game in people's home folders (most of Steam on Linux) can only be stopped through
its launcher. On Android the rule is the game's package.

A tracked app takes its **icon and description from the feed** (the package's summary and icon,
updated with each newer version), shown on the App updates page and in the app catalog. Icons are
copied into the server (PNG, JPEG, GIF, WebP or ICO up to 256 KB; SVG icons are skipped), so the
console never loads anything from the internet. Untick **Take the icon and description from the
feed** on a tracked app to keep your own.

**An app without a description takes one from elsewhere.** MyDM looks at the other packages of its
group first, one you wrote yourself before all others, then at the same app on your other feeds, and
last at an app or package of the same name in another group. So a winget package can show the text of
the Chocolatey one. The app's page says under **Details** where the text is from. Only the text is
taken: versions, approvals and policies stay with their own package. An app you showed separately, or
put in a group by hand, takes nothing only because of a name, and neither do Helm charts and
container images. If the text is wrong, write your own under **Edit details**; it always goes first.
The catalog shows the start of the description under each app. Devices get a new text when a policy that
offers the app is next published. Unapproved apps in the App Store take a missing description from a
package of the same name on another feed for that platform.

![An app's details with a description taken from another package](images/console-app-description-elsewhere.png)

**Release notes** on a tracked app's page show what each version changed. MyDM asks the feed only when
you choose **Show release notes**, and keeps the answer for 12 hours. The newest 20 versions are
listed with their dates, the approved ones marked:

| Feed | What it gives |
| --- | --- |
| Chocolatey and other NuGet v2 feeds | The notes of each version, often only an address |
| winget | The notes or their address, for the newest 8 versions |
| F-Droid | "What's new" of the versions in the repository |
| Ubuntu, Debian | The package's changelog from the distribution's server |
| Helm | The changes the chart lists (`artifacthub.io/changes`) |
| Other Linux and FreeBSD repositories, NuGet v3, container images | Versions and dates only |

Where the feed has no text but names a release on GitHub, or the app's website is a repository there,
MyDM reads the notes from GitHub. Only the staging service does this, so a site without internet
shows the versions alone.

![Release notes on an app's page](images/console-app-release-notes.png)

#### Icons of apps

An app without an icon from its feed shows **the icon inside its package**: an Android app's
launcher icon, the icon of an EXE or of the app in an MSI, and on Linux the icon of the
package's menu entry. Installers made with NSIS, Inno Setup, WiX, 7-Zip and similar tools, and MSIs,
are searched: of the programs inside, the one with the most different icons gives
the app's. Packages the server passes through without keeping them, and packages without a picture (command-line tools, for example) get a general icon: the one for
the app's category (office, games, security and so on) or, without one, for its name when it is one of
about 9,000 well-known apps (from the winget, Chocolatey and Linux package lists), in the style of its platform: Windows 11,
Material on Android, GNOME on Linux and FreeBSD. Set the category on the app's page. App Stores use the
icon set chosen in the **MyDM agent** setting.

An icon on a solid background, such as the square pictures F-Droid shows, gives way to the one inside
the app's own package when that is at least 128 pixels and has a shape of its own.

**Well-known apps with a small icon, none, or one on a solid background show a sharp one that comes with
MyDM** (GIMP, 7-Zip, VLC and about 90 others): the project's own logo, or one drawn after the app's icon. Where the
maker's rules allow neither, as with Microsoft, Google and FileZilla, the app shows the platform's icon
for its kind, unless it has a sharp one of its own on a solid background. They must be tracked from a public feed MyDM knows, or be an app from Google Play; an
uploaded package, or one that only has the same name, doesn't get it. A sharp icon of the app's own with
a transparent background, or of the same app on another platform, always goes first.
Point at the icon on the app's page to see whether it comes with MyDM. To keep the small icons, turn off
**Sharp icons from MyDM** under **Settings → App icons**.

The server reads packages **in the background**, so an upload is finished before its icon is there. Small
packages take seconds. Packages over 256 MB wait until the server has little else to do and
enough free memory (about 1 GB), for a day at most. While any wait, **Packages waiting to be read** on
**Apps**, and on the app's own page, says which, why, and until when at the latest. **Read now** doesn't
wait for a quiet server.

![Packages waiting to be read, with the reason for each (here from 60 MB on)](images/console-packages-waiting.png)

MyDM keeps every size of an icon up to 512 pixels in its database and shows the sharpest one. When an
app's icon changes, the App Stores on devices follow within minutes: MyDM publishes a new version of the
assigned policies that offer the app, with only the icon changed. Policies with a draft, or with
a newer version that isn't assigned, get it with the next version you publish. **Settings → App icons**:

| Setting | What it does |
| --- | --- |
| **Refresh icons every** (30 days) | How often icons are fetched from the feeds again. 0 never |
| **Send new icons to devices** (on) | Off: devices get a new icon with the next version you publish |
| **Large packages from** (256 MB) | From this size a package waits for a quiet server |
| **Large packages wait at most** (24 hours) | Then it is read with the memory that is free |

#### What happens with an app on devices

**Add to policy** puts an app's newest approved version into a policy; later approved versions reach each group by its
rollout rules. For every app you answer the same four questions, whatever its platform: when you add it, when you add several,
and on its row in the policy. What a platform can't do stands beside the answer.

| Question | Answers |
|---|---|
| **When a device doesn't have the app** | **Do nothing**: only devices that have the app are looked after. **Offer it in the app store**: people install it when they want it. **Install it automatically**: every device gets it (VMware Tools and drivers for virtual machines: only virtual machines) |
| **When a device has an older version** | **Update automatically**, within the update times you set, or **People update it**: the app store shows an **Update** button, and until someone presses it the older version stays and counts as meeting the policy |
| **When a device has a newer version** | **Go back to the approved version** or **Keep the newer version** |
| **When someone uninstalls it** | **Install it again** or **Block uninstalling**. Asked only for apps that are installed automatically |

Until you choose something else, the answers are:

| First answer | Older version | Newer version | Uninstalled |
|---|---|---|---|
| Do nothing | Update automatically | Keep | Stays uninstalled |
| Offer it in the app store | People update it | Keep | Stays uninstalled |
| Install it automatically | Update automatically | Go back; on Android, for MSIX and on Google Play: keep | Install it again |

An answer you chose stays when you change the first one. **Remove from devices** takes the app off every device, and isn't
offered for EXE packages, which the agent can't uninstall.

**What differs between platforms:**

| | Windows | Linux | FreeBSD | Android |
|---|---|---|---|---|
| People update it | In the App Store of MyDM | In the App Store on a desktop. On servers and Alpine someone updates the package on the device | Not possible: updates install automatically | In the App Store of MyDM. Google Play updates its own apps |
| Go back | Yes. Some installers refuse, and the device then reports the app as failed. MSIX apps can't go back | Yes | Yes | **Deletes the app's data**, see below. Google Play apps can't go back |
| Block uninstalling | The Uninstall button goes away. Not for apps unpacked from a zip file | apt, dnf and yum refuse. Not on Alpine and SUSE | pkg refuses | Uninstalling is switched off |
| Someone gets round the block | Installed again | Installed again | Installed again | Doesn't happen while the device is managed |

Where a device can't do what you chose, it does the other thing named here and still meets the policy. A block is lifted when the
app leaves the policy or the device leaves MyDM, and MyDM itself can always update and remove the app.

**Going back on Android deletes data.** Android never puts an older version over a newer one. MyDM uninstalls the app, with its
data and sign-ins on that device, and installs the approved version. So you must tick **I understand that this deletes the app's
data on Android devices**; the audit log records who did. Without the tick, Android devices keep the newer version and other
platforms go back. The agent downloads and checks the approved version before it removes anything, and does this once for each
newer version, so an app that something else updates again doesn't lose its data time after time: the device then reports it as
failed. Apps that came with the device, and all apps in a work profile, keep the newer version.

The agent goes by the version it finds, not by who installed it: a copy that someone installed by hand
is treated the same way. An app that may update itself keeps its newer version, unless you chose to go back. Automatic updates wait
for the update schedule, if the policy has one. **Urgent push** updates the app even where people normally do.

Agents older than these choices ignore them and do what the first answer does by itself (the table above).

To keep copies that MyDM didn't install as they are, tick **Leave copies installed by hand alone** under
**Do nothing** or **Install it automatically**, there, when you add several apps, or on the app's row in the policy. The answers
then hold for the copies MyDM installed, and the device's report names the version it left alone. It is
off unless you tick it, and agents older than this choice still update every copy
([how MyDM tells them apart](design/leave-manual-copies.md)).

**Pause and roll back.** On a tracked app's page, **Pause rollout** stops automatic approval and
rollout of new versions for every group (groups keep what they have; manual rollouts still work)
until **Resume automatic rollout**. **Roll back** on an approved version moves every group on it to
the previous approved version (a new signed policy version, as any rollout), rejects the version so
no group gets it again, and pauses. Devices then install the older package; an installer that
refuses to downgrade reports failed, and apps set to **Keep the newer version** stay as they are. **On
devices** names the devices that run each version, each opening its page (from linked installed apps). For a Windows update,
approve it with the action **uninstall** to take it back.

From the command line: `mydmctl apps rollback`, `pause`, `resume` and `rollout` ([guide](ADMIN-CLI.md#what-it-covers)).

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

Upload Android apps to the catalog (all versions kept) under **Feeds**, and signed agent
releases used by QR provisioning under **Agent packages**. That page also lists the Windows and Linux
agent packages the publisher offers and sends agent updates to groups (**Update agents**,
[UPDATES.md](UPDATES.md#releasing-an-agent-version-to-devices)).

**Desktop applications**: upload an MSI, installer EXE, .deb or .rpm. The server reads the package
(product code, package name, version, publisher, and for an MSI whether it is built for all users,
per user or either), shows its icon and gives a ready `desktop.applications@1` value to add to a policy. Before
uploading, choose **Install for all users** (on by default) and **Remove desktop shortcuts**; you can
still change both afterwards. NSIS, Inno Setup and WiX bundle EXEs (Notepad++, WinMerge and many
others) get their silent switches and installed name filled in; for any other EXE, add its silent
switches and the name it shows under Apps and features.

![An uploaded installer with what the server read from it, its icon beside the name](images/console-upload-desktop-app.png)

#### From an address

Instead of downloading an installer yourself and uploading it, give MyDM its address, under **Apps →
Feeds → From an address**:

1. Paste the address of the file itself (.msi, .exe, .deb, .rpm or .apk), not of the page around it.
   It must be a public `https://` address. MyDM refuses an address with a user name, a password or a
   token in it, because addresses are kept in the audit log, and any address inside your network;
   upload such a file by hand.
2. If the publisher states a **SHA-256**, paste it too. A file with another one is refused.
3. Select **Download the installer**. The staging service downloads it, shows the progress, and reads
   it. **Cancel** stops it.
4. Check what it is: name, version, size, SHA-256, who signed it and the malware scan. The signer's
   name comes from the certificate; MyDM doesn't check whether that publisher can be trusted.
5. Select **Add**. From here it is the same as an uploaded file: an APK is in the catalog, and a
   desktop package gives the setting for a policy. **Discard** drops it. A file nobody adds is dropped
   after 7 days.

**New versions at the address are not picked up.** For an app that should stay up to date, track it
[from a feed](APP-STORE.md#adding-feeds).

This needs `app.upload`, as an upload does, and the staging service running beside the server
(`MDM_STAGING=connected`); a paired remote staging machine doesn't take these downloads. Files are
limited by **Settings → Largest upload**. The same from the command line: `mydmctl apps fetch-url`,
`downloads`, `add-download` and `cancel-download`.

### Web apps

Under **Apps → Web apps**: the catalogue of web sites that devices install as apps, with their names, addresses, window style and icons (drawn in the theme color or made from an upload). Add one here, then a **Web app** setting to a policy. Guide: [WEB-APPS.md](WEB-APPS.md).

![Web apps](images/console-web-apps.png)

### App updates

Each tracked app's page (**Apps → Catalog**, then the app) holds what this section describes;
**Waiting for approval** above the catalog lists the versions that wait for you, and with its filters
every version of every tracked app.

Keeps Windows apps up to date from **Chocolatey or NuGet feeds** and **winget**, without either
being installed on devices, and Linux apps from **apt repositories** (see Package browser).

1. **Feeds** (**Settings → App feeds**): add the Chocolatey community repository, a company Chocolatey or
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
   and the script steps left out (shims, messages). So does a version whose EXE or MSI is signed by
   another company than the last approved one, or no longer signed. A renewed certificate of the
   same company from the same certificate authority doesn't hold a version. If the publisher really
   changed (a new owner or name, another certificate authority), approve the version with a reason:
   later versions are then compared with that signer. The version's row says who signed the
   installer. MyDM checks that the signature fits the file, not whether Windows trusts the
   certificate.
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

**Behind in a group** (above the catalog) lists the apps
that device groups still have in an older version than the newest approved one. Tick some and click
**Update selected**, or click **Update all**. The groups' policies get the newest approved versions
at once, and devices install them within their update schedule. Groups pinned to a version are
never moved from here, and **Update all** also leaves out apps whose rollout is paused. On the
command line: `mydmctl apps outdated` and `mydmctl apps update`.

**Waiting for approval** starts with the versions that wait for a decision, **one row per app**, as in
the catalog. An app that comes from several feeds sums up how many of its versions are ready, in
quarantine or need review; open the row to see the version of each feed. There:

- *Fedora 44 updates has the newer 0.84-1.fc44* marks a package that a newer one replaces: devices on
  that release would get the newer one. MyDM says so only for repositories of the same release,
  processor and distributor, and only when the newer one is approved or ready.
- *No device reports this release* marks a package for a distribution release none of your devices
  runs. Nothing is hidden because of it; tick **Leave out releases no device reports** to see the list
  without them, with how many are left out.

Tick an app, or only some of its versions, and click **Approve** or **Reject**. MyDM first lists what
the decision covers. **Approving an app takes only what is ready**: versions in quarantine or in need
of review stay out unless you tick them in that window and give a reason. Every version keeps its own
checks, approval and audit log entry.

The filters show every version of every tracked app: status (unapproved, ready,
needs review, in quarantine, approved, rejected, withdrawn), architecture, pinned or not, feed, app,
and a search over name, package and version; sort by release, first seen, name or status; 25, 50,
100, 500 or 1000 apps per page (remembered).

Who approves new versions is a setting for all tracked apps: **Settings → App updates → Approval**.
Apps follow it, also when you change it later, unless an app has a rule of its own: on the app's
page, **Rules → Approval of new versions**, pick a rule, or **Server setting** to follow it again. A
policy's list of apps says for each app what happens to new versions and whether that is the server
setting or the app's own rule. **Apps with their own approval rule**, below the setting, lists the
apps that don't follow it and lets all of them, or the ones you leave ticked, follow it in one step.
Apps you tracked before the upgrade that brought this are in that list. Helm charts and container
images aren't: they change what already runs, so you approve their versions by hand unless you pick
another rule on the app's page.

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

![App updates](images/console-app-updates.png)
![Tracked app](images/console-app-update.png)

### Driver updates

Drivers for the hardware Windows devices report, found by staging in the Microsoft Update Catalog: approve, offer in the App store or roll back per group, block drivers (one, a class or maker, or all), add a driver package by hand, and watch the space driver files take. Guide: [DRIVER-UPDATES.md](DRIVER-UPDATES.md).

![Driver updates](images/console-drivers.png)

### App control

Application allow and block lists: the lists with their apps and versions, training on a group or one device and the suggested list it gives, approval requests from users, auto-approve rules, the events devices report and **Quiet reporting** for noisy apps such as developer builds. Guide: [APP-CONTROL.md](APP-CONTROL.md).

![The suggestions from training on a list's page](images/console-app-control-list.png)

### Package browser

**Apps → Feeds** shows what your feeds offer and lets you pick the apps you allow; each pick
becomes a tracked app with the quarantine, approval and blocklist rules of **App updates**. **Track app**
on a package's row adds it to the catalog; **Add to policy** adds it and opens the policy dialog.
Ticking several rows shows a bar above the list with **Track N apps**. A package already in the
catalog links to its page and keeps **Add to policy**.

- **Allow list**: click into the box or type any part of a name, package ID or tag, or a near
  miss ("nanzip" finds NanaZip). The list below the box ticks and unticks packages and stays open,
  so you can pick several in a row; with nothing typed it shows what you picked. Each feed tab's
  search box suggests that feed's packages the same way, and its first line searches the tab. Suggestions come from tracked apps, the package lists staging keeps of every feed that
  has one (apt and rpm repositories, F-Droid, the Chocolatey and winget community catalogs),
  packages recent searches found and app names devices report (nothing here reaches the internet). Press Enter or click to add a package; pick as many as you like, from any
  feeds, then **Track**. A name devices report without a known package searches the open feed for it.
- **Packages**: pick a feed in the **Feed** list (grouped by type: Windows, Debian and Ubuntu,
  RHEL and Fedora, Alpine, FreeBSD, Android, then Google Play and Windows Update products), or **All feeds**
  to list and search every feed that keeps a package list at once. Staging copies the catalog of Chocolatey (NuGet v2) feeds and of
  the winget community repository once a day (names, versions, summaries and tags; no packages:
  a few MB), so those tabs list and search everything at once, offline; **Read the index now**
  copies it again. Settings → App updates turns the copy off or changes how often it runs. Until
  the first copy, and for other NuGet feeds and private winget sources, staging asks the feed
  (winget only answers searches by package ID or name). Tick packages on any
  tab and they join the allow list. Tracked packages and packages the blocklist covers can't be
  ticked. Portable versions of apps that also have an installer version are hidden until you tick
  **Show portable versions** ([details](APP-STORE.md#portable-versions)).
- **apt repositories** (Debian, Ubuntu, vendor repositories such as Microsoft's or Docker's): add
  them under Settings → App feeds as *apt repository* with the suite (`bookworm`, `resolute`), the
  components (`main contrib`), the architecture and the repository's **signing key** (its armored
  `.asc`). Staging reads the signed `Release` file, refuses it unless the key signed it (or it
  expired), checks each `Packages` index and each `.deb` against the SHA-256 the signed files give,
  and stores the package list so the tab lists and searches it at once. **Read the index now**
  refreshes it; otherwise staging rereads it at the feed's check interval. A tracked `.deb` reaches
  devices as a `desktop.applications@1` setting (format `deb`); its dependencies come from the
  device's own repositories, as with any `.deb` in the content store.
- **Presets**: under Settings → App feeds, **Start from a preset** fills in a ready-made feed: Debian
  11, 12 and 13 and Ubuntu 22.04, 24.04 and 26.04 (each with its updates and security suites), Rocky,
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
- **Windows Update products**: the products and their classifications with update counts from the
  imported Windows update catalog; tick products to list their updates. **Windows
  update catalog** below them keeps Microsoft's offline catalog (`wsusscn2.cab`, about 700 MB) up to
  date: [see below](#the-windows-update-catalog).
- **Import a list of packages**: paste one package ID per line for one feed (`choco list`,
  `winget export` and `apt list` output work as they are).

Worked examples of searching each kind of feed, Google Play and the type-ahead suggestions
(`zip` finds NanaZip and 7-Zip) are in [App store management](APP-STORE.md#finding-apps).

![Package browser](images/console-package-browser.png)

#### The Windows update catalog

**Settings → Windows and driver updates → Windows update catalog**, or **Apps → Feeds** with the feed
**Windows Update products**. MyDM downloads the catalog from Microsoft,
checks Microsoft's signature and imports it; new updates then go through your approval rules.

![Windows update catalog](images/console-windows-update-catalog.png)

- **Download and import now** starts it at once. The bar shows the download and then the import,
  which takes a few minutes. You can leave the page.
- **Schedule**: every week by default. Choose every day, every two weeks, every 30 days, or **Only
  when I start it**. Any other interval is under **Settings → Windows and driver updates → Windows
  update catalog**. The schedule starts once a Windows device is enrolled or a catalog was imported.
- **Last download** says what came of it. When Microsoft has no newer catalog, nothing is
  downloaded. After a failure MyDM tries again after an hour, then less often, up to once a day.
- **No internet on the server?** Open **Upload the file instead**: get the file from Microsoft
  (`go.microsoft.com/fwlink/?LinkId=76054`) on another PC and choose it there.

MyDM keeps the newest two downloaded catalogs and any a policy names, and deletes older ones
(**Catalog files kept** in the same settings).

A policy with **Windows updates** keeps the catalog it was published with. **Policies with an older
catalog** on this page lists the assigned ones. **Move to the newest catalog now** publishes a new
version of each policy that can move, with nothing changed but the catalog. PCs then download it
(about 700 MB each) and scan again, so some may show updates as missing that the older catalog didn't
know. The list says what to do about the others:

| Status | What to do |
| --- | --- |
| It has unpublished changes | Publish or discard them |
| These groups don't have the policy's newest version | Assign the newest version, if you want them to follow |
| The catalog comes from a policy or template it is built on | Change it there, then publish this policy again |
| Its catalog was never imported here | Choose a catalog in the policy |

To have MyDM do this by itself after each import, an Owner turns on **Move policies to the newest
catalog** in the same settings. It is off by default.

**Files of approved updates**, further down, are what PCs install from. Tick **Download the files of
approved updates** and MyDM gets them from Microsoft as soon as you approve or offer an update, and
checks each one against Microsoft's signed catalog. It is off by default, because one monthly update
for Windows is often 1 GB or more. The limits are in the same settings: **Space for update files**
(100 GB), **Largest update file** (8 GB) and **Update files at a time** (2).

- The list shows the files still missing, how far each download is, or why it failed. A failed file
  is tried again by itself; **Try the failed files again now** doesn't wait for that.
- Uploads allowed on your server (`MDM_CONTENT_MAX_MB`, 4096 MB if not set) limit these files too.
  Raise it if a file is reported as too large.
- When the space is used up, nothing more is downloaded. Raise the limit, or let
  **Settings → Storage and cleanup** delete files no longer used.
- With your own WSUS server MyDM downloads no update files.

#### Where PCs get Windows updates

**Settings → Windows and driver updates → Windows Update server**, also asked by the first-run setup.
**Windows updates come from** has three choices:

| Choice | What PCs do | Where you approve |
| --- | --- | --- |
| **Not managed** (the default) | Keep the Windows Update settings they have. Coming back to it puts their previous settings back | Wherever you do now |
| **MyDM's built-in WSUS function** | Windows Update asks MyDM and is offered only approved updates. Until you approve some, PCs get none, so [import the catalog](#the-windows-update-catalog) and approve updates first | In MyDM |
| **Your own WSUS server** | Windows Update asks the server whose address you give, e.g. `https://wsus.example:8531` | On your WSUS server, for updates and drivers. MyDM only points PCs at it |

The section shows only what fits the choice: nothing more with **Not managed**, the server's address with
your own WSUS server, and for both servers how updates install (automatically at an hour, or when the user
agrees). MyDM's function needs no address. Under **Advanced** you can give it another one and stop PCs
asking Microsoft. Hidden fields keep their saved values. The choice reaches every device group in its `Settings: <group>` policy at
the next sync; only Windows devices use it. To give one group another server, or to try it on a few PCs
first, leave the server choice as it is and add **Windows Update from the MDM (WSUS channel)** to a policy
of that group: a policy's own setting wins over this choice.

With MyDM's function, PCs use the address they enroll with (`MDM_PUBLIC_URL`). Behind a
[reverse proxy](REVERSE-PROXY.md) MyDM gives them the console's address instead, because Windows can't use
the devices' own name. You can give another address
under **Advanced**, e.g. when Windows Update must reach MyDM on another name or port.
Over https, Windows itself must trust the certificate. If it comes from MyDM's own CA, add its root to a
**Trusted certificates** setting first.

**Driver updates** are a separate switch (**Look up driver updates**, on by default), see
[Driver updates](DRIVER-UPDATES.md).

With **your own WSUS server**, that server holds the approvals of Windows updates and drivers, so MyDM
does none of it: it doesn't download the catalog, and it doesn't look up, download or approve updates
or drivers. Those buttons are greyed out with a note, and the server refuses them too. On the Settings page, the catalog and driver settings are then greyed out with the reason, and keep their values. Revoking an
approval made earlier and rolling an update or driver back still work. Choosing MyDM's function again
turns everything back on with the settings it had.

#### From a feed to the app store, step by step

This walkthrough takes three apps from two kinds of source to the app store on devices: NanaZip and
7-Zip from Chocolatey (Windows) and htop from Debian's repository (Linux), plus an Android APK. The same steps work for any feed and package.
The pictures come from a sample server, so some of them show other apps.

1. **Add the feeds** (Settings → App feeds). Pick the type; the Chocolatey community feed and the
   winget community repository fill in their own name and address, so **Add feed** is all they need.

   ![Adding the Chocolatey community feed](images/console-store-01-feed-chocolatey.png)

   An apt repository also needs its suite, components, architecture and the repository's signing key
   (for Debian 12, the `debian-archive-bookworm-automatic.asc` key from any Debian 12 system's
   `/etc/apt/trusted.gpg.d/`). Staging then reads the signed index; the Package browser shows how
   many packages it holds and that the signature was checked.

   ![Adding Debian 12 as an apt repository](images/console-store-02-feed-apt.png)

   ![The feeds](images/console-settings-feeds.png)

2. **Pick the packages** (Apps → Feeds). Pick a feed in the list, search it and tick what you want,
   from as many feeds as you like, or type names under **Find apps**.

   ![Searching Chocolatey for zip](images/console-package-browser-search-chocolatey.png)

   ![NanaZip, 7-Zip and htop picked under Find apps](images/console-package-browser-allowlist-picks.png)

3. **Track them.** Choose how new versions are approved and click **Track 3 apps**. Staging fetches each package at once, converts it into the content store and checks it.

   Set **Show** to **Not in a policy** in the catalog to find the apps you have just tracked:

   ![Newly tracked apps in the catalog](images/console-store-07-tracked.png)

4. **Approve a version** (Apps → Catalog → Waiting for approval). New versions wait out the quarantine; to
   approve one earlier, tick it, click **Approve**, tick it again in the window that opens and give a
   reason (it goes into the audit log). A version staging hasn't converted yet (no installer shown)
   can't be approved; the window says how many are left out.

   ![Approving two apps: every version the decision covers](images/console-store-08-approve.png)

   Set **Status** to **Approved** to see what has been approved, and why:

   ![Approved versions](images/console-store-09-approved.png)

5. **Offer it in the app store.** On the catalog row or the app's page, click **Add to policy**,
   pick the policy and **Offer in the app store**, then **Add**. This writes a `desktop.store_app@1` setting into a new signed version of the
   policy; later approved versions replace it by the group's rollout rules.

   ![Adding an app to a policy](images/console-store-10-offer.png)

6. **Android apps** come from APKs you upload under Apps → Feeds (the catalog also lists the tracked
   Windows and Linux apps, each with its platform). The server reads the package
   name, version and signer and shows the `android.applications@1` value; add it to the policy with
   **installType** `AVAILABLE` to offer it in the phone's app store (`FORCE_INSTALLED` installs it on
   every phone instead). **Add to policy** on the app's row does this for you.


7. **Check the policy and assign it.** The policy now holds one setting per app; each platform takes
   only its own. Assign the policy to a group from the policy's **Device groups** section
   (**Assign to group**), or from the group (Groups → **Add a policy…** → **Save and sign**).

   ![The app store policy](images/console-store-12-policy.png)

   ![The policy assigned to a group](images/console-store-13-group.png)

Devices pick the change up at their next sync. Users then find the apps in the tray's **App store**
menu on Windows and Linux and in the agent's **App store** screen on Android, with a progress
notification while each app downloads and installs: see [Windows and Linux](WINDOWS-LINUX.md#app-store)
and [Android](ANDROID-MANAGEMENT.md).

### Keys

**Settings → Keys and secrets → Signing keys** (the old address `#/keys` opens it). Signing keys and the key manifest. Online keys (policy, command, vault) are generated here; the trust root
stays offline: **Download draft manifest**, sign it on the offline machine with
`mdm-keytool manifest-sign`, then **Upload signed manifest**. Activate a new key only after devices
have the manifest that announces it; **Revoke** is the emergency path. A role's active key can only
be revoked together with a replacement: create a next key, publish a manifest that lists it, and
**Revoke** then offers to activate it in the same step. The last valid trust root can't be revoked.

**New vault key** makes the next key that devices seal admin passwords and recovery keys to. When you
activate it, the server seals every stored password again with it in the background; the old key still
opens what hasn't been moved yet. To replace a vault key that may have leaked, activate the new one
first, then revoke the old one. From the command line: `mydmctl keys`
([guide](ADMIN-CLI.md#replacing-a-signing-key)).

After a change of keys MyDM signs stored policies, group assignments and open commands again with
the active key, so you don't publish them again. The page lists what the active keys haven't signed.
An item without a reason is signed within the hour. A refused item isn't what the audit log says
MyDM signed: find out who changed the database, then publish the policy, assign the group's
policies or send the command again.

![Signing keys](images/console-keys.png)

#### The key-encryption key

The server seals the secrets it stores (signing keys, CA keys, offline codes, second factors, secret
settings and more) under the first key in the environment variable `MDM_KEK`. **Key-encryption key**
on the same page shows how many are under which key. To replace the key, once a year or after a leak:

1. Take a backup. Make a new key with a new name, for example `kek-2:` followed by 32 random bytes in
   base64url (`openssl rand 32 | basenc --base64url | tr -d =`).
2. Put it **in front** in `MDM_KEK` and keep the old one after a comma: `kek-2:…,kek-1:…`. Restart.
3. Everything moves to the new key by itself, usually within a minute. Wait until the page says that
   the old key can be removed.
4. Remove the old key from `MDM_KEK` and restart. Keep it with the backups made until then: they
   can't be used without it.

| Status | What it means |
| --- | --- |
| In use | New secrets are sealed under this key |
| Still needed | Something is still under this older key: keep it |
| Can be removed | Nothing on the server needs it |
| Missing from MDM_KEK | Stored secrets need this key and can't be used. Put it back after the newest key and restart |

If the page says that secrets don't open with the key they name, they are damaged or were made with
another key of the same name. MyDM keeps them as they are, and the server log names their kind.

#### A second admin for key operations

With **Settings → Changes and approvals → Two-admin approval of key operations** on, one Owner asks for a
change to a signing key or certificate authority and a different Owner approves it. It is off by
default. Finish key setup and add a second Owner account before you turn it on.

- The page says that the change **waits for a second admin**, and nothing has changed yet. The request is
  at the top of **Signing keys**, **Certificate authorities** and **Key setup**, and on the home page
  under **Needs attention**.
- The other Owner sees there what will be done: the key and its fingerprint, what it replaces, or which
  keys a manifest adds and revokes. **Approve** does it at once, exactly as asked for. **Deny** closes it.
  You can **Withdraw** your own request.
- A request nobody approves ends after 24 hours (**Key requests expire after**). If the keys changed in
  between, it is closed and you ask again.
- **Revoking a leaked key or authority doesn't wait.** Neither does a manifest that only revokes. Both are
  listed as **Done at once by one admin**. Revoking an active key needs an announced replacement, so keep
  a next policy key and command key ready.
- Asking and approving take a person's own account. API tokens and the emergency account can't do it.
- Turning the setting off needs the other Owner's approval too. If you are the only Owner left, you can
  turn it off alone.

[How a request goes](design/key-inventory-and-rotation.md#a-request) shows its states.

### Keys in the server's environment

Some keys come from the server's settings outside the console, usually the `.env` file beside the compose
file. **Settings → Keys and secrets → Signing keys** lists them below the signing keys, with the date this
server first saw each. Once one has been used longer than its lifetime, the page says what to do and the
[home page](#home-page) shows a tile. Nothing stops working when a key is overdue.

The server never shows, logs or stores a key, nor a hash that could be used to guess it. Keys without a name
are listed by their place in the variable. A key that was already there when the server began to keep these dates
says **may be older**: replace it now if you know it is.

| Key | Variable | Replace after | How |
| --- | --- | --- | --- |
| Key-encryption key | `MDM_KEK` | 1 year | [Put a new one in front and take the old one out once the page says so](#the-key-encryption-key) |
| Backup key | `MDM_BACKUP_RECIPIENTS` | 3 years | `mydmctl keytool backup-key-new --kid backup-2 --out backup-2.txt` on an offline computer. Add its public half, restart, and take the old one out after the next backup. Keep the old private key as long as the backups it opens |
| Reverse proxy key | `MDM_DEVICE_PROXY_KEYS` | 1 year | [Change it on both sides](REVERSE-PROXY.md) |
| Diagnostics key | `MDM_DIAGNOSTIC_KEYS` | 1 year | Put a new one beside it, restart, change what sends it, then take the old one out. Not needed: just take it out |
| Feed-credential key | `MDM_FEED_SEAL_KEY` | 1 year | `mdm-staging --new-feed-key feed-2` makes a pair. The private half goes in front of `MDM_FEED_KEYS` on staging, the public half replaces `MDM_FEED_SEAL_KEY`. Take the old private half out once staging has sealed the credentials again (audit entry `app_feed.credential_resealed`) |
| Admin token | `MDM_ADMIN_TOKENS` | 1 year | Take it out if you have an Owner account or [an emergency account](#the-emergency-account-owner). Otherwise put a new one beside it, change what uses it, then take the old one out |

A new random key: `openssl rand -hex 32`; for `MDM_KEK`, `openssl rand 32 | basenc --base64url | tr -d =`. Give a new
key a new name (`kek-2`, not `kek-1` again): the server tells named keys apart by name only.

The lifetimes are settings under **Settings → Keys and secrets → Signing and certificates**; 0 turns a reminder off.
`mydmctl pki health` prints the same reminders.

### Certificate authorities

**Settings → Keys and secrets → Certificate authorities** lists the root CAs and the intermediates
they signed. Devices trust the server through the root CA, whose key stays offline. Replace the root
before it ends (15 years), when its key may have leaked, or as a drill. Devices stay connected
throughout, also those that are switched off during the whole change.

```mermaid
stateDiagram-v2
  [*] --> active: first root registered
  [*] --> next: later root registered
  next --> active: Switch to it
  next --> retired: Give up
  active --> retiring: another root is switched to
  retiring --> retired: Retire
  retiring --> revoked: Its key leaked
```

If Key setup made your keys, you need only the browser and your **recovery kit**:

1. **Make the next root**: pick the recovery kit and type its passphrase, then choose a passphrase for
   the new kit (the old one is fine). The browser makes the next root, lets the old one sign it, and
   downloads a **new recovery kit** that holds both. Open the downloaded file once more to check it.
   Only then is the new root registered, and only its certificates are sent. Keep the new kit offline
   in place of the old one. Devices learn the new root at their next sync, and the page counts how
   many know it.
2. **Switch to it** once they do. If some don't, the page says how many and asks you to confirm.
   Phones and PCs enrolled from now on pin the new root; copied install commands keep working.
3. Create each intermediate again (**New intermediate**), then **Sign waiting requests** with the new
   kit. The server changes its own certificate within a minute.
4. **Retire** the old root. The button works once no intermediate in use is signed by it.

If the tab closes after the new kit was downloaded, start again with **that** kit: the page finds the
root that was never registered and offers to register it. The page drops the opened keys when a step
ends, and after ten minutes without a click.

With keys on an offline machine, replace the steps that need a key:

- Step 1: run `mydmctl keytool ca-root-next --key root-ca.json --out root-ca-2.json`, keep the new file
  offline like the old one, then open **Register a root** and paste the line the command printed.
- Step 3: download each request, sign it with
  `mydmctl keytool ca-sign-intermediate --key root-ca-2.json --csr … --out …`, and upload the
  certificate.
- Both uploads also take the files other tools write: PEM, CER, DER and P12 (the page asks for a P12
  file's password). The browser reads the file and sends only the certificate, also when the file
  holds a private key.
- `mydmctl keytool kit-open` turns a recovery kit into these files: `root-ca.json`, `root-ca-rsa.json`,
  and `root-ca-2.json`, `root-ca-3.json` and so on for roots made later. Use a `mydmctl` at least as new
  as the server: an older one writes only the first root.
- `mydmctl keytool kit-make` does the reverse: it makes a recovery kit from the key files, so a server
  whose keys were made on the command line can use the buttons above too:

  ```sh
  mydmctl keytool kit-make --key root-ca.json --key root-1.json --organization "Example Co" --server-root <SHA-256 of the root> --out mydm-recovery-kit.age
  ```

  Give every trust root, root CA and release key file with its own `--key`, root CAs in the order they
  were made. `--server-root` takes the SHA-256 of the root CA in use, or its certificate as a file, both
  from the page above, and refuses to write a kit that can't sign for that server. The command asks for a passphrase of at least 16 characters, twice. It checks each key,
  opens the new kit once to be sure, and leaves the key files as they are. Only your own account can read the new
  kit; a USB stick without file rights can't keep that, and the command then says so. Keep the kit offline, and
  delete key files you no longer need only after the kit opened in the console.

**"This kit doesn't hold the root CA in use"** means the kit was made for another server, or before the
root was replaced. The message says which server the kit was made for and when. Open the newest kit of
this server, or make one with `kit-make` as above.

**Certificates and keys in other formats**

- **Certificate**, on each root and intermediate, shows it as PEM text with **Copy PEM**, and saves it as
  a PEM, CER or DER file (CER and DER have the same content; Windows opens `.cer` by itself).
- **Root keys in your recovery kit** opens the kit in the browser. Each root's private key can be shown
  and copied as PEM, or saved with its certificate as a PEM file or as a P12 file with a password you
  choose (at least 16 characters). Nothing is sent. Whoever has such a file can make certificates your
  devices trust: keep it offline, and delete copies you no longer need.
- The private keys of intermediates stay on the server, encrypted, and can't be shown or saved.

**Its key leaked** retires the old root and also stops sending it to devices that were away. Devices
that know only that root must then be enrolled again; the page shows how many that may be.

- Agents older than this feature count as not reporting. They stay connected through the old root's
  signature on the new one, until the old root ends.
- On a personal phone with a work profile, MyDM's part outside the work profile keeps the old root
  and reaches the server the same way.
- A branch edge whose certificate came from an old **edge** intermediate renews it by itself. Create
  the new intermediate before you retire the old root.
- With **two admins** required in Settings, somebody else than the admin who registered a root has to
  switch to it.

**Certificate health**, at the top of the same page, shows when each root and intermediate ends,
with the days left, and how many device, edge and staging certificates are valid, end soon or have
ended. Only each holder's newest certificate counts, and retired devices and revoked certificates are
left out. Agents renew their certificate at 70 % of its lifetime, so one that ends soon or has ended
is usually a device that has been offline for a long time. The **Key** column tells ECDSA and RSA
authorities apart.

**Server certificates**, below that, lists the certificate each part of the server shows right now:
the **Device API**, **MQTT push**, the **Silent sign-in address** and the **Reverse proxy files**
MyDM writes for your own proxy. Each row gives the machine or container it runs on, the names, the
issuer, the first digits of the SHA-256 (point at them for all of it), the end and the next renewal.

- Certificates made from the server TLS CA renew themselves once two thirds of their 47 days have
  passed (16 days before they end). When that fails, the row says why and since when; after an hour
  you get a warning. The service goes on with the certificate it has and tries again every minute.
- A certificate from files (`MDM_TLS_CERT`, `MDM_SSO_DEVICE_CERT`) is yours to renew. You get a
  warning once it ends within **Certificates ending soon**, or in the last quarter of its lifetime if
  that is shorter. After replacing the files of `MDM_TLS_CERT`, restart the server: until then the
  row shows the old certificate, because that is still the one in use.
- A part of the server that stops disappears from the list within 15 minutes.

Once the root or an intermediate in use ends within **Settings → Signing keys and certificates → Signing and certificates → Warn
before a certificate authority ends** (default 180 days), everyone who can see the keys gets a
warning on every page, which **Later** hides until the next sign-in. The same warning appears for a
server certificate that needs you. Start a replacement then:
devices need time to learn the next root. **Certificates ending soon** (default 30 days) sets what
counts as ending soon for the issued certificates. `mydmctl pki health` shows the same.

**What the certificates say.** A root made by **Key setup** names the **Organization** setting as O
and the **Region** setting as C (`mydmctl keytool ca-root-new --organization … --country …` offline;
default O=MyDM). A new intermediate takes the same two settings, each else the root's, and the
certificates it issues (devices, edges, staging machines, the server's own) copy the organization and
country of their intermediate, so the whole chain names one organization. When the settings change,
the upgrade check **Certificate authorities name your organization** asks you to create the
intermediates again. Those certificates also carry where to fetch their
issuer's certificate (`/pki/ca/<id>`, Authority Information Access) and its revocation list
(`/pki/crl/<id>`, CRL Distribution Points), both public on the device API. The addresses start with
`MDM_PKI_URL`, else `MDM_PUBLIC_URL`; with neither set the certificates carry no addresses. Windows
and browsers use them to complete a chain and to check revocation. Roots and intermediates carry no
such addresses: the root is offline and publishes no revocation list.

**Key types.** Roots and intermediates are ECDSA P-384 (servers set up before 26.12.17 have P-256,
which keeps working). The server TLS chain can have an RSA 4096 twin, with its own root, for clients
that take only RSA; the server sends the RSA chain only to them. Code signing can have one too, below
the same RSA root ([RSA and ECDSA signatures](#rsa-and-ecdsa-signatures)). **Key setup** makes both on a new
server. On an older one, make an RSA root offline with
`mydmctl keytool ca-root-new --key-type rsa-4096`, register it under **Register a root**, then create
a **Server TLS** intermediate with key **RSA 4096** and sign it with that root. The **Key** column
shows each CA's type, and the upgrade check **Certificate authorities use ECDSA P-384 and RSA 4096**
lists what is left. Every root in use goes into the trust store of every Windows, Linux, FreeBSD
and Android device through the built-in **MyDM roots** policy (see
[MyDM roots on every device](#mydm-roots-on-every-device)), which gets a new version by itself
whenever a root is added, switched to or retired.

**Withdrawing a certificate authority.** Nothing that devices or the server depend on can be
withdrawn without a replacement, so no device is locked out by accident:

- A **pending** intermediate (request not yet signed): **Cancel** discards it.
- An ECDSA intermediate **in use**: create a new one with **New intermediate** and sign it; that
  retires the old one. Certificates it issued keep working until they are renewed or end.
- The RSA server intermediate in use: **Withdraw**. Clients that take only RSA can no longer reach
  the server; everything else uses the ECDSA chain. The RSA code-signing intermediate can be withdrawn
  as well: new files are then signed with ECDSA. The one kind of signature Windows devices still trust
  can't lose its intermediate that way.
- A **retired** intermediate whose key may be in other hands: **Its key leaked** revokes it and every
  certificate it issued (they go on its revocation list). The console says how many devices hold
  such a certificate and asks you to confirm that number: those devices lose their connection and
  must be enrolled again. This stops the certificates the intermediate issued from being accepted
  by the server. For a leaked **server TLS** (or edge) key it also stops anyone posing as the server:
  the revoked intermediate and its key go into the signed list of roots, and agents of this release
  refuse any server that presents it, or any other certificate with its key, from their next sync,
  without a new root. A leaked key can't be used again: a root or intermediate with that key is
  refused, and a CA can't be revoked while another one in use has the same key. Older agents and other clients
  don't fetch revocation lists: until every device runs an updated agent, also replace the root
  (the rotation steps above) and retire the old one as **Its key leaked**.
- Roots: an ECDSA root is retired after switching to its successor (see the rotation steps above).
  The RSA root, which agents don't rely on, can be withdrawn once its intermediates are; devices
  drop it from their trust store with the next version of the **MyDM roots** policy.

### Blocking a revoked CA

When the key of an intermediate CA leaked, **Its key leaked** in its row revokes it, with every
certificate it issued. Windows doesn't notice by itself: it goes on accepting a program that CA
signed. So the same form offers **Block it on Windows devices too**. At their next sync, Windows
devices then put the CA into their Untrusted Certificates (`windows.untrusted_certificates@1`).

What changes on a Windows device:

- A person can't start a program that CA signed as administrator: Windows' prompt has no **Yes**
  button. Every signature check calls the signature not trusted.
- AppLocker rules that allow its publisher no longer match. App Control goes on allowing only the
  exact files your policies install, by their hash.
- **A program started normally still starts**, as an unsigned one would. Only an
  [app control list](APP-CONTROL.md) stops it.

Your own programs signed by that CA are refused too, until they are signed again. In this order
nothing of yours is refused in between:

1. Make a new code-signing CA, if there isn't one in use yet (**New intermediate**).
2. **Its key leaked** in the row of the old one. With files in use the form counts them and leaves
   the box unticked. Tick it all the same when somebody may already be signing with the stolen key.
3. **Blocking** in the row, then **Sign these files again**. MyDM signs each upload again and moves the
   policies to the new copies. A policy with a draft, or an older version in use, you change by hand;
   the list names it.
4. **Block on Windows devices**.

**Allow again** takes the block back; the CA stays revoked. With two-admin approval, blocking can be
done at once by one admin, and allowing again needs a second one. The page counts the devices that
follow. Devices with an older agent change nothing and stay compliant.

A CA revoked before MyDM could do this is blocked by itself once no policy uses a file it signed.
Until then the page and the upgrade check say that it waits. Design:
[Untrusted certificates](design/untrusted-certificates.md).

### Code signing

MyDM signs Windows programs (EXE) and installers (MSI) that you upload to the app catalog without a
signature, so Windows shows your organization as their verified publisher, installs them without a
warning about an unknown publisher, and lets them through rules that require signed software
(AppLocker or App Control publisher rules, PowerShell's AllSigned). Files that are signed already,
by their maker, are never changed. Design: [Code signing](design/code-signing.md).

**Set it up once:**

1. **Settings → Keys and secrets → Certificate authorities → New intermediate**, **Used for**
   *Code signing*. Download its certificate request, sign it on the offline machine with
   `mydmctl keytool ca-sign-intermediate --key root-ca.json --csr code_signing.csr.pem --out
   code_signing.pem`, and upload the certificate. Do it twice, once with key **ECDSA P-384** and once
   with **RSA 4096**, each signed by the root of the same kind, to have both kinds of signature.
2. Optionally **Settings → Keys and secrets → Code signing**: the **Publisher name** Windows shows
   (empty: your Organization under Branding), and where time stamps come from.

That's all. At the first upload of an unsigned EXE or MSI the server makes its code-signing
certificate and its time-stamping certificate under the code-signing CA, signs the file and
time-stamps it. The upload's result shows **Signature: Signed by MyDM as …**, and the value to add
to a policy points at the signed copy (the file as uploaded stays in the content store). Uploading
the same file again gives the same signed copy. A file uploaded before the CA existed can be signed
with `POST /api/v1/content/<sha256>/sign`; then point the policy at the new SHA-256, or upload the
file again.

#### RSA and ECDSA signatures

MyDM can sign with RSA 4096 and with ECDSA, each with a code-signing CA below a root of its own. Keep
both: if one of the two is ever broken, you can move to the other without setting up a new CA first.
**Settings → Keys and secrets → Code signing** shows both under **Kinds of signature**.

- **New files** are signed with RSA once its CA is in use, else with ECDSA. The setting **Kind of
  signature** can keep them on ECDSA. A file gets one signature, because an MSI can hold only one and
  Windows 7 sees only the first. Its time stamp comes from the same side.
- **Files signed before** keep their signature, and Windows trusts both.

If one kind of signature is no longer safe, for example ECDSA:

1. **Sign again with RSA 4096** signs every file that policies use and that has an ECDSA signature
   again, from the file as it was uploaded, and publishes the policies with the new copies. Devices don't
   install an app again because of this. A policy with an unpublished draft is left alone and named, and
   so is a group that is kept on an older version of a policy.
2. **Stop trusting ECDSA signatures** takes MyDM's ECDSA root and its publisher certificates off
   Windows devices at their next sync, and MyDM never signs with ECDSA again. Files that still have the
   old signature then count as not trusted; the console shows how many and asks you to confirm.

It works the same way for RSA. The console says what each one costs:

| | Stop trusting ECDSA | Stop trusting RSA |
| --- | --- | --- |
| Signatures | Files signed with ECDSA are not trusted on Windows | Files signed with RSA are not trusted on Windows |
| Browsers and other programs on Windows | Stop trusting server addresses with MyDM's ECDSA certificate, such as the console's when it uses one | Programs that take only RSA certificates can't reach the server |
| MyDM's agent | Keeps its connection | Keeps its connection |
| Linux, FreeBSD and Android | Nothing changes | Nothing changes |

You can't stop trusting both, nor the only one with a CA. **Trust again** undoes it. In an app control
list, an entry for a publisher no longer covers files with a refused signature; apps that MyDM installed
and files approved by hash stay allowed, by their hash. This needs the agent of this release: an older
one keeps the rules it made for the signer until its App Control policy changes.

A root that you gave devices yourself, with a **CA certificates** setting of your own or outside MyDM,
stays where it is: remove it there too.

On the command line: `mydmctl pki code-signing`, `signed-files`, `sign-again`, `stop-trusting` and
`trust-again` (each of the last four with `ecdsa` or `rsa`). With two admins for key operations on,
stopping and trusting again wait for the second one.

**Time stamps** keep a signature valid after the signing certificate ends (after two years; it is
renewed by itself 30 days before):

- **MyDM's own time-stamping authority** (default): works without the internet. Windows trusts it
  through the MyDM root.
- **A time-stamping server**: e.g. `http://timestamp.digicert.com`, through the outbound proxy.
  When it can't be reached, MyDM's own is used.
- **Off**: signatures end with the certificate.

With **Time stamps for other tools** on, MyDM answers RFC 3161 requests at `/pki/tsa` on the device
address, so your own builds can time-stamp with it:
`signtool sign /fd sha256 /tr http://mdm.example:8081/pki/tsa /td sha256 app.exe`, or
`osslsigncode sign … -ts http://mdm.example:8081/pki/tsa`.

**Trust on Windows devices** (on by default): every device group's Settings policy gets the setting
**Trust files MyDM signs** (`windows.code_signing_trust@1`): the MyDM root goes into Trusted Root
Certification Authorities, the code-signing CA into Intermediate Certification Authorities and the
code-signing certificate into Trusted Publishers. Devices outside MyDM can be given the same three
certificates by hand (**Certificate authorities** shows them for download). Turn it off where
Windows shouldn't trust the MyDM root.

**Renew or revoke:** `POST /api/v1/code-signing/renew` with `{"purpose": "code_signing"}` (or
`timestamping`, and `"key_family": "ecdsa"` or `"rsa"` to choose the side) issues a new certificate now;
files signed before stay valid. Add `"revoke": true`
only when the key may have leaked: the old certificate goes on the code-signing CA's revocation
list, Windows devices stop trusting what it signed, and those files must be signed again.
`GET /api/v1/code-signing` lists the certificates. Every signature (`content.sign`) and every new,
retired or revoked certificate (`pki.signing_cert.*`) is in the audit log, and so are signing files
again, stopping and trusting again (`codesign.sign_again`, `.stop_trusting`, `.trust_again`).

### Access

**Settings → Console and access**: console accounts, API tokens and single sign-on, each its own
section (the old address `#/access` opens Console accounts). API tokens for scripts and integrations, each with a role, an optional device-group scope and an
expiry. The secret is shown once.

![Access](images/console-access.png)

### Roles

**Settings → Roles** (Owners only) lists every role, what it may do and who holds it. Built-in roles
can't be changed. To make your own, press **Copy** on the closest one (or **New role**), give it a
name and tick permissions on or off; they are grouped by area. Then pick it wherever you pick a role:
console accounts (also in the CSV import, by its name), API tokens and single sign-on groups. Limits
to device groups work as with built-in roles.

- Managing roles, accounts, API tokens, single sign-on, signing keys, security settings and server
  updates stays with Owners and can't be part of a custom role.
- Changing a role's permissions signs out everyone who holds it; API tokens get the new permissions
  at once. **History** shows every change, and the audit log who made it.
- A role somebody holds can't be deleted: give its holders another role first.

![Roles](images/console-roles.png)

![Choosing a role's permissions](images/console-role-edit.png)

#### A second admin for roles and accounts

With **Settings → Changes and approvals → Two-admin approval of roles and accounts** on, one Owner asks for
a change that gives somebody more rights and a different Owner approves it. It is off by default. Before you
turn it on, add a second Owner account and make [the emergency account](#the-emergency-account-owner): it
can't be made, nor get a new password, while the setting is on.

- These wait: making, changing or deleting a custom role; making or importing accounts; a role that allows
  more, more device groups, enabling a disabled account, or a new password for another Owner; making an API
  token; saving single sign-on.
- Any right gained waits, even one: from Helpdesk to Read-only waits, because Read-only also sees enrollment
  and sites.
- Taking rights away never waits: a role that allows nothing new, fewer device groups, disabling or deleting an account,
  revoking a token. Nor does a new password for somebody who isn't an Owner.
- The page says that the change **waits for a second admin**, and nothing has changed yet. The request is at
  the top of **Console accounts**, **Roles**, **API tokens** and **Single sign-on**, and on the home page.
- Copy a new token, or an import's first passwords, when they are shown. They are shown only then and work
  once the request is approved.
- The other Owner sees there what will change. **Approve** does it at once, exactly as asked for. **Deny**
  closes it. You can **Withdraw** your own request.
- A request nobody approves ends after 24 hours (**Role and account requests expire after**). If the role or
  account changed in between, it is closed and you ask again.
- Asking and approving take a person's own account; API tokens can't do it. The emergency account can still
  repair accounts and single sign-on, at once and visibly.
- Turning the setting off needs the other Owner's approval too. If you are the only Owner left, you can turn
  it off alone.

[How a role request goes](design/role-based-access-control-for-admins.md#how-a-role-request-goes) shows its
states.

### API documentation

What scripts and integrations can do with the admin API. Open it from **About**, or from **Settings →
API tokens**. The page lists the calls your own role may use, grouped by area; type part of a path, a
word or a permission to narrow the list. Opening a call shows its permission, parameters, body and
answers, and an example `curl` command that takes the token from the variable `MYDM_TOKEN`. **Link to
this call** gives an address you can share. The page only describes calls, it never sends one.

**Download OpenAPI file** saves the same description for code generators and API clients. Later
releases can add fields and values, so clients must ignore the ones they don't know.

![One call with its body and answer](images/console-api-docs.png)

### Audit

Every admin and device action, newest first, and whether the hash chain still verifies. A target
that is a device, a device group or a policy opens it while it still exists. **Details**
opens what was recorded for an entry as a readable list or table, with **View as JSON**. The list is
paged like the other long lists. The same readable view with **View as JSON** is used wherever the
console shows a policy value, such as after uploading an APK or a desktop package and on the App
updates page.

![Audit entry details](images/console-audit-detail.png)

![Audit](images/console-audit.png)

### Updates

Updates of MyDM itself: the agent packages the publisher's signed index offers and where each is stored, the signed agent releases and their rollout (per group, **Update now**, **Halt**, trial group, A/B test, **Promote**, stages), the same phases for app and Windows update deployment, and server image updates carried out by the updater on the container host. Guide: [UPDATES.md](UPDATES.md).

![Updates](images/console-updates.png)

### Settings

**Settings** holds everything you configure, in one place. A tree beside the page lists every section:

| Group | Sections |
| --- | --- |
| **Organization** | Name, helpdesk and language (branding, helpdesk, region and language) |
| **Console and access** | Console accounts; Roles; API tokens; Single sign-on; Single sign-on for web apps (SSO apps and its settings); Sign-in and protection (sessions, lockout, unrecognised traffic and bans) |
| **Keys and secrets** | Signing keys and certificates; Credential vault |
| **Devices** | Enrollment and check-in (enrollment, agent timing); Device users (sign-in, settings sync); Admin rights and scripts; Sites |
| **Apps and updates** | App feeds; App updates (updates, deployment); App checks and rules (malware scan, app control, web apps); Windows and driver updates; MyDM updates (agents, server, packages) |
| **Server** | Internet access; Storage and cleanup; Backups; Log forwarding; Server sizing and environment; Changes, export and import |

A section shows everything that belongs together on one page; its parts are listed under it in the tree
while it is open, clicking a part goes straight to it, and the part you are at is highlighted. Sections and parts each have an address
(`#/settings/<section>`), so you can bookmark or share them. **Find a setting** above the tree narrows it to the
sections and parts whose name, or one of whose settings, matches what you type. The tree shows only the
sections your role may see; a section a newer server adds appears under **Other**. Where these guides say
**Settings → Agent timing**, type that name into **Find a setting** or look under its section.

![Settings: the tree and a section](images/console-settings.png)

![Finding a setting, step by step](images/console-settings-find.gif)

#### Picking from a list

Where a field takes something MyDM already knows, such as a device group, a device, an account, an app or a
time zone, click it to see the list and type to narrow it down. **Enter** picks the marked entry. Fields that
take several, such as the device groups an account is limited to, have a tick beside each entry and show what
you picked below the field, where the cross on each takes it out again.

- If a saved name no longer exists, for example after a group was renamed, the field says so and keeps it until you
  pick another.
- Fields that may name something MyDM hasn't seen yet, such as an app no device has installed, also accept what
  you type. Where these take several, you can paste names separated by commas.
- If your role can't see the list, the field stays a plain text box.

![Picking the trial group from a list](images/console-settings-pick-group.png)

**Pass-through downloads** sit under **Storage and cleanup → Content storage**, below its settings: whether new feed
packages and driver files are fetched from their source instead of kept (and, when it switched itself on, the free
space that did it), how many files live only at their source, and **Changed upstream**: the files whose source no
longer matches or can't be reached, with their feed, what happened and when. **Store** asks staging to fetch such a
file again and keep it once its hash matches (it needs the right to upload content; audited as
`content.store_requested`). Devices report the settings that need it `pending` until then. The same from the
command line: `mydmctl pass-through` ([ADMIN-CLI](ADMIN-CLI.md)).

#### Log forwarding

**Settings → Log forwarding** (Owner) sends the audit log to a syslog server or SIEM on your network as it is written:
who did what to which device, from admins, devices and MyDM itself.

1. Enter the **Log server** as host and port, for example `logs.corp.lan:6514`. It must have a private address: MyDM
   never sends its audit log to the internet. For a SIEM in the cloud, use its forwarder on your own network.
2. Keep **TLS** as the connection where the log server offers it. If its certificate comes from your own certificate
   authority, paste that authority's certificate (PEM). With TCP or UDP anyone on the way can read the entries.
3. Choose **JSON**, or **CEF** for a product that parses it better. Save, then choose **Send a test message**.
4. Turn on **Forward the audit log**. It begins with that change; **Send older entries** sends earlier ones from a date on.

Each entry is one RFC 5424 message with the action as its message ID. The entry's number (`id`) and `hash` let the SIEM
notice a gap or a changed entry. An entry can arrive twice after a broken connection, with the same number. Failed
sign-ins, viewed passwords, wipes, revoked keys and bans have the severity *warning*, everything else *notice*.

While the log server is away, entries wait in MyDM and nothing is lost; after an hour the dashboard says so.
Turning forwarding off or changing the server is sent to the old server as its last entry.

For rsyslog, load `imtcp` with TLS and raise `maxMessageSize` to `64k`, or it cuts long entries. No port has to be opened
on MyDM's side: it makes the connection. On the command line: `mydmctl syslog show|test|resend`.

The pages that used to have their own place in the navigation now open in Settings, and their old
addresses still work: `#/access` (Console accounts), `#/keys` (Signing keys), `#/updates` (Agent
and server updates) and `#/sites` (Sites).

The server-wide settings sections hold, among others: console sign-in and
sessions (session length, idle timeout, minimum password length, lockout, second-factor window),
credential vault, signing key and device certificate lifetimes, enrollment and device defaults,
branding (product name, organization, accent colour, sign-in message), helpdesk contact, region
and default language, internet access (outbound proxy) and app update defaults. Change values and press
**Save** on that card; every server service uses them within 10 seconds, without a restart.

- **Changed** marks a value that differs from the default; **Reset** goes back to it.
- **Set by MDM_…** means the server's environment fixes the value: change it there and restart.
- **Not in use yet** marks a setting stored for a feature still being built (now only **Upload unknown
  public packages** of the malware scan).
- Secrets such as the proxy password are write-only: the page shows only whether one is set.
- Everyone can read the page; Owners and Admins change it, and only Owners change sign-in,
  vault, signing and proxy settings. Every change is in the audit log and under **Recent changes**.
- **Server configuration** at the bottom lists what stays in the environment (addresses,
  listeners, database, key IDs of the key-encryption keys), read-only and with secrets hidden.

- **Devices: agent timing** sets how often agents check in, retry after a failed sync and put changed settings back, and the offline unlock limits, for every device. **Agent timing per device group** below it gives one group its own values (empty boxes use the value for everyone) and shows where each value in effect comes from; **Values for one device** looks a device up by name, serial number or ID. Devices get the values in a signed policy named *Settings: group name*, which the Policies page shows read-only. A policy you write with its own agent timing wins over it for its groups.

![Agent timing per device group](images/console-settings-groups.png)

- **Two-admin approval** (Changes and approvals): when on, a change to a security setting waits under **Waiting for approval** at the top of the page until a different Owner approves it; the requester can withdraw it. Turning it off needs that approval too, so keep at least two Owners (or an Owner and the bootstrap token).

![Waiting for approval](images/console-settings-approval.png)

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
  The same run deletes agent packages that newer versions replaced
  ([what stays](UPDATES.md#replaced-packages-are-removed)); its settings are under Agent packages.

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

![Server sizing: memory bar and features](images/console-settings-sizing.png)

  Below that, **Device reports waiting** shows the reports that arrived while the server was busy: how
  many wait, since when, and the ones that could not be applied, each with its error and **Retry**.
  Reports are applied in the order they arrived, normally within seconds. A device's page says so while
  some of its reports wait. **Reports kept waiting** (Enrollment) is how many may wait; 0 turns the queue
  off, and devices that come while the server is busy are told to come back later.

- **Export and import** copies the changed settings (never secrets) to a file and back; an import lists what it would change, and what it skips, before you apply it.

Branding and the helpdesk contact also appear on the sign-in page ([Signing in](#signing-in)). Devices show the helpdesk from the setting **Helpdesk details** (`mdm.helpdesk@1`) in their policy: the tray menu and Device status window, and the Android status screen's Help card. Demo mode fills in both with a fictional helpdesk for the organization's region.

**Region** (Language card) is the country or region your organization is in. While it is empty, the console sets it from the browser of the first admin who may change settings (its language and region settings); **Use this browser's region** under the field offers the same guess later. `MDM_REGION` in the environment fixes it. Demo mode picks its people, company name and helpdesk number for this region.

![Helpdesk settings](images/console-settings-helpdesk.png)

**Banned clients**, at the end of **Unrecognised traffic and bans**, lists the addresses the server stopped answering after failed sign-ins, failed enrollments or probing, with the reason and when the ban ends; **Unban** lifts one at once (also `mydmctl bans`). Bans are shared by all services, and the limits are the `protection.*` settings.

![Banned clients](images/console-settings-banned.png)

### Your account

Your own sign-in steps as a local account: an authenticator app (TOTP), security keys, a hardware token and recovery codes. Every local account reaches this page, whatever its role, also one that skipped setting up a second step at sign-in. Single sign-on users manage their sign-in at their identity provider.

![Your account](images/console-account.png)

**Signed-in command lines** lists where you signed in `mydmctl` through the console, each with **End**
([guide](ADMIN-CLI.md#through-the-console-single-sign-on-security-keys)).

### About

The server's version, copyright, licence (LGPL-3.0-only with the attribution terms in NOTICE) and links to the source, release notes and issue tracker. On a demo server it also warns that the server runs on demo signing keys ([FIRST-RUN.md](FIRST-RUN.md#demo-mode)).

![About on a demo server](images/console-about.png)
