# Identity, single sign-on and sign-in security

Design of identity in MyDM: the identity providers people sign in with (OIDC and SAML, with Microsoft 365 / Entra ID as the main example), MyDM as a single sign-on provider for web apps, and second factors at the OS sign-in. Added 5 Dec 2026 (renamed from "SAML, Microsoft 365 sign-in and second factors" the same day at the owner's request), asked for by the owner: "for various OS, how to integrate SAML auth, i.e. for M365"; "optional 2FA directly on the login screen of the OS, i.e. U2F, TOTP or HOTP"; "QR registration of TOTP or HOTP token"; "this should be able to register via the MDM tray"; "enrol and unenrol of 2FA"; "reset of the 2FA by admin"; "any web apps can sign in via the MDM SSO"; "the SSO can be configured on or off, with type of SSO offering"; "leverage on the initial SSO during the user login"). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md). **Status: steps 1 to 6 of the build order are built and on main (6 Dec 2026), the rest not built.** The recommended answer to each decision is in bold; the owner may change any.

<!-- toc:begin -->
**Contents**

- [Short answer](#short-answer)
- [What exists today](#what-exists-today)
- [SAML or OIDC: where each fits](#saml-or-oidc-where-each-fits)
- [One web sign-in for every device flow (the sign-in broker)](#one-web-sign-in-for-every-device-flow-the-sign-in-broker)
- [Admin console](#admin-console)
  - [Client certificate at the identity provider](#client-certificate-at-the-identity-provider)
- [SAML 2.0](#saml-20)
  - [Encrypted assertions](#encrypted-assertions)
- [Device enrollment](#device-enrollment)
- [Windows sign-in](#windows-sign-in)
- [Linux sign-in](#linux-sign-in)
- [FreeBSD sign-in](#freebsd-sign-in)
- [Android](#android)
- [Second factors at the OS sign-in (security keys, TOTP, HOTP)](#second-factors-at-the-os-sign-in-security-keys-totp-hotp)
- [Registering and removing factors (tray, QR, console)](#registering-and-removing-factors-tray-qr-console)
- [Lost factors and recovery](#lost-factors-and-recovery)
- [MyDM as an identity provider (SSO for web apps)](#mydm-as-an-identity-provider-sso-for-web-apps)
  - [On or off, and which protocols](#on-or-off-and-which-protocols)
  - [Who signs in, and how](#who-signs-in-and-how)
  - [Federation with the external providers](#federation-with-the-external-providers)
  - [Registering apps in the console](#registering-apps-in-the-console)
  - [Consent](#consent)
  - [Claims and groups](#claims-and-groups)
  - [Token signing keys](#token-signing-keys)
  - [Sessions and logout](#sessions-and-logout)
  - [Silent SSO on managed devices (device-bound)](#silent-sso-on-managed-devices-device-bound)
  - [The OS sign-in starts the SSO session (like Entra's primary refresh token)](#the-os-sign-in-starts-the-sso-session-like-entras-primary-refresh-token)
  - [Why build it in MyDM rather than bundle Keycloak or Authentik](#why-build-it-in-mydm-rather-than-bundle-keycloak-or-authentik)
- [Server, database and API](#server-database-and-api)
- [Upgrades and older agents (rule 5)](#upgrades-and-older-agents-rule-5)
- [Security review points](#security-review-points)
- [Build order (suggested)](#build-order-suggested)
- [Decisions for the owner](#decisions-for-the-owner)
- [Sources](#sources)
<!-- toc:end -->

## Short answer

- **Microsoft 365 does not need SAML in MyDM.** Entra ID speaks OIDC, and every native and device flow Microsoft documents (Windows Entra join and MDM enrollment, Linux brokers, Android's Authenticator broker) is OAuth 2.0 / OIDC. SAML is a browser-only protocol: it has no device-code flow, no native-app flow and no refresh tokens. MyDM's existing OIDC sign-in is the right base for M365.
- **SAML is still worth adding, in one place:** the MDM server's own web sign-in (console and the sign-in broker below), for organisations whose identity provider only offers SAML (AD FS set up that way, Shibboleth, some older SaaS IdPs). Devices never speak SAML themselves; they get a one-time ticket from the MDM's web page, whichever protocol the page used. An Entra tenant federated with a SAML IdP is already handled by Entra.
- **Per OS, the best fit for M365:** Windows: Entra join with MyDM registered as the tenant's on-premises MDM app (needs the native Windows MDM route), or a MyDM "work account" tile for PCs that aren't Entra joined. Linux: let MyDM deploy and configure Himmelblau (any distro), authd (Ubuntu) or SSSD's `idp` provider (RHEL 10, Fedora); `pam_mydm` as a fallback. FreeBSD: `pam_mydm` with the sign-in broker. Android: no OS sign-in exists; enroll through the broker, push Microsoft Authenticator as the SSO broker and optionally turn on Entra shared device mode.
- **Second factors at the OS sign-in are feasible on Windows, Linux and FreeBSD**, verified on the device so they work offline: security keys (FIDO2, and older U2F keys), TOTP and HOTP. People register and remove them from the **tray** (QR code for authenticator apps, touch for security keys); admins can reset them from the console, and an offline unlock code gets a person in when a factor is lost. Android's lock screen can't take a third-party factor.
- **MyDM can also become the identity provider for web apps (optional, off by default):** people sign in to MyDM (password, optional second factor, or through Entra or another upstream provider), and any web app registered in the console signs in through MyDM over OIDC, SAML or both, as the admin chooses. On managed devices the OS sign-in, with its second factor, starts the SSO session, and a per-user device certificate lets the browser use it silently.

## What exists today

| Piece | State | Where |
| --- | --- | --- |
| Console sign-in with OIDC (code flow + PKCE, groups to roles, step-up) | **Built** | `server/services/mdm-api/src/oidc.rs`; [Console sign-in](console-sign-in-local-accounts-and-second-factors.md) |
| Local console accounts with TOTP, HOTP, WebAuthn, recovery codes | **Built** (console only) | same |
| OIDC device enrollment (PKCE loopback, device code, Android Custom Tab) and OIDC groups to policies | Planned | [OIDC user enrollment](oidc-user-enrollment-and-group-based-policies.md) |
| MyDM-account sign-in at the OS sign-in until the first account exists (credential provider tile, `pam_mydm`, Android setup screen) | Designed, branch `feature/user-signin` | [User sign-in on enrolled devices](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md) |
| Credential provider DLL `mydm-credprov.dll` (Ask IT tile, admin unlock tile), sign-in socket `agent_signin@1` | **Built** | contract `docs/contracts/v1.md` |
| Offline unlock codes (`unlock@1`, challenge and response) | **Built** | [Offline codes](../OFFLINE-CODES.md) |
| Native Windows MDM (MS-MDE2 / OMA-DM) | Designed | [Native Windows MDM](native-windows-mdm-ms-mde2-enrollment-and-ms-mdm-oma-dm.md) |
| Identity providers table (`identity_providers`, kind `oidc`; `oidc_providers` before), Entra-specific claims (`tid` + `oid` as the person, app roles, group overage read from Microsoft Graph) | **Built**, branch `feature/identity-providers` | `server/services/mdm-api/src/oidc.rs`, migration `20261205001100_identity_providers` |
| Sign-in broker: page `/s/<code>`, sign-in requests and one-time tickets, enrollment for the person who signs in (desktop loopback and headless code with QR), device user created from the IdP person | **Built**, branch `feature/signin-broker` (Android Custom Tab not yet) | `server/services/mdm-api/src/signin_page.rs`, `server/services/mdm-device/src/signin.rs`, `agent/mdm-agent/src/signin_broker.rs`, contract §34 |
| Second factors at the OS sign-in: holders, factors, recovery codes, device routes, admin reset (server part); agent, tray, `pam_mydm`, credential provider and console to follow | **Partly built**, branch `feature/signin-factors` | `server/services/mdm-device/src/factors.rs`, `server/services/mdm-api/src/signin_factors.rs`, `server/crates/mdm-core/src/signin_factor.rs`, contract §35 |
| Client certificate instead of the client secret at the OIDC provider (`private_key_jwt`), for sign-in and the Graph lookup | **Built**, branch `feature/entra-certificate-credential` | "Client certificate at the identity provider" below, `server/services/mdm-api/src/oidc_client_key.rs`, migration `20261228000300` |
| The Graph connector beyond overage and the [daily check of groups](user-groups.md#the-daily-check-at-the-directory) (user and group sync) | None | this document |

## SAML or OIDC: where each fits

| Surface | Protocol | Why |
| --- | --- | --- |
| Admin console | OIDC (built; any provider with discovery, one per tenant); **SAML 2.0 added as a second provider kind** | Browser sign-in, which is what SAML is for |
| Self-service web pages (sign-in broker, BYOD portal) | OIDC or SAML | Browser sign-in |
| Agent enrollment on Windows, Linux, FreeBSD | Broker ticket (from OIDC or SAML) | Native apps use the system browser; the ticket keeps protocol details on the server |
| Android enrollment | Broker ticket through a Custom Tab | Same |
| Windows Entra join + MDM enrollment | Entra OAuth tokens (Microsoft fixed) | MS-MDE2 federated enrollment carries an Entra access token |
| Linux / FreeBSD login with M365 | OIDC (Himmelblau, authd, SSSD `idp`, `pam_mydm`) | PAM needs a non-browser or device flow; SAML has none |
| M365 apps on Android | Microsoft Authenticator (MSAL broker) | Microsoft's own |

**Device code flow:** Microsoft calls it high risk (phishing) and recommends blocking it with Conditional Access wherever possible, and many tenants do. So MyDM never depends on Entra's device code flow: headless devices use the broker's own pairing code (below), which works when device code is blocked and with SAML IdPs.

## One web sign-in for every device flow (the sign-in broker)

A device that needs a person's identity (enrollment, first sign-in on the OS, binding a user) asks the server for a **sign-in request** and shows the person how to finish it:

1. The agent calls `POST /device/v1/signin-requests` (device certificate; or, before enrollment, the enrollment address with a one-time token) and gets a request ID, a short code (8 characters, no look-alikes) and a URL `https://<server>/s/<code>`.
2. The device shows the URL, the code and a QR code of the URL. A desktop with a browser opens it directly (loopback redirect, as the planned OIDC enrollment); a login screen, a headless server or a FreeBSD console shows the QR and the code for a phone.
3. The page signs the person in with the tenant's identity provider, **OIDC or SAML**, with the IdP's own MFA and Conditional Access, then shows "Sign in on DESKTOP-42 (Windows 11) as alice@example.com?" with Approve and Deny. The device name on the page stops a phished code from being approved blindly.
4. The agent polls (or gets an MQTT nudge) and receives a one-time **ticket**: user ID, display name, UPN, mapped groups, valid 2 minutes, bound to the device and the request. The server never sends the IdP's tokens to the device.

This is one code path for both protocols, it needs no browser on the device, and it works where Entra's device code flow is blocked. Rate limits, expiry (10 minutes) and audit (`signin_request.created`, `.approved`, `.denied`, `.expired`) as for the other device endpoints.

## Admin console

- **Entra ID with the built OIDC sign-in works today**: an app registration (web, redirect `https://<server>/api/v1/auth/oidc/callback`), `openid profile email`, groups claim. Three changes make it robust for Entra:
  - Key users by **`tid` + `oid`** for Entra (Entra's `sub` differs per app, `oid` is the same in every app, so the console, enrollment and the Linux and Windows accounts all name the same person). Other providers keep `iss` + `sub`.
  - **App roles** (`roles` claim) as the recommended mapping for Entra: no group overage, names instead of object IDs. Group object IDs keep working.
  - **Group overage:** when Entra leaves groups out (`_claim_names` / `hasgroups`), read them from Microsoft Graph (`/users/{oid}/transitiveMemberOf`) with the optional Graph connector (client credentials, certificate preferred), or refuse the sign-in with a clear message if no connector is set.
- **SAML 2.0 service provider** (new provider kind): SP-initiated sign-in only (no IdP-initiated, which can't be bound to a request), AuthnRequest by HTTP-Redirect, Response by HTTP-POST to `/api/v1/saml/acs`; metadata imported from URL or XML and refreshed daily; signed Response or Assertion required, [encrypted assertions](#encrypted-assertions) accepted; attribute mapping for user ID (persistent NameID or a named attribute, for Entra `http://schemas.microsoft.com/identity/claims/objectidentifier`), email, display name and groups; groups map to roles exactly as OIDC groups do. Single logout is out of scope (sessions stay short, 12 hours, as today). The SP's signing key and the IdP's certificates go in the key inventory with expiry warnings and two certificates accepted during a change.
- **Step-up** works with SAML through `ForceAuthn="true"` and a check of `AuthnInstant`.
- Local accounts and the break-glass owner keep working beside both.

### Client certificate at the identity provider

At the token endpoint MyDM proves itself with the client secret, or with a key of its own: `private_key_jwt` (OpenID Connect Core §9, RFC 7523). It is for any OpenID provider that takes it; Microsoft recommends a certificate over a secret for Entra ID. Both token requests use the method in use: the code exchange of a sign-in and the client-credentials token for Microsoft Graph (group overage).

**Key.** RSA-2048, made on the server, `kid` `oidc-client-N`, in `secret_keys` (purpose `oidc_client`): PKCS #1 sealed under the KEK with the AAD `oidc_client:<tenant>:<kid>` and re-wrapped with it at start, plus a self-signed certificate of 730 days. No route returns the private half. The admin uploads the certificate; a provider that takes a JWK set instead gets `public_jwk` from the API.

**Assertion.** `iss` = `sub` = client ID, `aud` = the token endpoint of the discovery document, `jti` random, `iat` now, `nbf` a minute back (a provider's clock may be behind), `exp` 5 minutes on. A new one per request, never logged or returned; what the provider says about an error is shown only without anything that looks like a JWT. Header:

| Field | Value | Why |
| --- | --- | --- |
| `alg` | `PS256`; `RS256` only where the discovery document's `token_endpoint_auth_signing_alg_values_supported` lists it and not `PS256` | Entra ID asks for PS256 with a SHA-256 thumbprint |
| `x5t#S256` | base64url SHA-256 of the certificate (DER) | How Entra ID finds the certificate. The SHA-1 `x5t` is its older form and isn't sent |
| `kid` | `oidc-client-N`, left out for Entra ID (`subject_mode` `entra_oid`, or the issuer's host) | How a provider with a JWK set finds the key; Entra ID never got ours |

**Method.** `identity_providers.client_auth`: `client_secret` (default) or `private_key_jwt`, one at a time. `PUT /api/v1/oidc` with `client_auth` switches; not given, it is kept. The secret stays stored, so switching back needs nothing (and an older release keeps signing in after a roll back). Saving `private_key_jwt` needs an active key, and is refused unless the provider accepts it, whenever the method, issuer, client ID or subject mode changes. Other changes (role mappings) are saved without asking the provider.

**Test.** A client-credentials request with the key: a token means accepted, `invalid_client` or `401` refused. A provider that doesn't give clients such tokens is asked to exchange a made-up code instead: it must check the client first (RFC 6749 §4.1.3), so `invalid_grant` means accepted. Anything else is `unclear`, and counts as not accepted when switching.

```mermaid
stateDiagram-v2
    [*] --> next: Make a key (next_key)
    next --> active: Activate
    active --> retiring: another key activated
    retiring --> active: Activate again (going back)
    next --> retired: Retire
    retiring --> retired: Retire
    active --> retired: Retire, only while the client secret is in use
    retired --> [*]: private half deleted
```

`mdm_db::oidc_client_keys` moves the status. While `private_key_jwt` is in use, a key is activated only after the provider accepted it. At most one key is `active` and one `next` (unique index); changes of keys and method lock the provider's row.

**Routes** (`token.manage`; changes audited as `oidc.client_key.created`, `.activated`, `.retired`): `GET /api/v1/oidc/client-keys`, `POST …/next`, `POST …/{kid}/test`, `…/activate`, `…/retire`.

**Expiry.** `GET /api/v1/pki/health` names the certificate in use (`oidc_client`), and the console warns on every page within `pki.cert_warn_days` (default 30); the key table shows the date in red. When a provider refuses the certificate, the person signing in is told that and where an Owner fixes it.

## SAML 2.0

Build spec for step 6 (branch `feature/saml-sp`, merged 6 Dec 2026; security path, approved by the owner 6 Dec 2026). MyDM is a SAML 2.0 **service provider** for the console sign-in, step-up and the sign-in broker page. Devices never see SAML.

**Library choice.** The Rust SAML crates on crates.io (`samael`, `saml2`) either sign and verify through libxml2 and xmlsec1 (C, with its own history of signature-wrapping and entity bugs, and a build dependency the one-image, musl-friendly server avoids) or are unmaintained. MyDM therefore has its own small crate, `server/crates/mdm-saml`, in pure Rust on maintained building blocks (`quick-xml` for tokens, RustCrypto `rsa`, `p256` and `sha2`, `x509-parser`, `flate2`), and accepts only the one profile it needs: SP-initiated Web Browser SSO with HTTP-Redirect requests and HTTP-POST responses. Everything else is refused, which is what keeps the code small enough to review:

- **Strict XML** (`xml.rs`): no DTD (so no entities of any kind), no processing instructions, only the five predefined entities and character references, undeclared prefixes refused, one root, at most 512 KB and 48 levels. Line ends and attribute whitespace are normalised as an XML processor must. Comments are dropped and the text around them joined, so a comment inside a signed value can't cut what MyDM reads short.
- **Exclusive canonicalization without comments** only (`c14n.rs`, with the `InclusiveNamespaces` prefix list), checked against the W3C examples.
- **Signatures** (`dsig.rs`): the `Signature` must be a direct child of the `Response` or `Assertion` it signs, with exactly one `Reference` to that element's `ID`, the transforms enveloped-signature then exclusive canonicalization, a SHA-256 or SHA-512 digest, and RSA-SHA256, RSA-SHA512 or ECDSA-P256-SHA256 (SHA-1 refused; RSA keys under 2048 bits refused). The key comes only from the identity provider's configured certificates, never from `KeyInfo`.
- **Response rules** (`response.rs`): every `ID` in the document unique; exactly one `Assertion`, directly inside the `Response`; an `EncryptedAssertion` is opened first ([Encrypted assertions](#encrypted-assertions)), `EncryptedID` and `EncryptedAttribute` are refused; the response, the assertion or both signed, and every signature present must verify; values read only from the verified elements. `Destination` is the ACS URL, `InResponseTo` the request MyDM sent (on the response and on the bearer `SubjectConfirmationData`), `Recipient` the ACS URL, `Issuer` the identity provider's entity ID (response, when present, and assertion), every `AudienceRestriction` names MyDM's entity ID, `NotBefore` / `NotOnOrAfter` of the conditions and the confirmation with **2 minutes of skew**, status `Success` (otherwise the status code is shown). Step-up and the sign-in broker send `ForceAuthn="true"`, and the `AuthnInstant` must not be older than the request.
- **Replay cache:** table `saml_assertions_seen` (tenant, issuer, assertion ID, expiry = the confirmation's `NotOnOrAfter`, at most the conditions'); an assertion seen before is refused. On top, each request ID is usable once (the login row is deleted when the response arrives).

**Provider settings.** `identity_providers.kind = 'saml'` (one provider per tenant, as for OIDC; saving SAML replaces OIDC and back). Columns reused: `issuer` = the IdP's entity ID, `client_id` = MyDM's entity ID (default `<console>/api/v1/saml/metadata`), `redirect_uri` = the ACS URL (default `<console>/api/v1/saml/acs`), `groups_claim` and `roles_claim` = the attributes with groups and roles, `role_mappings` as for OIDC, `subject_mode` (`sub` = the user ID attribute or the `NameID`; `entra_oid` = `oid:<tenantid>:<objectidentifier>` from Entra's claims, the same key as OIDC sign-ins of the same person). New columns (migration `20261206001900`): `saml_metadata_url`, `saml_metadata_xml` (as last read), `saml_sso_url`, `saml_idp_certs` (each certificate with its SHA-256, subject, expiry and source `metadata` or `manual`), `saml_metadata_fetched_at`, `saml_metadata_error`, `user_id_attribute` (empty = `NameID`), `email_attribute`, `name_attribute`; `saml_assertion_encryption` (migration `20261228000200`).

**Metadata.** Entered as an HTTPS URL or pasted XML. A URL is fetched again **daily** by `mdm-api` (and on **Refresh now**): the certificates from metadata are replaced by the new list (manual ones stay), the change is audited (`saml.metadata_refreshed` with the fingerprints), and a failed fetch keeps the old values and records the error for the console. **Two certificates during a change:** every listed certificate verifies, so an IdP that publishes its next certificate beside the current one changes over without a gap; an admin can also paste a second certificate by hand.

**MyDM's signing key**, which also opens encrypted assertions. AuthnRequests are signed (HTTP-Redirect binding, `SigAlg` RSA-SHA256) with an RSA-2048 key per tenant, kept in `secret_keys` (`purpose = 'saml_sp'`, PKCS #8 sealed under the KEK with the AAD `saml_sp:<tenant>:<kid>`, plus its self-signed certificate, 2 years, and `not_after`). Statuses `next → active → retiring → retired`: the first SAML configuration makes an `active` key `saml-sp-1`; **Prepare next key** makes a `next` one, which MyDM's metadata (`GET /api/v1/saml/metadata`, public) publishes beside the active one; **Activate** makes it active and the old one `retiring` (still published); **Retire** removes the old key's private half. Identity providers that check request signatures need the new certificate before activation; the console says so and warns 30 days before a certificate expires. Every step is audited (`saml.sp_key.created`, `.activated`, `.retired`).

**Routes.**

| Route | Who | What |
| --- | --- | --- |
| `GET /api/v1/auth/oidc` | public | Unchanged, plus `saml: true` and `kind` when SAML is configured, so the sign-in page shows its button |
| `GET /api/v1/auth/saml/login` | public (rate limit "public") | Redirect to the identity provider with a signed AuthnRequest; `RelayState` names the login row (`oidc_logins`, `protocol = 'saml'`, the request ID in `nonce`) |
| `POST /api/v1/saml/acs` | public (rate limit "sign-in": failures count) | The assertion consumer service: checks the response, then the same role mapping, session, step-up and sign-in broker code as OIDC |
| `GET /api/v1/saml/metadata` | public (rate limit "public") | MyDM's SP metadata: entity ID, ACS, active and next signing certificates, and the active one with `use="encryption"` when the provider's settings offer or require encryption |
| `GET`/`PUT /api/v1/saml` | `token.manage` (as `/api/v1/oidc`) | Read or save the SAML provider (metadata URL or XML, entity ID when the metadata lists several, attribute names, role mappings, extra certificates, `assertion_encryption`) |
| `POST /api/v1/saml/refresh` | `token.manage` | Fetch the metadata again now |
| `GET /api/v1/saml/sp-keys`, `POST /api/v1/saml/sp-keys/next`, `POST /api/v1/saml/sp-keys/{kid}/activate`, `POST /api/v1/saml/sp-keys/{kid}/retire` | `token.manage` | The SP key lifecycle above |

The existing step-up (`accounts.rs`) and the sign-in broker page call the same entry points as before; they send the person to SAML when the tenant's provider is SAML. Audit as for OIDC (`admin.sign_in`, `admin.sign_in_denied`, `admin.step_up`, `admin.step_up_failed`, with `method: saml`), plus `saml.configure`, and `saml.response_refused` with the reason (never the assertion).

**Not in this step:** IdP-initiated sign-in (can't be bound to a request), single logout, the artifact binding, signed metadata checks (the metadata comes over HTTPS from the address the admin entered), binding the ACS POST to the browser that started it (the same as the OIDC callback today; a follow-up for both).

**Tests:** `mdm-saml` unit and `tests/response.rs` against its test identity provider (every refusal above, including the classic wrapping attacks and a comment inside the `NameID`), `tests/encrypted.rs` for encrypted assertions; `mdm-api` flow tests with the test identity provider (console session, role mapping, step-up, sign-in broker, replay, key rotation, metadata refresh); and a lab run against **Keycloak in a container in SAML mode** with signed requests checked by Keycloak (`server/deploy/lab-saml-keycloak.sh`).

### Encrypted assertions

Built 25 Dec 2026 (branch `feature/saml-encrypted-assertions`; security path: the owner's review is needed). The browser carries the assertion over TLS either way; encryption hides it from the browser, its extensions and logs in between, and some organisations require it. `mdm_saml::xmlenc` opens one shape, and every other rule then runs on the opened assertion as on a plain one.

```mermaid
flowchart TD
  A[Response with an EncryptedAssertion] --> B{Response signed?}
  B -- yes --> C[Verify that signature over the ciphertext]
  B -- no --> D{AES-GCM?}
  C -- bad --> R[Refused]
  C -- good --> E[Try every key that is not retired]
  D -- no, AES-CBC --> R
  D -- yes --> E
  E -- not opened --> R
  E -- opened --> F[Assertion takes its place in the response]
  F --> G[All checks of a plain answer, signature included]
```

| Part | Accepted | Refused |
| --- | --- | --- |
| Content | AES-128-GCM and AES-256-GCM; AES-128-CBC and AES-256-CBC only in a signed response | Triple DES and everything else |
| Key transport | RSA-OAEP: `rsa-oaep-mgf1p` (digest SHA-1 unless SHA-256 is named) and XML Encryption 1.1 `rsa-oaep` (digest and MGF1 with SHA-1 or SHA-256) | RSA PKCS #1 v1.5 (`rsa-1_5`), key wrapping, key agreement, OAEP parameters |
| Shape | One `EncryptedAssertion` directly in the `Response` and no plain assertion beside it, one `EncryptedData` of type `Element`, one `EncryptedKey` inside its `KeyInfo` | Keys or data found by reference (`RetrievalMethod`, `CipherReference`, a key beside the data), several of either, a second encrypted assertion inside the opened one |

- **AES-CBC only inside a signed response.** CBC doesn't notice changed ciphertext, so a server that decrypts whatever it is sent answers questions about the padding, and the plaintext can be worked out bit by bit (the known attack on XML encryption). Leaving CBC out would leave out Entra ID and AD FS, which encrypt with it. So it is accepted only when the response's own signature, which covers the ciphertext, was verified first: then only the identity provider can choose what is decrypted. Otherwise the refusal says to sign the response too or use AES-GCM. The signature inside the encrypted assertion can't serve for this, since it is checked only after decrypting.
- **Encryption proves nothing about the sender.** MyDM's certificate is public, so anybody can encrypt to it. A signature by the identity provider on the response or on the opened assertion stays required.
- **One answer for every failure.** Once a private key is used, a wrong key, changed ciphertext, a bad tag or padding, and text that isn't one assertion within the reader's limits are all "the encrypted assertion can't be opened with MyDM's keys" in the audit log, and the page shows the same words as for any refused answer. Every key is tried and a random content key stands in when none opens. The `rsa` crate's private key operation isn't constant-time (RUSTSEC-2023-0071), so it is blinded, a refused answer takes at least 250 ms, and each try needs a sign-in started here and counts towards the sign-in limit. What the message itself shows (an algorithm or a shape that isn't accepted) keeps its own reason in the audit log.
- **No key from the message.** The certificate or name an `EncryptedKey` carries is ignored; only MyDM's own keys are tried.
- **Decrypted text goes through the same strict reader** (`xml::parse_fragment`): no DTD, no XML declaration, the size limit, and the depth counted from where it sits in the response. It inherits the namespaces declared around the `EncryptedAssertion`, as XML encryption intends.
- **Key.** The RSA key that signs MyDM's requests (`saml-sp-N`) opens the assertions, so there is no new key type. During a change the metadata offers the active certificate, and the `next` and `retiring` keys open answers too: the old key is retired once the identity provider encrypts to the new certificate.
- **Setting** `assertion_encryption` of the provider: `accept` (default) opens encrypted assertions and says nothing in the metadata, `offer` also lists the certificate with `use="encryption"`, `require` also refuses plain ones. The certificate isn't offered by default because an identity provider that reads the metadata again by itself may start encrypting at once, AD FS with AES-CBC, and lock people out where it doesn't sign the response. The metadata lists only AES-GCM and RSA-OAEP as methods.

**Not covered:** encrypted name IDs and attributes, elliptic-curve keys, and a lab run with a real identity provider (Keycloak with encryption on, Entra ID, AD FS).

## Device enrollment

Extends the planned [OIDC user enrollment](oidc-user-enrollment-and-group-based-policies.md) rather than replacing it:

| Device | Flow |
| --- | --- |
| Windows, Linux, FreeBSD desktop | Installer or one-liner, then the agent opens the broker URL in the browser (loopback redirect returns the ticket) |
| Headless Linux, FreeBSD, Windows Server Core | The agent prints the broker URL, code and a terminal QR; the person approves on a phone |
| Android (user device, work profile) | QR without a token, then the broker page in a Custom Tab |
| Windows Entra joined | Entra's own MDM enrollment (below); the agent arrives through native MDM |
| Kiosks, shared devices | Enrollment token, no user (unchanged) |

The ticket's groups decide the device's user groups, so group-based policies work the same for OIDC, SAML and Entra.

## Windows sign-in

**Option A: Entra join, MyDM as the tenant's MDM (recommended where the organisation has Entra ID P1, e.g. M365 Business Premium or E3).** People sign in to Windows with their M365 account natively: Windows Hello for Business, FIDO2 keys, web sign-in, Conditional Access, SSO to M365 apps. MyDM takes the MDM part:

- The admin adds MyDM in Entra under **Mobility (MDM and MAM) > Add application > Create your own application** (an "on-premises MDM application", single tenant) and pastes its client ID and key into MyDM; MyDM sets the MDM discovery, terms-of-use and compliance URLs. Rotation of that key is the admin's, with MyDM's key-inventory warnings.
- At Entra join (OOBE or Settings), Windows opens MyDM's terms-of-use page, then enrolls through MS-MDE2 with an Entra access token. MyDM validates it as a **v2 token whose `aud` is exactly its app ID** (Microsoft requires this for on-premises MDM apps created after 1 July 2026). This needs the [native Windows MDM](native-windows-mdm-ms-mde2-enrollment-and-ms-mdm-oma-dm.md) route; native MDM then installs the agent MSI, and the agent takes over as usual.
- **Limit:** reporting compliance to Entra (`isCompliant`) is only for Microsoft-approved MDM apps, so a self-hosted MyDM can't feed Conditional Access "require compliant device". Use "require Microsoft Entra joined device" instead, and MyDM's own compliance for everything else.

**Option B: the MyDM "work account" tile, for PCs that aren't Entra joined** (workgroup PCs, offline sites, no P1, SAML-only IdPs). The existing credential provider gets a tile **Sign in with your work account**: it shows the broker QR and code on the secure desktop; the person approves on a phone with the IdP's MFA; the agent receives the ticket and continues exactly as the designed [user sign-in](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md) (full setup first, then a local account whose password the person picks on the tile, then Windows' own sign-in). No browser or WebView runs on the secure desktop, and no password is sent to the IdP from the tile.

**Not proposed:** the resource-owner password grant (typing the M365 password into a MyDM tile): no MFA, refused by many tenants, discouraged by Microsoft. Hybrid join needs on-premises AD and is out of scope.

## Linux sign-in

MyDM doesn't write its own Entra client for Linux; it **deploys and configures a maintained one** through a new setting `linux.directory_signin@1`:

| Provider (`provider`) | Distros | Flows | Notes |
| --- | --- | --- | --- |
| **`himmelblau`** (recommended default) | openSUSE, SLES/SLED, Fedora, RHEL, Ubuntu, Debian, NixOS, Amazon Linux, Gentoo; x86_64 and aarch64 | Entra password + MFA, Hello-style PIN, TOTP; since 3.0 any OIDC provider; offline with cached credentials | Written in Rust; works even when the tenant blocks device code |
| `authd` | Ubuntu 24.04 and later | Entra password + MFA or passwordless; device code; Google and generic OIDC brokers | Canonical's; offline with a salted hash; Entra flow needs MFA set up on the account |
| `sssd_idp` | RHEL 10, Fedora, openSUSE | Device code only; Entra ID and Keycloak | Fails if the tenant blocks device code |
| `mydm` | Any, including where none of the above is packaged | Broker QR and code (OIDC or SAML) | `pam_mydm` from the user-sign-in design; creates a local account |

Setting fields: `provider`, `tenant` (domain or tenant ID) or `issuer`, `client_id` (app registration, created by the admin; a guide in `docs/`), `allowed_groups`, `admin_groups` (sudo rule written by the agent, the same way as temporary admin rights), `home_template`, `shell`, `offline_days`, `greeters` (GDM, SDDM, LightDM, console; **never `sshd` unless `ssh: true`**). The agent installs the package from the catalog or the distro, writes its config (`/etc/himmelblau/himmelblau.conf`, authd's broker file, `sssd.conf`), switches NSS and PAM through `authselect` or `pam-auth-update` (never by editing PAM files by hand where those tools exist), checks a test lookup, and undoes all of it when the setting leaves the policy. Inventory reports which local and directory accounts exist and which provider made them.

**Built (6 Dec 2026, branch `feature/linux-directory-signin`, contract §39, guide `docs/LINUX-DIRECTORY-SIGNIN.md`):** the three providers above with the fields listed, plus `idp` (`entra` or `oidc`), `client_secret` (SSSD only, which needs one for lookups), `allowed_users` beside `allowed_groups` (authd allows people only), `hello_pin`, `verify_user`, `files` (Himmelblau's packages from the content store, since Debian and Ubuntu don't carry it) and `remove_packages`. Sign-in screens and SSH are limited with a `pam_localuser` block in the PAM files of the services left out, so the shared stacks stay the tool's. `mydm` as a provider is `desktop.user_signin@1`, not part of this setting. Not lab-run against a directory yet.

## FreeBSD sign-in

None of Himmelblau, authd or SSSD's `idp` provider is packaged for FreeBSD (no port found). The proposal is **`pam_mydm` built for OpenPAM**, the same module as Linux in `mydm` mode: broker QR and code at the console or `login`, then a local account (`pw useradd`) as in the user-sign-in design. Most FreeBSD machines are servers reached over SSH; `ssh: true` enables `pam_mydm` for `sshd` keyboard-interactive (the person scans the code on a phone). SSH certificates signed by MyDM after a broker sign-in are a possible later step.

## Android

- **There is no OS sign-in to integrate.** A fully managed device is assigned to its person at enrollment (broker ticket in a Custom Tab), and the work profile is created after the person signs in on the broker page.
- **M365 apps:** MyDM installs **Microsoft Authenticator** as the MSAL broker, so Teams, Outlook and Edge sign in once for all; managed configurations prefill the user's UPN in Outlook and Teams (from the ticket's UPN; `android.managed_config@1`).
- **Shared devices:** Entra **shared device mode** is turned on by pushing Authenticator with its shared-mode managed configuration; Microsoft documents this for third-party MDMs (Workspace ONE, SOTI, SureMDM do it). The exact keys come from Authenticator's published app-restrictions schema, which the agent can read on the device (`RestrictionsManager`); verify on a lab phone before building. Needs Android 8+, a freshly reset device and a Cloud Device Administrator to register it.
- **Second factor on the lock screen: not possible.** Android has no API for a third-party factor on the keyguard. What MyDM can do: require a strong lock screen (`android.password@1`), restrict biometric types, and rely on the IdP's MFA for apps.

## Second factors at the OS sign-in (security keys, TOTP, HOTP)

Optional, per policy, for **local accounts** (and accounts MyDM created). Directory accounts that sign in with Entra or another IdP already get MFA from the IdP, and the setting skips them unless `also_directory_accounts` is on.

**Setting `desktop.signin_factor@1`** (Windows, Linux; `freebsd` added to `x-platforms`): `mode` (`off`, `optional`: used when the person has registered one, `required`: a person without one is asked to register at sign-in within `grace_days`), `factors` (`security_key`, `totp`, `hotp`), `accounts` (`all_interactive`, or listed accounts and groups), `exempt` (the vault-managed admin account is exempt by default so the break-glass path stays), `surfaces` (`console`, `rdp`, `unlock`, `elevation`, `ssh`), `remember_minutes` (0 = ask every time; unlock of an already signed-in session may skip it for a while).

**How each OS asks for it:**

| OS | Where | How |
| --- | --- | --- |
| Windows | Sign-in, unlock, and optionally the administrator prompt | `mydm-credprov.dll` **wraps** Windows' password provider and a filter hides the unwrapped one for covered accounts, so the tile asks for password and then the factor before handing the credential to Windows (the approach privacyIDEA's and Okta's providers use). Security keys are read over CTAP2 HID from the provider, which runs as SYSTEM on the secure desktop. RDP: with NLA on, the password is checked before the tile, so the factor is asked after connection; `surfaces: rdp` turns that on. Windows' own FIDO2 sign-in is only for Entra accounts, so this is the only way for local ones |
| Linux | GDM, SDDM, LightDM, console `login`, `sudo` (optional), `sshd` (optional) | `pam_mydm` in the `auth` stack after `pam_unix` (`required`), asking the agent over `agent_signin@1`; FIDO via the agent's libfido2-compatible CTAP2 code on `/dev/hidraw*` |
| FreeBSD | console `login`, `sshd` (optional) | Same `pam_mydm` on OpenPAM |
| Android | — | Not possible (see above) |

**Why `pam_mydm` and not `pam_u2f` / `pam_oath`:** those are good modules (and in FreeBSD ports), but `pam_oath` keeps secrets in a plain root-only file with its own counters, and neither knows about MyDM's offline codes, lockouts, reporting or the tray. With the agent verifying, there is one place for counters, rate limits, recovery and audit. A `standard_modules` option can still write `pam_u2f`/`pam_oath` config for admins who prefer them (decision 6).

**Verification happens on the device, so it works offline:**

- **Security keys:** only the credential's public key and ID are stored on the device (and on the server for other devices); the device sends a fresh challenge and checks the signature and the sign counter. Nothing secret is on the device. User verification (key PIN) per `require_pin`.
- **TOTP (RFC 6238, SHA-1, 6 digits, 30 s, one step of skew) and HOTP (RFC 4226, look-ahead 10, resynchronised by two consecutive codes):** the secret must be on the device to check a code. It is held only on devices where that person is assigned or has signed in, sealed to the device's key (TPM-backed where present: Windows CNG with the Platform Crypto Provider, Linux `tpm2` sealing, otherwise a root-only file under the agent's machine key), never in the policy in clear. A TOTP code is accepted once per device; HOTP counters on each device are reported to the server, which raises a high-water mark so a code used on one device stops working on the others at their next sync (offline, a code could be reused on a second device until then; noted in the security review).
- **Lockout:** 5 wrong factors lock that account's sign-in for 1 minute, doubling to an hour, counted on disk (same as the kiosk unlock prompt).

## Registering and removing factors (tray, QR, console)

**From the tray (owner's ask: enrol and unenrol from the MyDM tray).** The tray menu gets **Sign-in security…**, listing the person's factors with **Add** and **Remove**:

- **Add an authenticator app (TOTP, or HOTP):** the person confirms with their account password first; the agent asks the server for a new secret (`POST /device/v1/factors`, device certificate plus the local user's identity from the socket, never from the request), the tray shows a QR code of `otpauth://totp/MyDM:alice?secret=…&issuer=MyDM&algorithm=SHA1&digits=6&period=30` (HOTP: `otpauth://hotp/…&counter=0`), and also the secret as text for typing. The factor is active only after the person types a correct code. SHA-1 and 6 digits are the default because several apps ignore other values; Microsoft Authenticator and Google Authenticator both read TOTP QR codes, HOTP support varies by app, so HOTP is offered mostly for hardware tokens.
- **Add a security key:** confirm with the password, touch the key; the agent registers a credential with relying-party ID `mydm:<tenant>` (on the device, CTAP2 `makeCredential`) and sends the public part to the server. Built as contract §35.9: the agent talks to the key over HID (CTAP2, or U2F for older keys) as SYSTEM or root, so the sign-in screens never touch it; the PIN goes only to the key.
- **Add a hardware HOTP or TOTP token:** a token's seed can't be scanned; an admin imports seeds in the console (vendor CSV or PSKC file) and assigns a token by serial number; the person then confirms it in the tray with one code.
- **Remove:** needs the account password and a code from another factor, or (for the last factor) the password and the factor being removed; with `mode: required` the last factor can't be removed, only replaced. Removal reaches the person's other devices at their next sync.
- **Protecting the QR:** the tray window is excluded from screen capture and remote assistance (`SetWindowDisplayAffinity` on Windows; on Linux the QR window is not shared through the portal), the QR is shown until confirmed or for 5 minutes, the secret is never logged, never stored by the tray, and kept on the server sealed under the KEK with a `kid` (like the console factors). A QR that wasn't confirmed is discarded.

**At the sign-in screen:** with `mode: required` and no factor yet, after the password the tile or greeter shows the same QR (or "touch your key") and asks for one code before the session starts. This is the only way for a person who never reached a desktop. Because the screen may be overlooked, `grace_days` with tray registration is preferred.

**From the console:** device user pages list factors (type, label, last used, devices that hold it). Console registration for a person (print a QR for someone without a desktop) is allowed only with step-up, and the QR is shown once.

**Admin reset (owner's ask).** On a device user's page, **Reset sign-in factors** (permission `end_user.factors.manage`, Admin and Helpdesk by default; step-up required) removes one factor or all of them, including recovery codes, with a reason that goes to the audit log (`end_user.factors.reset`). What happens next:

- The server sends a signed `reset_signin_factors` command over MQTT to every device that holds the person's factors; each device deletes the sealed secrets and public keys at once and confirms. A device that is offline gets it at its next sync; the console shows which devices have confirmed.
- With `mode: required`, the person's next sign-in asks them to register a new factor (tray or sign-in screen), within `grace_days` from the reset; `optional` simply turns the factor off until they add one.
- Until an offline device has received the reset it still asks for the old factor, so helpdesk gives an offline unlock code (`bypass_signin_factor`) for that device if the person is in front of it.
- Bulk reset from the device users list (for example after a lost batch of tokens), and **Unassign token** for hardware tokens so the serial can be given to someone else.
- Resetting the factors of a console admin who is also a device user is a separate action from resetting their console factors (owner four-eyes rule there stays as it is).

## Lost factors and recovery

- **Recovery codes:** 10 single-use codes per person, shown in the tray after the first factor is added; stored only as Argon2id hashes, on the server and on the person's devices, so they work offline. Using one alerts the person and the console.
- **Offline unlock code (no network, no factor):** the sign-in tile and `pam_mydm` offer **Can't use your factor?**, showing the device ID and a challenge; helpdesk gives an `unlock@1` code with a new action `bypass_signin_factor` (single use, one account, 15 minutes), the same scheme as the kiosk exit. Then the person registers a new factor from the tray.
- **Online:** helpdesk removes the lost factor in the console; the device drops it at the next sync, and `mode: required` asks for a new one at the next sign-in (grace applies).
- **Break-glass:** the vault-managed admin account is exempt by default; if an admin covers it too, its sign-in accepts an offline unlock code instead of a factor, so a device can always be recovered without the server.
- **If the agent is broken:** `pam_mydm` and the credential provider treat "agent not answering" as a refusal for covered accounts (fail closed) but always accept an offline unlock code they can check alone (the device's code key is in a file they read directly). Dropping the setting from the policy removes the PAM line and the provider filter.

## MyDM as an identity provider (SSO for web apps)

Owner, 5 Dec 2026: "User logs in, with optional 2FA. Any web apps can sign in via the MDM SSO"; "the SSO can be configured on or off, with type of SSO offering". So MyDM can also act as the **identity provider** for the organisation's web apps (Nextcloud, Grafana, GitLab, Jira, wikis, in-house apps): a person signs in to MyDM once, with an optional second factor, and every app registered in MyDM signs them in through it over **OIDC or SAML**. Everything in this section is off until an admin turns it on.

**As built** (step 10, branch `feature/sso-provider`, 6 Dec 2026; `mdm-api/src/sso/`, `mdm_db::sso`, migration `20261206002000`; the owner's security review is still to come): the OIDC provider with MyDM password, second factors, browser passkeys and one upstream OIDC provider, the SSO apps page, consent, RP-initiated and back-channel logout, and key rotation. It differs from the text below in these points: there is no separate `sso.enabled` (the setting `sso.mode` is `off`, `upstream` or `mydm`, default `off`); the issuer is the console's address + `/sso`; refresh tokens last 14 days unused and 90 days at most by default, per app. Tested by `mdm-device/tests/sso_flow.rs` and against oauth2-proxy (`server/deploy/lab-sso-rp-test.py`, 9/9 on 6 Dec 2026, before main was merged into the branch). Not built: the OpenID conformance suite run, SAML (step 12), apps in the App Store. Silent sign-in on managed devices (step 13) is on its own branch, [below](#silent-sso-on-managed-devices-device-bound).

### On or off, and which protocols

- **One SSO source per tenant** (owner, 5 Dec 2026: "either provide sso via initial oidc, or the mdm sso"), setting `sso.mode`:
  - `upstream` (default whenever an identity provider is set up): single sign-on comes from the organisation's own provider, the one people already sign in with (the "initial OIDC", e.g. Entra ID). Web apps are registered there, not in MyDM; on devices the OS sign-in hands over to that provider's own SSO (Entra's primary refresh token on Entra-joined Windows, Himmelblau or authd on Linux, Microsoft Authenticator on Android), and MyDM only deploys and configures those pieces. MyDM's SSO provider routes below stay off.
  - `mydm`: MyDM is the SSO provider (the rest of this section): apps are registered in MyDM, the OS sign-in starts a MyDM SSO session, and any upstream provider sits behind MyDM's sign-in page through federation. For sites without an identity provider, or that want one SSO across providers.
  - Never both at once for the same tenant, so a person has exactly one SSO session to sign out of and admins one place to register apps. Switching from `mydm` to `upstream` ends MyDM SSO sessions and pauses MyDM-registered apps (kept, not deleted); switching back resumes them.
- Server settings (global settings page, per tenant), used in `sso.mode = mydm`: `sso.enabled` (default **off**; `upstream` mode keeps it off), `sso.protocols` (`oidc`, `saml`, or both; default **OIDC only**), `sso.user_signin` (`local`: MyDM password; `upstream`: only through the external providers below; `both`), `sso.second_factor` (`off`, `optional`: used when the person has one, `required`: asked to register at first sign-in), `sso.device_sso` (silent sign-in on managed devices, below; default off).
- While `sso.enabled` is off, none of the routes below answer (404) and the console hides the SSO pages; turning it off later ends all SSO sessions and revokes refresh tokens (apps fall back to their own sign-in). A protocol that is switched off stops its endpoints and its metadata, and apps of that protocol are shown as paused, not deleted.
- The feature can also be left out of an install completely, as a plugin module ([Plugin modules](plugin-modules.md)); on small servers it adds no service, only routes in `mdm-api`.

### Who signs in, and how

- **Who:** device users (`end_users`), with the MyDM password that the [user sign-in](user-sign-in-on-enrolled-devices-and-kiosk-hardening.md) design already adds (Argon2id, lockout, one-time first password, must-change). Console admins are a separate account list; an admin who should also use SSO apps gets a device-user entry (decision 12).
- **Where:** `https://<server>/sso/` (per tenant: the tenant's own address), MyDM's branded sign-in page (logo and colours from [Branding](branding-images.md), translations).
- **Second factor:** the same factors as the OS sign-in, kept once per person: TOTP and HOTP work in the browser as they are. Security keys need a **browser passkey** registered for the server's web address (WebAuthn binds a key to an address, so the credential the agent made for `mydm:<tenant>` can't be reused in a browser); the tray's **Sign-in security…** has an "Add a key for web sign-in" button that opens the account page for it. Recovery codes work in both places.
- **Per-app rule:** an app can require a second factor even when `sso.second_factor` is optional, or a managed device (below). Tokens say what was used (`amr`: `pwd`, `otp`, `hwk`, `fed`, `mfa`; `acr` for "second factor used"), and an app can ask for it with `acr_values` (OIDC) or `RequestedAuthnContext` (SAML), which triggers step-up.
- **Account page** `https://<server>/sso/account`: the person's apps (a "My apps" portal, also opened from the tray), factors, active sessions with sign-out, and apps they consented to with revoke.

### Federation with the external providers

The external OIDC and SAML providers from the rest of this document are the **upstream** side; registered apps are the **downstream** side. MyDM sits in the middle as a broker:

- The sign-in page offers "Sign in with Microsoft" (or Keycloak, Google, a SAML IdP) for each upstream provider marked `use_for_sso`. After the upstream sign-in, MyDM finds the device user by the upstream subject (`tid`+`oid` for Entra), or creates them just in time if `jit` is on, or links an existing user by verified email only after an admin approves the link (prevents takeover by a look-alike account in a different IdP).
- The upstream's MFA counts (`amr` passes through as `fed` plus `mfa` when the upstream said so); `sso.second_factor: required` can still add MyDM's own factor on top.
- Upstream groups map to MyDM groups (the same mappings as enrollment), so downstream apps see one set of groups however the person signed in.
- Apps never see the upstream's tokens. Switching the organisation from one upstream to another changes nothing for the apps.
- This also covers air-gapped sites, where the design used to suggest running Keycloak or Authentik beside MyDM: MyDM itself is the on-site identity provider.

### Registering apps in the console

A new console page **SSO apps** (permission `sso.apps.manage`; view `sso.apps.view`), one entry per app:

| Field | OIDC | SAML |
| --- | --- | --- |
| Name, icon, description, launch URL (for the portal) | yes | yes |
| Who may use it | MyDM groups (users outside them are refused with "ask your administrator"); default nobody | same |
| Client | client ID; type `confidential` (secret shown once, stored as a hash, two secrets during a change; or `private_key_jwt` with the app's JWKS URL) or `public` (PKCE required, no secret) | SP entity ID, ACS URL(s), metadata imported from URL or XML and refreshed daily |
| Redirects | exact redirect URIs (no wildcards), post-logout URIs, back-channel logout URI | ACS and SLO URLs from metadata |
| What the app gets | scopes allowed (`openid profile email groups offline_access` and custom), claim mapping | NameID format (persistent by default, or email), attribute statements |
| Signing and encryption | ID token algorithm (ES256 default, RS256 for apps that need it) | sign Response or Assertion, RSA-SHA256; encrypt assertions with the app's certificate (optional) |
| Lifetimes | access token 10 minutes, ID token 10 minutes, refresh token 8 hours idle / 30 days max (rotated on use) | assertion valid 5 minutes |
| Rules | require second factor; require managed device; consent mode | same |

Apps can also be created from templates for common apps (Grafana, Nextcloud, GitLab, Jira, Moodle), which fill in scopes and claim names; the admin adds the URLs. A **dynamic client registration** endpoint is not offered (decision 13). SSO apps can be offered in the App Store next to [web apps as installable apps](web-apps-as-installable-apps.md), so a person finds them in the same place.

### Consent

- Apps that an admin registers are trusted by the organisation, so by default people are **not asked** (admin consent at registration, recorded in the audit log).
- Per app, `consent: ask` shows "Grafana wants your name, email address and groups" once per person and scope set; answers are kept in `sso_consents` and can be revoked on the account page or by an admin. Apps that ask for `offline_access` always show what that means.

### Claims and groups

- `sub`: a stable ID per person and tenant (a random UUID, never the username, so renaming a person keeps their app accounts); pairwise per app optional (decision 14).
- Standard claims from the device user record: `name`, `given_name`, `family_name`, `preferred_username`, `email` and `email_verified` (only if an admin or an upstream verified it), `locale`; extra claims from `department`, `employee_id` and similar fields, chosen per app.
- `groups`: the person's MyDM groups (names by default, IDs optional), limited per app to the groups that app may see (so an app doesn't learn the whole group tree); `roles`: per-app roles mapped from groups (for example Grafana `Admin` from group IT Staff).
- Device claims for device-bound sessions: `mydm_device` (device ID), `mydm_compliant` (from the device's last compliance report), only for apps that ask.

### Token signing keys

- New key types in the [key inventory](key-inventory-and-rotation.md): **SSO OIDC signing key** (ES256, and an RS256 key for apps that need it) and **SSO SAML signing certificate** (RSA 3072, self-signed, 2 years), per tenant, private parts sealed under the KEK like other server keys.
- **Rotation without breaking apps:** the next key is published in the JWKS (and as a second certificate in SAML metadata) at least 7 days before it signs anything; the old key stays published for the longest token lifetime after it stops signing. Console warnings before a SAML certificate expires, since many SAML apps don't refresh metadata by themselves.
- Emergency rotation drops the old key at once and logs everyone out (sessions and refresh tokens are revoked).

### Sessions and logout

- SSO session: cookie `__Host-mydm_sso` (Secure, HttpOnly, SameSite=Lax, hashed in `sso_sessions`), idle 8 hours, at most 24 hours (settings); "keep me signed in" off by default. The session records which factor was used and when, for step-up.
- **Logout:** RP-initiated logout (`end_session_endpoint`, only to registered post-logout URIs), **back-channel logout** to every OIDC app of that session, SAML single logout (front-channel, best effort, since many SAML apps don't support it). Disabling a person, removing them from an app's groups, or an admin's **Sign out everywhere** ends their sessions and revokes refresh tokens at once; access tokens expire within 10 minutes.
- Audit: `sso.signin` (method, factor, upstream, device), `sso.signin_failed`, `sso.token_issued` (app, scopes), `sso.consent`, `sso.signout`, `sso.app.*` (registration changes).

### Silent SSO on managed devices (device-bound)

**As built** (step 13, branch `feature/device-sso`, 7 Dec 2026; contract §41 with the state and sequence diagrams, guide [Web console](../WEB-ADMIN.md#signing-in-silently-on-managed-devices); the owner's security review is still to come): Windows and Linux, for Edge, Chrome and Chromium. It differs from this section and the next one in these points:

- The address `sso-device` only hands the sign-in page a one-time ticket; the session cookie stays on the console's address. The certificate doesn't say `hwk`: that is in `amr` only when a security key was used.
- The certificate comes from the device identity CA and is kept apart from device certificates in its own table, so it opens nothing but this address.
- Assignment alone doesn't make a local account somebody's: it must come from the MyDM sign-in, or be the assigned person's directory account.
- An unlock with a factor makes the sign-in newer. `amr` for a factor only the device checked is an internal marker that becomes `mfa` per app.
- A directory account gets `fed`; whether its provider asked for a second factor isn't read, so an app that always wants one asks in the browser.
- On Linux the key is in software (no `tpm2-pkcs11`), and Firefox gets the normal page: no policy was found that picks a certificate for one address only. FreeBSD and Android aren't built.

On a managed device where the person is already signed in to the OS, the browser should sign in to SSO apps without asking again. Proposed mechanism: a **per-user device certificate** (decision 15).

1. When a person signs in to the OS on an enrolled device and that local account belongs to a device user (created by MyDM sign-in, or a directory account mapped to them), the agent asks the server for a **device-user certificate**: subject is the device ID and the person's MyDM ID, issued by the [built-in CA](built-in-certificate-authority.md) under a separate "device SSO" profile, 7 days, renewed by the agent.
2. The private key never leaves the device: Windows: the user's certificate store with a TPM-backed, non-exportable key (Microsoft Platform Crypto Provider); Linux: the user's NSS database (Chrome, Firefox) with the key in the TPM through `tpm2-pkcs11` where present, otherwise software and marked as weaker; Android: installed by the agent as device owner with `setKeyPairCertificate`, and the agent answers Chrome's certificate request silently for the SSO address (`onChoosePrivateKeyAlias`).
3. The agent sets browser policies so the certificate is picked without a prompt for that address only: `AutoSelectCertificateForUrls` (Edge, Chrome, Chromium), Firefox's enterprise policy `Certificates` and automatic selection for that host.
4. The SSO page has a sub-address `https://sso-device.<server>/` that asks for a client certificate (TLS). If the browser presents a valid device-user certificate (not revoked, device enrolled and assigned to that person, device compliant if the app requires it), the person is signed in silently, with `amr` including `hwk` and the device claims; if not, the normal sign-in page appears. Nothing on the device listens on a port, and the tray isn't involved in each sign-in.
5. **Revocation:** unassigning the person, unenrolling or wiping the device, disabling the person or a non-compliant device marks the certificate revoked on the server at once (checked on every use, not through CRLs); the agent deletes it at the next sync, and at OS sign-out when `device_sso.remove_at_signout` is on (shared PCs).
6. **Does it count as a second factor?** Only if the OS sign-in itself used one (the agent reports the factor used at the last sign-in), so an app that requires a second factor still gets one; otherwise `amr` is `hwk` alone and step-up asks for the factor in the browser.
7. The tray shows "Signed in to work apps as alice" with **Open my apps** and **Sign out of work apps** (revokes this device's certificate and SSO sessions).

### The OS sign-in starts the SSO session (like Entra's primary refresh token)

Owner, 5 Dec 2026: "make it possible to leverage on the initial SSO during the user login". The person's sign-in to Windows, Linux or FreeBSD, with its second factor, **is** their SSO sign-in; the browser never asks again during that OS session.

1. **At OS sign-in** the credential provider or `pam_mydm` passes the account, the password result and the factor result to the agent (`agent_signin@1`, as today). When the device is online, the agent sends the server what it can prove itself, not just a claim: for a MyDM account the password check is the server's own (`/device/v1/user-signin`); a TOTP or HOTP code is forwarded once for the server to check too; a security key signs a server challenge fetched at that moment. The server then knows the factors from its own checks.
2. **The server creates the SSO session for that device and person** (`POST /device/v1/sso/session`, device mTLS, the local account mapped to a device user): an `sso_sessions` row with `device_id`, `amr` from step 1, and the OS session's identity (Windows logon session ID, logind session ID). It is the same kind of session a browser sign-in makes, bound to the device-user certificate instead of a cookie.
3. **The browser uses it** through the device-user certificate above: the first request to `sso-device.<server>` finds the session for that certificate and signs the person in to the app with the OS sign-in's `amr` (`pwd` + `otp` or `hwk`, so `mfa` when a factor was used). An app that requires a second factor is satisfied with no prompt when the OS sign-in had one.
4. **It ends with the OS session:** sign-out, shutdown or switching to another user ends it (the agent tells the server; if it can't, the session times out after the idle limit); a lock that is unlocked with the factor refreshes `auth_time`, so step-up rules stay satisfied; a lock unlocked with only a password doesn't. Ending the SSO session in the account page or the tray (**Sign out of work apps**) doesn't sign the person out of the OS.
5. **Offline at sign-in:** the OS sign-in works as always (checked on the device), and the agent starts the SSO session when the server becomes reachable. Because the server didn't see the factor itself, that session's `amr` says `device` (verified by the device) rather than `otp` or `hwk`; each app chooses whether to accept device-verified factors (`accept_device_verified_mfa`, default **yes**, since the device is managed and its agent is trusted with the factor secrets anyway) or step up in the browser.
6. **Directory accounts (Entra, Himmelblau, authd):** the person's OS sign-in is checked by the upstream provider, not by MyDM. If the account is mapped to a device user, the agent still starts the SSO session, with `amr: fed` and the device claims; whether that counts as MFA follows the upstream (Himmelblau and authd report whether MFA was used). For Entra-joined Windows, the Entra PRT stays Microsoft's; MyDM's session is separate and only for apps signed in through MyDM.

This replaces the "only if the OS sign-in itself used one" rule in step 6 of the section above with the server's own record of the sign-in.

**Alternative:** a browser extension pushed by policy that talks to the tray through native messaging and signs a challenge with the device key (how Microsoft's and Okta's extensions work). Richer (it can see which app is asking) but one extension per browser to build and keep up to date; kept as a later option.

### Why build it in MyDM rather than bundle Keycloak or Authentik

Rust-first and fewer services ([Rust-first server](rust-first-server-fewer-services.md)): the OIDC provider part is a well-defined subset (authorization code with PKCE, refresh tokens, discovery, JWKS, userinfo, logout; no implicit flow, no password grant, no dynamic registration) that fits in `mdm-api`, and the users, groups, factors, branding and devices it needs are already in MyDM. It is tested in CI against the **OpenID Foundation conformance suite** (Basic OP, Config OP, RP-initiated and back-channel logout profiles) in Docker, and the SAML IdP against Keycloak and SimpleSAMLphp as service providers. The alternative (decision 11) is a Keycloak or Authentik container federated with MyDM: more features at once (SCIM, LDAP), but one more service, its own users and admin UI, and no device-bound sign-in without extra work.

## Server, database and API

- **`identity_providers`** replaces `oidc_providers` (migration copies the existing row as `kind = oidc`): `kind` (`oidc`, `saml`), issuer or entity ID, client ID and sealed secret or certificate, SAML IdP metadata URL, certificates and SP key `kid`, attribute or claim names (user ID, email, name, groups, roles), `entra` flag (use `tid`+`oid`, overage through Graph). Per tenant, as multi-tenancy requires.
- **`identity_group_mappings`** (provider, claim value, role or MDM group) replaces `oidc_group_mappings`. `users` and `end_users` gain `idp_id`, `idp_subject`, `upn`.
- **`signin_requests`** (id, code hash, device, purpose, state, ticket, expiry) and **`end_user_factors`** (person, kind `security_key|totp|hotp|recovery`, label, sealed secret or public key, counter high-water, created and last used, token serial) with **`factor_devices`** (which devices hold which factor).
- **SSO provider tables:** `sso_apps` (protocol, client ID, hashed secrets or JWKS URL, redirect URIs, SAML entity ID, ACS and metadata, claim mapping, groups allowed, rules, lifetimes), `sso_sessions` (hashed cookie, person, factor and upstream used, device, created, last seen), `sso_codes` (authorization codes, hashed, 60 s, PKCE challenge), `sso_refresh_tokens` (hashed, family for rotation and reuse detection), `sso_consents`, `device_sso_certificates` (device, person, serial, SHA-256, expiry, revoked); signing keys in the key inventory tables.
- **Optional Graph connector** (`graph_connectors`: tenant, client ID, certificate): group overage, and later user and group sync for `end_users` (the LDAP/SCIM sync already listed in TODO).
- **Routes:** `/api/v1/identity-providers` (CRUD; `/api/v1/oidc` stays as an alias for the existing client), `/api/v1/saml/{metadata,login,acs}`, `/s/{code}` (broker page), `/device/v1/signin-requests`, `/device/v1/factors`, `/api/v1/end-users/{id}/factors` (list, remove one, `POST …/factors/reset`; bulk `POST /api/v1/end-users/factors/reset`), `/api/v1/signin-tokens` (built 6 Dec 2026, contract §35.8), `/api/v1/sso/apps` (and `/sso/apps/{id}/secrets`, `/sso/sessions`), and when SSO is on the public provider routes: `/sso/.well-known/openid-configuration`, `/sso/authorize`, `/sso/token`, `/sso/userinfo`, `/sso/jwks`, `/sso/logout`, `/sso/saml/metadata`, `/sso/saml/sso`, `/sso/saml/slo`, `/sso/account`, and `https://sso-device.<server>/` for device-bound sign-in. These public routes are versioned by the protocols themselves; MyDM's own JSON APIs stay under `/api/v1`. Each `/api/v1` route gets its RBAC permission (`identity.manage`, `end_user.factors.manage`, `end_user.factors.view`).
- **Contract:** new socket ops on `agent_signin@1` (`factor_check`, `factor_register`, `factor_remove`, `signin_request`), new tray ops on `agent_local@1`; all additive.

## Upgrades and older agents (rule 5)

- The provider-table migration runs at start-up with no admin steps; the existing OIDC setup keeps working unchanged and appears as the first identity provider. Release notes and the user guide get an "Identity providers" section.
- New setting types (`linux.directory_signin@1`, `desktop.signin_factor@1`) are reported `unsupported` by older agents (compliant), so a policy can carry them before every device is updated.
- An older server answers `404` to the new device routes; the agent then hides the tray entry and the work-account tile.
- Entra on-premises MDM apps created before 1 July 2026 may still send v1 tokens; MyDM accepts both (v1: `aud` is the app ID URI) for those, v2 only for new ones.

## Security review points

SAML signature wrapping and XML parsing (use a strict, maintained implementation; reject documents with DTDs, more than one Assertion, or unsigned parts referenced by ID; replay cache of assertion IDs until `NotOnOrAfter`; check `InResponseTo`, `Audience`, `Recipient`, `Destination`, 2-minute clock skew), opening encrypted assertions (one answer for every failure, AES-CBC only inside a verified response, encryption never taken for a signature), broker phishing (device name and OS on the approval page, short expiry, one ticket per request), credential provider wrapping (no password kept after hand-off, nothing logged), secrets on devices (TOTP seeds sealed, only where needed), offline HOTP reuse across devices, fail-closed behaviour and its recovery paths, RDP and NLA order, exempt accounts.

## Build order (suggested)

1. Entra-ready OIDC for the console: `tid`+`oid`, app roles, overage through Graph; `identity_providers` migration.
2. Sign-in broker and OIDC enrollment (desktop loopback, headless code, Android Custom Tab).
3. Second factors at the OS sign-in: tray registration (QR, security key), `pam_mydm` and the credential provider wrapper, recovery codes and the `bypass_signin_factor` unlock code. Lab: Windows 11 and Ubuntu VMs, a YubiKey passed through to the VM.
4. `linux.directory_signin@1` with Himmelblau first, then authd and `sssd_idp`; lab against a test Entra tenant.
5. Windows "work account" tile through the broker.
6. SAML service provider for the console and the broker (lab IdP: Keycloak in Docker in SAML mode).
7. Entra join auto-enrollment (after native Windows MDM).
8. Android: Authenticator, managed configurations, shared device mode.
9. FreeBSD `pam_mydm`.
10. MyDM as OIDC provider: on/off and protocol settings, sign-in page with MyDM password and second factor, SSO apps page, keys, sessions, logout; OpenID conformance suite in CI.
11. Upstream federation for SSO (Entra, Keycloak, SAML IdPs behind the MyDM sign-in page).
12. MyDM as SAML IdP.
13. Silent SSO on managed devices: the OS sign-in starts the SSO session, device-user certificates and browser policies; Windows and Linux first, then Android.

## Decisions for the owner

1. **SAML only for the server's web sign-in (console and broker); OIDC everywhere a device signs in** (recommended), or SAML nowhere (Entra and most IdPs do OIDC).
2. **Entra join with MyDM as on-premises MDM app for Entra P1 tenants, plus the work-account tile for the rest** (recommended), or only the work-account tile.
3. **Linux: deploy Himmelblau by default, authd and SSSD `idp` as options, `pam_mydm` as fallback** (recommended), or `pam_mydm` only.
4. **Second factors for local accounts only by default, directory accounts optional** (recommended), or for every account.
5. **TOTP secret per person, shared by that person's devices (one entry in the authenticator app)** (recommended), or one secret per device (safer if a device is stolen, but one app entry per device).
6. **Verify factors in the agent through `pam_mydm`** (recommended), or write `pam_u2f` / `pam_oath` config on Linux and FreeBSD.
7. **Register and remove factors from the tray, with sign-in-screen registration only when required and no factor exists** (recommended), or also at every first sign-in.
8. **Helpdesk may reset a person's factors (with step-up and a reason)** (recommended), or only Admin and Owner.
9. **SSO provider off by default; when on, OIDC only by default, SAML switched on by the admin** (recommended), or both protocols on whenever SSO is on.
10. **People sign in to SSO with the MyDM password or an upstream provider, whichever the admin allows** (recommended), or upstream only (MyDM never holds a password).
11. **Build the provider in `mdm-api` in Rust, tested with the OpenID conformance suite** (recommended), or ship a Keycloak or Authentik container federated with MyDM.
12. **SSO for device users only; console admins keep their own accounts** (recommended), or one account list for both, with the console signing in through MyDM's own SSO.
13. **No dynamic client registration: every app is registered by an admin** (recommended), or allow it with an initial access token.
14. **The same `sub` for a person in every app** (recommended, simpler for apps that share data), or a different `sub` per app (privacy).
15. **Silent SSO on managed devices through a per-user device certificate and browser auto-select policies** (recommended), or a browser extension talking to the tray.
16. **Admin-registered apps don't ask the person for consent unless the app is set to ask** (recommended), or always ask once.
17. **Second factors checked only by the device (sign-in while offline) count for apps by default** (recommended, the device is managed), or apps step up in the browser until the server has checked a factor itself.

## Sources

- Microsoft, [Microsoft Entra integration with MDM](https://learn.microsoft.com/windows/client-management/azure-active-directory-integration-with-mdm) (on-premises MDM app, v2 tokens and `aud` from 1 July 2026, terms of use, compliance reporting for approved apps)
- Microsoft, [Web sign-in for Windows](https://learn.microsoft.com/windows/security/identity-protection/web-sign-in) (Entra joined, 22H2+; hybrid 24H2+; SAML-P federated tenants)
- Microsoft, [Conditional Access: authentication flows](https://learn.microsoft.com/entra/identity/conditional-access/concept-authentication-flows) (block device code flow where possible)
- Microsoft, [Shared device mode for Android](https://learn.microsoft.com/entra/msal/android/shared-devices)
- Microsoft, [FIDO2 security key sign-in to Windows](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-passwordless-security-key-windows) (Entra accounts only)
- Himmelblau: [project](https://github.com/himmelblau-idm/himmelblau), [SUSE docs](https://documentation.suse.com/en-us/sled/15-SP7/html/SLED-all/cha-security-himmelblau.html), [heise on 3.0](https://heise.de/-11200189)
- Canonical, [authd authentication flows](https://ubuntu.com/docs/authd/stable-docs/reference/authentication-flows/)
- SSSD, [IdP support](https://sssd.io/docs/idp/idp-introduction.html), [Red Hat: SSSD with a generic IdP](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/configuring_authentication_and_authorization_in_rhel/configuring-sssd-to-use-a-generic-identity-provider)
- [privacyIDEA credential provider](https://github.com/privacyidea/privacyidea-credential-provider) (wrapping approach); FreeBSD ports [pam_u2f](https://www.freshports.org/security/pam_u2f/), [oath-toolkit](https://www.freshports.org/security/oath-toolkit)
