# Console sign-in: local accounts and second factors

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Admins sign in to the console with the organisation's identity provider (OIDC), or with a **local
account** (username and password) where there is no identity provider, on offline sites, and for
the break-glass owner. Local accounts always need a second factor; OIDC users get theirs from the
identity provider, and the MDM can require its own on top (per role).

The identity provider is one row of `identity_providers` per tenant (`oidc_providers` until the
migration `20261205001100`; `kind` `oidc` so far, `saml` later). A role mapping's group matches a
value of the groups claim or of the roles claim (`roles_claim`, default `roles`). For Microsoft
Entra ID (`subject_mode = entra_oid`, the default for issuers on `login.microsoftonline.com`) the
person is the token's `tid` + `oid` (subject `oid:<tid>:<oid>`) instead of `sub`, and when the
token leaves the groups out (group overage) they are read from Microsoft Graph with the provider's
client secret, or the sign-in is refused saying what to change. See
[Identity, single sign-on and sign-in security](identity-sso-and-sign-in-security.md) "Admin
console".

**Second factors** (an account can have several; at least two are recommended so one can be lost):

| Factor | Standard | Notes |
| --- | --- | --- |
| Authenticator app, time-based | TOTP (RFC 6238), SHA-1/SHA-256, 6 or 8 digits, 30 s | Enrolled by QR code (`otpauth://`); accepts one step of clock skew; a code is accepted once |
| Hardware token, counter-based | HOTP (RFC 4226) | For tokens without a clock (e.g. YubiKey OTP slot in HOTP mode); look-ahead window of 10 with resynchronisation from two consecutive codes |
| Security key or passkey | WebAuthn / FIDO2, including older U2F keys through WebAuthn's U2F compatibility (`appid` extension) | Phishing-resistant; user verification (PIN or biometric) required for owners; attestation recorded, with an optional allow-list of key models (AAGUIDs) |
| Recovery codes | 10 single-use codes, shown once | Only for when every other factor is lost; using one alerts the account's owners |

**Rules:**

- Passwords: at least 10 characters (owner, 30 Nov 2026; was 12), checked against a local breached-password list shipped with the release (no internet lookup), hashed with Argon2id (scheme-prefixed like other secrets, so the parameters can be raised later); 10 failures lock the account for 15 minutes; every number is a setting.
- TOTP/HOTP secrets and WebAuthn credential data are stored encrypted under the KEK with a `kid` and re-wrapped when the KEK rolls (rule: every secret rotates). Users can re-enrol a factor at any time; owners can reset another user's factors, which is audited and needs a second admin.
- Roles can require a phishing-resistant factor (security key or passkey): by default Owner and Admin when no identity provider enforces one.
- Step-up: sensitive actions ask for a second factor again after 15 minutes (see Guard rails above), with any enrolled factor.
- Sessions are the same hashed, short-lived `mdmses_` sessions as OIDC sign-in; the factor used is recorded on the session and in the audit log.
- Fully offline: everything above works without any outside service; the console serves its own WebAuthn origin (`https://<server>`), so security keys bind to the MDM's address.

**API:** `POST /api/v1/auth/login` (username and password, returns a pending challenge listing allowed factors), `POST /api/v1/auth/login/totp|hotp|webauthn|recovery`, `GET|POST|DELETE /api/v1/me/factors` (enrol, list, remove), `POST /api/v1/users/{id}/factors/reset` (owner, four-eyes).

**Database:** `users` gains `password_hash` (scheme-prefixed), `locked_until`, `require_phishing_resistant`; new `user_factors` (id, user, kind `totp|hotp|webauthn|recovery`, label, secret or credential encrypted under the KEK with `kid`, HOTP counter, WebAuthn sign count and AAGUID, created\_at, last\_used\_at) and `login_challenges` (pending sign-ins, 5 minutes).
