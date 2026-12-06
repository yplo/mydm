# OIDC user enrollment and group-based policies

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Users enroll a device by signing in with your identity provider (Keycloak, Authentik, Entra ID and so on). The groups in their sign-in token decide which policies, apps and store items the device gets.

**Enrollment flows:**

| Device | Flow | Notes |
| --- | --- | --- |
| Windows and Linux desktop | Authorization code with PKCE; the agent opens the browser and listens on a local loopback address | Standard for native apps |
| Headless Linux | Device authorization grant: the agent shows a code, the user signs in on another device | No browser needed on the server |
| Windows and Linux from a one-liner | The console's PowerShell or bash command installs the agent, then runs either flow above | See One-line enrollment scripts for Windows and Linux |
| Android (user device) | QR without a token, then sign-in in a Custom Tab with PKCE | QR only carries server URL and optional Wi-Fi |
| Android kiosk, shared devices | Enrollment token in the QR, no user | Device groups only |

1. The agent gets an authorization code and hands it, with its PKCE verifier and a certificate signing request, to the MDM server.
2. The server exchanges the code with the identity provider and validates the ID token: signature against cached keys, issuer, audience, nonce and age.
3. The server creates or updates the user (just-in-time), reads the groups claim, issues the device certificate and links the device to the user.

**Groups to policies:**

- Admins map OIDC group values to MDM user groups in the console, for example `it-staff` → IT Staff. Unmapped groups are ignored, so the identity provider can't create MDM groups by itself.
- Policies, app assignments, store visibility and mesh ACLs are assigned to MDM groups. A device's effective policy = its device groups + its primary user's groups, merged by priority.
- Groups are re-checked at each sign-in, at each token refresh by the agent or company portal, and on a server schedule if the provider has an admin API or SCIM. When a user leaves a group, the next policy revision removes those settings and apps.
- The console shows, per device, which OIDC group produced each policy, so admins can see why a setting applies.
- Entra ID sends group object IDs, and leaves groups out when a user is in too many; map by ID and plan for that limit.

**Offline:** devices must reach the identity provider when they enroll. For a fully air-gapped site, run Keycloak or Authentik on-premises (one more container) and federate it with the corporate identity provider where a link exists. Admin console sign-in uses the same OIDC setup, with roles mapped from groups.

**Database:** add `oidc_providers` (issuer, client ID, encrypted secret, groups claim name, scopes) and `oidc_group_mappings` (provider, claim value, MDM group). `users` gains `oidc_issuer`, `oidc_subject` and `groups_synced_at`; `groups` gains `source` (local, ldap, oidc).
