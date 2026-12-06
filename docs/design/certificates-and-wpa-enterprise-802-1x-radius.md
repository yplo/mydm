# Certificates and WPA-Enterprise (802.1X / RADIUS)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The MDM deploys trusted CA certificates, issues client certificates, and configures Wi-Fi and wired networks that use 802.1X with a RADIUS server. EAP-TLS with device or user certificates is the recommended method; PEAP and EAP-TTLS with passwords are also supported.

**CA certificates (`ca_cert` setting):**

- Root and intermediate certificates, each referenced by hash from the content store.
- `purpose`: `system` (trusted by the whole OS and browsers) or `wifi` (used only to check the RADIUS server). On Android, Wi-Fi-only CAs are not added to the system trust store, which keeps the device's trust list small.

**Windows: system and user certificates:**

On Windows, CA and client certificates can go into the machine's stores (system) or into a specific user's stores (user), chosen per setting with `scope: system | user`.

|  | System scope | User scope |
| --- | --- | --- |
| Trusted CAs | Local machine Trusted Root, Intermediate, Trusted Publishers or Trusted People | The user's policy certificate store (the same place Group Policy uses), so no confirmation prompt appears |
| Client certificates | Local machine Personal store, key in the TPM where available; for machine Wi-Fi/802.1X, VPN and services | The user's Personal store, key in the user's TPM-backed key store; for user Wi-Fi/802.1X, VPN, browser sign-in and email |
| Who installs it | The agent service (runs as SYSTEM) | The user-session helper, running as that user; it installs at sign-in and on policy change |
| Who it applies to | Everyone on the machine | Only users whose OIDC or local groups match the policy |
| Removal | When the policy is removed or the device is retired | Also when the user leaves the group or the account is removed |

- **Targeting:** user-scoped certificates follow the user, so on a shared PC each user gets only their own.
- **Why the policy store for user CAs:** adding a root to a user's own Trusted Root store makes Windows ask the user to confirm. The policy store avoids that prompt and stops users from removing the certificate.
- **Reporting:** the console shows per device which certificates are installed for the machine and for each user, with expiry dates.
- **Linux and Android:** Linux has a system trust store, and per-user browser stores can be added later if needed; Android already separates device-wide from work-profile certificates.

**Client certificates (`client_cert` setting):**

- The MDM runs a separate issuing CA for network certificates, apart from the CA that signs device mTLS certificates. Alternatively it can request certificates from an existing PKI over SCEP or EST, for example Microsoft AD CS through NDES, or step-ca.
- Templates define subject and SAN (device ID, hostname, user email or UPN from OIDC), key type, validity and whether the certificate is per device or per user.
- The private key is generated on the device and never leaves it: Windows TPM-backed key storage where available, a root-only key file or keyring on Linux, and the Android KeyChain through the device-owner or profile-owner API.
- Certificates renew automatically at 70% of their lifetime. Retiring a device or removing a user revokes them; the MDM publishes a CRL that the RADIUS server checks.

**Network profiles (`wifi` and `wired_8021x` settings):**

| Field | Values |
| --- | --- |
| Security | open, WPA2/WPA3 personal (PSK/SAE), WPA2/WPA3 enterprise |
| EAP method | EAP-TLS, PEAP, EAP-TTLS |
| Inner method (PEAP/TTLS) | MSCHAPv2, PAP, GTC |
| Identity | Outer anonymous identity, inner identity from user or device variables |
| Server validation | CA certificate(s) by hash + RADIUS server domain name, both required |
| Client certificate | Template name (EAP-TLS) |
| Other | Hidden SSID, auto-connect, machine vs user authentication (Windows), proxy |

**How each platform applies it:**

|  | Windows | Linux | Android |
| --- | --- | --- | --- |
| CA certificates | Root or intermediate store | System trust store; Wi-Fi CAs stored only in the connection | System store via device owner, or Wi-Fi config only |
| Client certificate | Key created via certificate enrollment API, TPM where present | Key file readable only by root, referenced from the connection | `installKeyPair` into KeyChain, referenced by alias |
| Wi-Fi 802.1X | WLAN profile XML with EAP config, `netsh wlan add profile` | NetworkManager connection with `802-1x.*` settings via `nmcli` | `WifiEnterpriseConfig` with CA, domain match and client key |
| Wired 802.1X | Wired AutoConfig service, `netsh lan add profile` | NetworkManager ethernet with 802.1X | n/a |
| Machine auth before sign-in | Yes (machine certificate) | Yes (system connection) | n/a |

**Rules and limits:**

- The policy is refused unless it names both a server CA and a server domain. Skipping server validation lets fake access points capture credentials, and Android 11 and later refuse it anyway.
- PEAP passwords: the MDM never stores users' directory passwords. Users type them once on the device, or a per-device service account password is used.
- On BYOD work profiles, Android limits what the work profile can configure for Wi-Fi; test your models, and prefer EAP-TLS with the certificate in the work profile.
- For fully offline sites, an optional FreeRADIUS container can run alongside the MDM. It trusts the MDM's issuing CA, checks its CRL and assigns VLANs from MDM groups. An existing RADIUS server such as Microsoft NPS works the same way.
- **Database:** `cert_templates`, `issued_certs` (serial, device or user, template, not\_after, revoked\_at) and `network_profiles`.
