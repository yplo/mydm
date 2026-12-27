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

## Build spec: company Wi-Fi and time on Android

Status: approved by the owner and built 20 Dec 2026 (branch `feature/android-network`, migration `20261220000100`, [contract §54](../contracts/v1.md)); the code waits for the owner's review. What is left is in [`TODO.md`](../../TODO.md) section 5, "Android". Windows and Linux follow later with the same server part.

**What an admin gets.** A Wi-Fi network with security "WPA2/WPA3 enterprise" works on Android. Phones sign in with a certificate MyDM issues (EAP-TLS), or with a user name and password (PEAP, EAP-TTLS).

**Setting.** `android.wifi@1` stays; its `EAP` block, in the ONC form, is filled in:

| Field | Meaning |
| --- | --- |
| `Outer` | `EAP-TLS`, `PEAP` or `EAP-TTLS` |
| `ServerCAPEMs` | The CA of the RADIUS server; required |
| `DomainSuffixMatch` | The RADIUS server's name; required |
| `Inner`, `Identity`, `Password`, `AnonymousIdentity` | For PEAP and EAP-TTLS, as in `desktop.network@1` |
| `mdm.certificate_days` | EAP-TLS: how long a certificate is valid, 30 to 825 days, default 365 |

Publishing refuses an enterprise network without CA and server name, and EAP-TLS while the installation has no active network CA, with a link to Key setup. Agents of earlier releases keep reporting such a network `unsupported`, which counts as compliant.

**Certificate.** The phone makes the key (P-256) and a certificate request and sends it to `POST /device/v1/network-certificate` with its own device certificate. The server issues from the `network` CA, which is separate from the CA of device certificates.

- It issues only to an active device whose merged policy has an EAP-TLS network. It takes nothing from the request but the key.
- The subject is the device ID; the subject alternative name is `urn:mydm:network:<tenant>:<device>`, as on MyDM's other certificates, so a RADIUS server can match either.
- The certificate is valid for client authentication only and is never accepted as a sign-in to MyDM. It is recorded in `issued_certs` in a column of its own (`network_device_id`) with the issuing CA, as the others are, and written to the audit log.
- One per device is current. A new key replaces it at 70% of its life, and within an hour when the network CA changes (the phone asks the server once an hour). The old one stays valid for 7 days, so a phone that missed the answer can still connect.
- Retiring, wiping or replacing the device, or dropping the last EAP-TLS network from its policy, revokes it. RADIUS checks the list of revoked certificates MyDM already publishes for each CA.

**On the phone.** Android 12 and later: the key is made inside the system's key store (`generateKeyPair`) and allowed for Wi-Fi only; apps can't ask for it. Android 9 to 11 can't do that for Wi-Fi: there the agent makes the key itself and hands it to the Wi-Fi settings, and keeps no copy. The network is written only when the certificate is there, and reported `pending` until then. A phone that loses the network tries its other networks and mobile data, and the setting goes when the policy drops it. On personal phones `allowOnPersonalDevices` decides, as today.

**Failure cases.** No network CA or no answer: `pending` with the reason, tried again with the shared backoff. Refused by the server: `failed` with its reason. Clock before the certificate's start: the agent's signed time decides.

**Time.** New setting `android.time@1`: `automatic` (time from the network; needs Android 11) and `timezone` (IANA name; needs Android 9; turns the automatic time zone off). Only fully managed phones and company-owned work profiles. Dropping it gives the automatic time zone back.

**Not part of this:** SCEP and EST from another PKI, certificates per person, a RADIUS server inside MyDM, and choosing how the agent trusts the server ("pinning mode"), which weakens a protection and gets a spec of its own if it is wanted.

**Tests.** Issuing, renewal, revocation and every refusal against a real PostgreSQL; a device of one tenant can't get another's; an older agent stays compliant. On the API 35 emulator: the network is saved with its certificate, replaced at renewal and removed with the policy. The sign-in itself is checked with `eapol_test` against FreeRADIUS in a container, with the certificate the server issued, and refused after revocation. An emulator has no real Wi-Fi, so joining a company network needs one test on a phone.

**Lab results (21 Dec 2026).** `server/deploy/lab-eaptls-test.py` 16/16: FreeRADIUS let the issued certificate in and turned it away once revoked. `android/scripts/company-wifi-emulator-test.py` 22/22 on the API 35 emulator against a branch server (`lab.sh up wifi`): a network with a certificate and one with a user name and password saved, Android using the key from its key store and checking the server's name, no password in Android's diagnostics, time zone and automatic time set and given back, a revoked certificate replaced under a new name with the network saved once, a refusing server leaving the network alone, everything removed with the policy. The test reads what Android saved (`WifiConfigStore.xml`), because `dumpsys wifi` never names the key and lists a network once per security type. Not run: Android 8 to 11, and joining a real network.
