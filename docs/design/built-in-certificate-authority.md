# Built-in certificate authority

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


On first setup the MDM generates its own root CA and intermediate CAs, and every device receives the root during enrollment. No external PKI is needed, although the MDM can chain to one if you have it.

**Hierarchy (created by the setup wizard):**

| CA | Signs | Lifetime | Key kept |
| --- | --- | --- | --- |
| Root CA | The intermediate CAs only | 15 years | Offline: exported to encrypted removable media or a hardware token after setup, and removed from the server |
| Device identity CA | Device client certificates for mTLS (API, MQTT, sync) | 5 years | On the server, encrypted |
| Server TLS CA | Certificates for the console, API, MQTT, edge caches, Headscale, DERP relays, RADIUS | 5 years | On the server, encrypted |
| Network CA | Wi-Fi and wired 802.1X client certificates for devices and users | 5 years | On the server, encrypted |
| Staging CA (`staging`) | Client certificates of paired remote staging machines (mTLS to `/staging/v1`; owner's decision 5 Dec 2026) | 5 years | On the server, encrypted |
| Edge CA (`edge`) | Client certificates of branch-site edges (mTLS to `/edge/v1`; owner's decision 5 Dec 2026, so edges and devices never share an issuer) | 5 years | On the server, encrypted |
| Code-signing CA (`code_signing`, optional) | The code-signing certificate that signs uploaded EXEs and MSIs that came unsigned, and the local RFC 3161 time-stamping certificate ([Code signing](code-signing.md), built 16 Dec 2026); later also the WSUS publishing certificate | 5 years | On the server, encrypted |

The Ed25519 keys that sign policies, commands and releases stay separate from this hierarchy, so a leaked TLS key still can't forge a policy (see Key inventory and rotation).

**Engine:** the `mdm-pki` service, built on the rcgen crate and the only process that can read the CA keys. It issues and renews device, server and network certificates and publishes CRLs. It also runs an ACME server for all platforms (see ACME for all platforms below), and a SCEP endpoint only if an outside system requires it.

**Distribution at enrollment:**

1. **First contact is pinned, never trust-on-first-use:** Android gets the root's hash in the QR code; Windows and Linux installers built by the MDM embed it; OIDC enrollment links include it.
2. The enrollment response includes the root and intermediate certificates. The agent checks them against the pinned hash before using them.
3. The agent installs the root into the device's trust store, so browsers and other apps also trust the MDM's internal services (console, app store, mirrors):
   - Windows: local machine Trusted Root store (plus Trusted Publishers for the code-signing CA, if enabled)
   - Linux: system trust store via `update-ca-certificates` or `update-ca-trust`
   - Android fully managed: system-wide through the device-owner API; work profile: inside the work profile only
4. The device then gets its own identity certificate from the Device identity CA, with its key created on the device (TPM or Android Keystore where available).

**Android caveat:** apps built for Android 7 and later ignore CAs added by an admin unless they opt in. The MDM agent pins the root itself, and Chrome accepts admin-installed CAs, but other third-party apps that must reach internal services may need a network security config that trusts them.

**Running it:**

- **Server certificates** renew automatically through ACME, every 90 days.
- **Device certificates** last 1 year and renew automatically at 70% of their lifetime over mTLS; retired devices are revoked at once.
- **Revocation:** CRLs are published at a URL on the MDM and checked by the API, the MQTT broker and RADIUS. OCSP is optional.
- **Rotation** (as built: [Root CA rotation](root-ca-rotation.md)): a new intermediate or root is pushed to devices in a signed policy before it is used (the pin set in Certificate pinning holds old and new). A root change needs the offline root key and two admins.
- **Corporate PKI option:** instead of a self-made root, the MDM's intermediates can be signed by your corporate root, so existing devices already trust them.
- **Console:** a PKI page shows the hierarchy, expiry dates, issued and revoked certificates, and lets admins download the root for devices the MDM doesn't manage.
- **Database:** `cert_authorities` (role, certificate, encrypted key reference, not\_after, parent) alongside `issued_certs`.

**ACME for all platforms:**

`mdm-pki` also runs an ACME server (the protocol Let's Encrypt uses, RFC 8555), so any machine on the network can get and renew certificates from the internal CA automatically.

- **Clients:** standard ACME clients work unchanged: win-acme or Posh-ACME on Windows, certbot, acme.sh, Caddy or Traefik on Linux. The MDM agent also has a built-in ACME client on Windows, Linux and Android, driven by an `acme_cert` policy setting.
- **Built-in client use:** the agent requests a certificate for the names in the policy, installs it where the policy says (Windows certificate store and IIS binding, a file path for nginx or Apache on Linux, the KeyChain on Android for apps that need it), renews it at two-thirds of its lifetime, and reports expiry.
- **Who may ask:** ACME accounts must be bound to the MDM with external account binding keys. Enrolled devices get theirs automatically; other servers get one from an admin. Unknown clients are refused.
- **Which names:** each binding has a name policy, for example `*.site-a.corp.lan` for one group, so a device can't request a certificate for another team's server.
- **Challenges:** HTTP-01 and TLS-ALPN-01 work inside the offline network because the CA reaches hosts directly. DNS-01 works with internal DNS servers that accept dynamic updates (RFC 2136). For enrolled devices, the MDM's own device identity can stand in for a challenge, since it already knows which device owns which name.
- **Lifetimes:** 90 days by default, shorter if wanted; revocation through ACME or the console, published in the CRL.
- **Issued from:** the Server TLS CA, so every device that trusts the MDM root trusts these certificates.
- **Security:** ACME is off until an admin enables it, and every issuance is in the audit log.
