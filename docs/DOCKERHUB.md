# MyDM: offline-first device management

MyDM (My Device Management) is a self-hosted MDM for **Windows, Linux and Android** that keeps working without the internet. This image is the whole server: a supervisor running the admin API and web console, the device API, the MQTT push broker and app staging. Add PostgreSQL 17 and you are done. Devices verify everything they receive (Ed25519-signed policies, commands and updates under your own offline trust root) and keep enforcing their policy when the server is out of reach.

- **Source, guides and releases:** https://github.com/yplo/mydm (agent packages and the signed agent index are on the [releases page](https://github.com/yplo/mydm/releases))
- **Also published as** `ghcr.io/yplo/mydm`
- **Upgrading:** https://github.com/yplo/mydm/blob/main/docs/UPGRADING.md

<!-- toc:begin -->
**Contents**

- [Tags](#tags)
- [Features](#features)
- [Verifying the image](#verifying-the-image)
- [Ports](#ports)
- [Docker Compose](#docker-compose)
- [The -agents image for offline sites](#the--agents-image-for-offline-sites)
- [docker run](#docker-run)
<!-- toc:end -->

## Tags

| Tag | What it is |
| --- | --- |
| `latest` | The newest release |
| `26.12.2` and later (`yy.m.d`) | A release, named by its date |
| `<version>-agents`, `latest-agents` | The same server with every agent package (Windows and Linux, x86_64, aarch64, i686) bundled, for sites without internet access |
| `main`, `sha-<commit>` | Builds of the development branch; not for production |

## Features

Policies with signed versions and rollback, Windows, Linux and Android settings, CIS hardening templates, compliance profiles, app catalogue with upstream updates (Chocolatey, winget, NuGet, apt, yum/dnf, Alpine, FreeBSD, F-Droid, Google Play), app allow and block lists, Windows updates and drivers through a built-in WSUS endpoint, credential vault with rotating local admin passwords, BitLocker and LUKS recovery keys, temporary admin rights, network boot installs, branding, kiosks, inventory and an audit log, all in an English, Chinese, Japanese, Korean, Malay, Indonesian and German web console.

## Verifying the image

Every published image is signed with [cosign](https://docs.sigstore.dev/) (keyless, by the GitHub Actions workflow that built it) and, from 26.12.15 on, carries an SBOM. Check an image before you run it (the same works for `docker.io/yplo/mydm`):

```sh
cosign verify ghcr.io/yplo/mydm:26.12.2 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/yplo/mydm/\.github/workflows/(ci|release|sign-images)\.yml@refs/(heads/main|tags/v.+)$'
```

## Ports

| Port | Protocol | Who connects | What it carries |
| --- | --- | --- | --- |
| 8080 | TCP (HTTP) | Admins' browsers and `mydmctl`, through a TLS reverse proxy outside a lab | Web console, first-run wizard and the admin API `/api/v1`; the status page while the server starts |
| 8081 | TCP (HTTP) | The reverse proxy, PXE clients, Windows Update | Enrollment scripts and agent downloads, certificate and revocation list addresses, network boot files `/boot/v1`, the built-in WSUS endpoint |
| 8443 | TCP (HTTPS, client certificates) | Devices, branch edges, remote staging | The device API over TLS pinned to your root CA: enrollment, sync, app downloads, reports, recovery. Not needed when devices come through your reverse proxy on 443 |
| 8883 | TCP (MQTT over TLS) | Devices | Push, so changes arrive in seconds. Optional: without it devices ask every 5 minutes |
| 69 | UDP (TFTP) | PXE clients | Network boot loaders and menus, only when `MDM_NETBOOT_TFTP_LISTEN` is set |
| 67, 4011 | UDP (proxyDHCP) | PXE clients | Which boot loader fits the machine, only when `MDM_NETBOOT_PROXYDHCP_LISTEN` is set |
| 5432 | TCP | The `mdm` container only | PostgreSQL; never expose it |

**To open only PXE, HTTPS and MQTT,** put a reverse proxy in front and open 443 and 8883, plus 69/udp and 8081 on the network you install machines on. 8080 and 8443 then stay internal, and the first run and web admin work over HTTPS: [how to set it up](https://github.com/yplo/mydm/blob/main/docs/PORTS.md#only-pxe-https-and-mqtt). The same guide has a diagram of what happens [when a port is closed](https://github.com/yplo/mydm/blob/main/docs/PORTS.md#when-a-port-is-closed).

MyDM doesn't run DHCP: for network boot, point your DHCP server's PXE options (next-server and boot file) at the MyDM host ([guide](https://github.com/yplo/mydm/blob/main/docs/NETBOOT.md)). If it can't, MyDM can tell the machines itself ([proxyDHCP](https://github.com/yplo/mydm/blob/main/docs/NETBOOT.md#letting-mydm-answer-proxydhcp), optional). The server never calls the internet, except `mdm-staging` (with `MDM_STAGING=connected`) reaching app feeds, the Microsoft Update Catalog and the agent index over HTTPS (443), directly or through a proxy.

## Docker Compose

Save as `compose.yml` next to an `mdm.env` file that you never commit:

```yaml
services:
  db:
    image: docker.io/library/postgres:17
    environment:
      POSTGRES_USER: mdm
      POSTGRES_PASSWORD: ${MDM_DB_PASSWORD:?set MDM_DB_PASSWORD}
      POSTGRES_DB: mdm
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "mdm"]
      interval: 10s
    restart: unless-stopped
  mdm:
    image: ghcr.io/yplo/mydm:${MDM_VERSION:-latest}
    depends_on:
      db:
        condition: service_healthy
    environment:
      MDM_DATABASE_URL: postgres://mdm:${MDM_DB_PASSWORD}@db:5432/mdm
      MDM_KEK: ${MDM_KEK:?set MDM_KEK}
      MDM_ADMIN_TOKENS: ${MDM_ADMIN_TOKENS:-}      # optional; the first-run wizard makes the first Owner
      MDM_PUBLIC_URL: ${MDM_PUBLIC_URL:-}          # e.g. https://mdm.example:8443
      MDM_CONSOLE_URL: ${MDM_CONSOLE_URL:-}        # e.g. https://mdm.example
      MDM_TLS_NAMES: ${MDM_TLS_NAMES:-}            # e.g. mdm.example
      MDM_DEVICE_TLS_LISTEN: 0.0.0.0:8443
      # Behind a reverse proxy (HTTPS for the console and devices on 443): its address, or it gets no answer
      MDM_TRUSTED_PROXIES: ${MDM_TRUSTED_PROXIES:-}
      MDM_BOOTSTRAP_URL: ${MDM_BOOTSTRAP_URL:-}
      MDM_DEVICE_PROXY_KEYS: ${MDM_DEVICE_PROXY_KEYS:-}
      MDM_DEVICE_PROXY_CERT_DIR: ${MDM_DEVICE_PROXY_CERT_DIR:-}
      # Optional: app feeds, driver lookups and agent downloads from GitHub releases
      MDM_STAGING: ${MDM_STAGING:-off}             # connected
      MDM_DEFAULT_FEEDS: ${MDM_DEFAULT_FEEDS:-all} # new installation: every public feed preset; none
      MDM_DEMO: ${MDM_DEMO:-0}                     # 1: demo data and a demo / demo Owner (trying out only)
      MDM_STAGING_DB_PASSWORD: ${MDM_STAGING_DB_PASSWORD:-}
      MDM_AGENT_INDEX_URL: https://github.com/yplo/mydm/releases/latest/download/agent-index.json
    ports:
      - "8080:8080"
      - "8081:8081"
      - "8443:8443"
      - "8883:8883"
    volumes:
      - mdmdata:/var/lib/mdm
    restart: unless-stopped
volumes:
  pgdata:
  mdmdata:
```

```sh
# mdm.env (example values; make your own)
MDM_DB_PASSWORD=<random>
MDM_KEK=kek-1:<base64url of 32 random bytes>        # e.g. kek-1:$(openssl rand 32 | basenc --base64url | tr -d =)
MDM_PUBLIC_URL=https://mdm.example:8443

docker compose --env-file mdm.env up -d               # or: podman compose --env-file mdm.env up -d
```

Then open `http://<host>:8080`: a new installation shows the **first-run wizard**, which asks for the setup code from the container's log and creates the first administrator ([first start guide](https://github.com/yplo/mydm/blob/main/docs/FIRST-RUN.md#the-first-run-wizard)). Sign in with that account ([web admin guide](https://github.com/yplo/mydm/blob/main/docs/WEB-ADMIN.md)), then set up the offline trust root, signing keys and certificates ([server README, "Keys and secrets"](https://github.com/yplo/mydm/blob/main/server/README.md#keys-and-secrets)). The published image already carries the publisher's agent-index key, so **Settings → Agent and server updates** can fetch agent packages from GitHub releases when staging is connected; offline sites use the `-agents` image or upload a bundle from the release page.

## The -agents image for offline sites

`<version>-agents` (and `latest-agents`) is the same server image with one extra layer: every agent package of that release (Windows MSIs, `.deb`, `.rpm` and static Linux builds for x86_64, aarch64 and i686, with the Linux desktop add-on) and the publisher's signed `agent-index.json` in `/usr/share/mdm/agents` (`MDM_AGENT_BUNDLE_DIR`).

| | Plain image (`latest`, `26.12.2`) | `-agents` image (`latest-agents`, `26.12.2-agents`) |
| --- | --- | --- |
| Server, console, device API | Same | Same |
| Agent packages | Downloaded from GitHub releases when first needed (needs `MDM_STAGING=connected` and internet access), or uploaded as an offline bundle under **Settings → Agent and server updates** | Inside the image; checked against the signed index at start and copied into the content store when a device, an install script or a rollout first needs one |
| Size | About 200 MB unpacked | About 120 MB more (the agent packages) |
| Use it for | Servers that can reach github.com | Air-gapped or offline sites, labs without internet |

Run it exactly like the plain image; only the tag changes, and nothing else needs setting ([moving an existing installation](https://github.com/yplo/mydm/blob/main/docs/UPDATES.md#switch-to-the-image-with-the-agents-inside)):

```yaml
  mdm:
    image: ghcr.io/yplo/mydm:latest-agents      # or docker.io/yplo/mydm:26.12.2-agents
```

Updating the server also updates the bundled agents; devices still install only agent releases you have approved and rolled out, signed by your own offline release key.

## docker run

```sh
docker network create mydm
docker run -d --name mydm-db --network mydm --restart unless-stopped \
  -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD="$MDM_DB_PASSWORD" -e POSTGRES_DB=mdm \
  -v mydm-pgdata:/var/lib/postgresql/data docker.io/library/postgres:17
docker run -d --name mydm --network mydm --restart unless-stopped \
  -e MDM_DATABASE_URL="postgres://mdm:$MDM_DB_PASSWORD@mydm-db:5432/mdm" \
  -e MDM_KEK -e MDM_PUBLIC_URL -e MDM_DEVICE_TLS_LISTEN=0.0.0.0:8443 \
  -p 8080:8080 -p 8081:8081 -p 8443:8443 -p 8883:8883 \
  -v mydm-data:/var/lib/mdm ghcr.io/yplo/mydm:latest
```

For network boot add `-e MDM_NETBOOT_URL=http://<host>:8081 -e MDM_NETBOOT_TFTP_LISTEN=0.0.0.0:1069 -p 69:1069/udp -e MDM_NETBOOT_DIR=/netboot -v <folder with the loaders>:/netboot:ro` (the container is not root, so it can't open port 69 itself everywhere); the loaders and the settings for UniFi, pfSense, OPNsense and OpenWrt are in the [network boot guide](https://github.com/yplo/mydm/blob/main/docs/NETBOOT.md#setting-up-your-router). Every variable is listed in [`server/README.md`](https://github.com/yplo/mydm/blob/main/server/README.md).

