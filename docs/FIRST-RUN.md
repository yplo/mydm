# The first start of a server

What happens the first time a MyDM server starts, how to follow it, what you set up yourself afterwards, and how to try MyDM in demo mode. Starting the container is in the README's [Running it](../README.md#running-it). On a new installation the console opens the **first-run wizard** instead of the sign-in page: it creates the first administrator and sets up your organization. The signing keys and the recovery kit follow in the browser on [Key setup](#key-setup). The wizard's later steps (addresses and backups) are designed in [first-run setup, recovery and system status](design/first-run-setup-recovery-and-system-status-in-the-web-admin.md) and not built yet; until they are, you set those up as [What you set up yourself](#what-you-set-up-yourself) says.

**Contents**

- [While the server starts](#while-the-server-starts)
- [The first-run wizard](#the-first-run-wizard)
- [What a new installation sets up by itself](#what-a-new-installation-sets-up-by-itself)
- [What you set up yourself](#what-you-set-up-yourself)
  - [Signing keys and certificates](#signing-keys-and-certificates)
  - [The rest](#the-rest)
- [Demo mode](#demo-mode)
  - [Stage 1: what any new server needs](#stage-1-what-any-new-server-needs)
  - [Stage 2: the demo add-ons](#stage-2-the-demo-add-ons)
  - [Following and resuming the setup](#following-and-resuming-the-setup)
  - [Leaving demo mode](#leaving-demo-mode)
<!-- toc:begin -->
**Contents**

- [While the server starts](#while-the-server-starts)
- [The first-run wizard](#the-first-run-wizard)
- [What a new installation sets up by itself](#what-a-new-installation-sets-up-by-itself)
- [What you set up yourself](#what-you-set-up-yourself)
  - [Key setup](#key-setup)
  - [The rest](#the-rest)
- [Demo mode](#demo-mode)
  - [Stage 1: what any new server needs](#stage-1-what-any-new-server-needs)
  - [Stage 2: the demo add-ons](#stage-2-the-demo-add-ons)
  - [Apps with their real icons right away](#apps-with-their-real-icons-right-away)
  - [Following and resuming the setup](#following-and-resuming-the-setup)
  - [Leaving demo mode](#leaving-demo-mode)
<!-- toc:end -->

## While the server starts

The console's port (8080) is answered by the supervisor while the services start or upgrade the database: it shows a **status page** with the current step and its progress, the services' health and the recent log, and switches to the console sign-in once the API answers. The same is available as JSON at `GET /system/v1/status` and as a stream at `/system/v1/events`. Neither the page nor the sign-in page shows the server's version: signed-in admins see it on **About** and **Updates**, and `/system/v1/status` adds `version` when the request carries a valid API token.

## The first-run wizard

Open the console once the status page says the server runs: `https://<console name>` through your reverse proxy, or `http://<host>:8080` in a lab without one. HTTPS is enough for the whole first run, but the container has no HTTPS of its own on 8080, and the proxy must be listed in `MDM_TRUSTED_PROXIES` before you open the page. Otherwise it shows "502 Bad Gateway" ([why](PORTS.md#first-run-and-web-admin-over-https)). A new installation (no console account, device, group or policy) shows the wizard; everything else shows the sign-in page.

1. **Setup code.** The server writes a one-time code to its log at every start until setup is done, in a line like `first-run setup: open the console and enter the setup code ABCD-EFGH-JKLM`. In Podman Desktop or Docker Desktop open the container and its **Logs** tab; on the command line `docker logs mdm` (or `podman logs mdm`). A restart makes a new code. The code never appears on the status page or in an address. For appliances and labs you can preset it with `MDM_SETUP_CODE` (12 to 64 letters or digits) instead. A preset code is never in the log, and the wizard says so: look it up where it was set, usually the `.env` file beside the compose file. Wrong codes count as failed sign-ins: a few in a row block your address for a while.

   ![Step 1, the setup code](images/first-run-1-code.png)

2. **Administrator.** The first administrator's username and password (at least 10 characters, or what `auth.password_min_length` says). This account is an **Owner**. Tick **Add a second administrator** to create a second Owner at the same time: someone who can get in when the first is away, and the second person for two-admin approvals.

   ![Step 2, the first administrator and a second one](images/first-run-2-administrator.png)

3. **Organization.** The name shown on the sign-in page and in the console header (Settings, **Branding**), the **region** (`locale.region`, suggested from your browser's language and region settings; fixed when `MDM_REGION` is set), the **time zone** (`locale.time_zone`, from your browser) and the console's **default language** (`locale.default`). All of them can be changed later under **Settings → Language** and **Branding**.

   ![Step 3, the organization](images/first-run-3-organization.png)

4. **Device administrator and sign-in.** What every device gets from the default policies. All of it is optional and can be changed later in the policies:
   - **Make a local administrator on every device**: an administrator named after your organization, for example `example-pte-lt-admin` (at most 20 characters, the most Windows allows). Each device makes its own password, keeps it in the [credential vault](WINDOWS-LINUX.md) and replaces it regularly.
   - **Disable the built-in Windows Administrator**: only once the new administrator's password is in the vault and the account works.
   - **Let people sign in with their MyDM username**: on Windows and Linux, for the people you add under **Device users**. Console accounts, such as the one you are making here, can't sign in on devices.

   The choices take effect when the default policies are published, right after **Key setup**.

   ![Step 4, the device administrator and sign-in](images/first-run-4-device-admin.png)

5. **Sign-in security.** Whether administrators need two-step sign-in (`auth.require_second_factor`, on by default). Turn it off only on a test server.

   ![Step 5, two-step sign-in](images/first-run-5-sign-in.png)

6. **App feeds.** The public app repositories the server added as feeds at its first start (see below). Untick the ones you don't need: they are switched off, not deleted, and **Settings → App feeds** switches them on again. Give the outbound **proxy** here if the server reaches the internet only through one (`network.proxy_url` and **Bypass the proxy for**, `network.no_proxy`; fixed when `MDM_PROXY` / `MDM_NO_PROXY` are set). Nothing is downloaded until staging is connected (`MDM_STAGING=connected`); once it is, this step also says whether the server reaches the internet. If no feed answered, enter the proxy: the check runs again after the wizard has finished, and the server's log then has a line `internet check` with the result.

   ![Step 6, app feeds and the proxy](images/first-run-6-feeds.png)

7. **Device groups.** An empty group for each platform you tick (**Windows devices**, **Linux devices**, **Android devices**), ready for enrollment. Rename them or add more on the **Groups** page.

   ![Step 7, the first device groups](images/first-run-7-groups.png)

8. **Windows updates.** Where Windows PCs get updates: **Leave Windows Update as it is** (the default), **Use MyDM's WSUS function** (PCs get only updates you approve in MyDM; needs `MDM_PUBLIC_URL`) or **Use your own WSUS server**, with its address. Below that, whether MyDM downloads Microsoft's update catalog every week and whether it looks up driver updates; both are on, and both are greyed out with your own WSUS server, which handles them itself. The choice reaches devices once the signing keys below are active. Change it later under **Settings → Windows and driver updates** ([guide](WEB-ADMIN.md#where-pcs-get-windows-updates)).

   ![Step 8, Windows updates](images/first-run-8-windows-updates.png)

9. **Review.** What will be saved. Nothing is written before you press **Set up this server**; then everything is saved at once and recorded in the audit log as `system:setup-wizard`.

   ![Step 9, the review](images/first-run-9-review.png)


The last page lists the groups it made: after signing in, the **Enrollment** page makes the install command and QR code for each. Then **Sign in** with the new account.

![The wizard's last page](images/first-run-10-done.png)
 With two-step sign-in on, the first sign-in asks you to set up an authenticator app or a security key and shows your recovery codes once: keep them somewhere safe. After that, set up the signing keys and certificates below, then enroll devices.

If the page says the code is wrong after a restart, copy the newest code from the log. If someone set the server up another way meanwhile (for example with the bootstrap token), the wizard closes and the sign-in page appears. The wizard never appears again once it has finished, and never on a server that existed before it (see [UPGRADING.md](UPGRADING.md)).

## What a new installation sets up by itself

Only on a **new** installation (no console account, device, group or policy yet), and each step only once (recorded in the database, so an upgrade or restart never repeats a step and nothing you deleted comes back):

- **App feeds**: every public feed preset (Chocolatey, winget, Debian, Ubuntu, Rocky, Alma, EPEL, Fedora, Alpine, FreeBSD, F-Droid and the vendors' repositories) is added as a feed. Staging reads them once it is connected (`MDM_STAGING=connected`). `MDM_DEFAULT_FEEDS=none` adds none. Details: README [First start](../README.md#first-start).

## What you set up yourself

### Key setup

A real server never makes or holds its offline keys: the trust root, which signs the key manifest, and the root CA, which signs the certificate authorities. After the wizard, the first page an Owner sees is **Settings → Keys and secrets → Key setup**, which makes them **in your browser** ([design](design/key-setup-and-upgrade-wizards.md)):

![Key setup on the Settings page, before the keys are made](images/console-key-setup.png)

1. Choose the organization name for the root CA and the certificate authorities (device identity and server TLS always; edge, staging and network only if you need them), and whether you want a release key of your own. To keep a root CA your organization already has, open **Use a root CA you already have** and pick its P12 file, or a PEM file with the certificate and its private key: an ECDSA one (P-256 or P-384) for agents, an RSA one (4096 bits or more) for clients that take only RSA. The page makes the one you don't bring. The key goes into the recovery kit and is never sent.
2. Type a **kit passphrase** twice (at least 16 characters; it never leaves the browser) and select **Make the keys and download the kit**. The browser makes the keys and downloads the **recovery kit**, `mydm-recovery-kit-<organization>-<date>.age`: an encrypted file holding the private keys.
3. **Check the kit**: pick the downloaded file and type the passphrase again. Only when it opens to the same keys does the page register anything: the public trust root, the policy, command and vault keys the server makes, the key manifest signed in the browser, the two root CA certificates (ECDSA P-384, and RSA 4096 for clients that take only RSA), and each certificate authority's certificate, signed in the browser from the server's request (the server TLS one twice, once per root).
4. The page reloads itself so no private key stays in the tab, and shows the root CA hash devices pin. The device API and MQTT start their TLS listeners within 15 seconds; no restart is needed.

Keep the kit offline (a USB stick, a password manager), away from the server. You need it to rotate the trust root, to [replace the root CA](WEB-ADMIN.md#certificate-authorities) or sign a new certificate authority in the browser, and to recover. Replacing the root CA gives you a new kit, which takes the place of this one. `age -d` opens it on any machine, and `mydmctl keytool kit-open --in <kit> --out <folder>` turns it into the files the other `keytool` commands use (the passphrase comes from standard input or `MYDMCTL_KIT_PASSPHRASE`, never the command line). `mydmctl keytool kit-make` makes a kit from such files ([guide](WEB-ADMIN.md#certificate-authorities)).

If the tab closes in the middle, open Key setup again: it asks for the kit and carries on with what is missing. A kit from another server is refused.

The same keys can still be made on an offline machine with `mydmctl keytool` ([ADMIN-CLI.md](ADMIN-CLI.md#offline-keys-mydmctl-keytool)), and the page then shows Key setup as done:

![The Signing keys page](images/console-keys.png)

1. The **trust root** (`keytool root-new`), then on the console's **Signing keys** page create the policy, command and vault keys, **Download draft manifest**, sign it offline (`keytool manifest-sign`) and **Upload signed manifest**, then activate the keys ([WEB-ADMIN.md, Keys](WEB-ADMIN.md#keys)).
2. The **root CA** (`keytool ca-root-new`; add `--key-type rsa-4096` for a second, RSA root for the server TLS chain), registered with `mydmctl pki add-root` or on **Settings → Certificate authorities**; then the intermediates: create each there (or `mydmctl pki new-intermediate`), sign its certificate request offline (`keytool ca-sign-intermediate`) and upload the certificate.
3. A **release key** (`keytool release-key-new`), registered as an offline key, to sign agent releases ([UPDATES.md](UPDATES.md)).

Until the policy key is active, policies stay unpublished and no command can be signed. `server/deploy/lab-setup.sh` runs all of this against a lab server in one go (it keeps the offline halves in `.lab/`, which is fine for a lab only).

### The rest

- **Device address**: `MDM_PUBLIC_URL` for the one-liners and QR codes (they pin the registered root CA; `MDM_CA_SHA256` overrides it); `MDM_TLS_NAMES` for the device API's certificate.
- **Agent packages**: the publisher's agent index under **Settings → Agent packages**, or the `-agents` image ([UPDATES.md](UPDATES.md)).
- **Groups and enrollment tokens** on **Groups** and **Enrollment** ([WEB-ADMIN.md](WEB-ADMIN.md#enrollment)).
- **More administrators**: the wizard made the first one or two; add others or single sign-on under **Settings → Console accounts** ([WEB-ADMIN.md](WEB-ADMIN.md#signing-in)). An admin token in the environment (`MDM_ADMIN_TOKENS`) is optional. Make the [emergency account](WEB-ADMIN.md#the-emergency-account-owner) as the way back in, and use API tokens for automation.

## Demo mode

`MDM_DEMO=1` on a new installation sets up a complete demo server by itself, asking nothing, in two stages: stage 1 does what any new server needs, with the wizard's suggested answers; stage 2 adds the demo's own content. The full list is in the README's [Trying it out: demo mode](../README.md#trying-it-out-demo-mode).

```sh
MDM_DEMO=1 MDM_STAGING=connected docker compose --env-file mdm.env up -d   # then sign in at http://<host>:8080 as demo / demo
```

The sample apps, agent packages and boot images need `MDM_STAGING=connected`: without it nothing is downloaded and those steps keep waiting. Set it later and start the containers again, and they carry on.

### Stage 1: what any new server needs

| Step | What it does |
| --- | --- |
| Signing keys | The supervisor makes the trust root, key manifest v1, the policy, command and vault keys, a release key for agent updates, the root CA and its intermediates with `mydmctl keytool`, keeping the offline halves in `demo-offline-keys/` on the data volume (never in the API service), then restarts the services with the CA pin. The log and the **About** page warn that the server runs on demo keys |
| Internet check | Staging checks it can reach the internet, directly or through `MDM_PROXY`, then reads every feed preset |
| Administrator | `demo` / `demo`, an Owner; two-step sign-in and the second administrator are off |
| Device addresses and agents | `https://localhost:8443` by default (`MDM_DEMO_TLS_NAMES` for other names), staging connected, the publisher's agent index, and an enrollment command per demo group in `demo-offline-keys/enrollment-*.txt` |

### Stage 2: the demo add-ons

Device users, groups per platform, three [waiting devices](WEB-ADMIN.md#waiting-devices) for an emulator and two VMs, sample apps from the real feeds, kiosk groups, the Windows clean-up and service hardening templates, a theme, the **Workstation security** and **Phone security** policies with compliance baselines, a script library, web apps, the branch site **Branch office**, app control lists, Linux boot images for network installs (about 13 GB; `MDM_DEMO_BOOT_IMAGES` adds or, with `none`, skips them) network boot install profiles, and three sample devices that show where apps came from (names starting with **SAMPLE**, with Notepad++, WinMerge and 7-Zip on Windows, added once these are in the App Store; they never sync). To try anything else on a device, enroll a test VM or emulator with the enrollment commands.

### Apps with their real icons right away

The sample apps show their own icons once staging has downloaded their packages, which can take a while. For seven real apps with their icons within a minute or two (7-Zip, Notepad++, VLC, Firefox, CMake, Flameshot, AntennaPod), run this from a checkout of the repository, with a token of `MDM_ADMIN_TOKENS` in a file:

```sh
python server/deploy/lab_real_apps.py --api http://127.0.0.1:8080/api/v1 --token-file admin.txt
```

It offers them to a group of its own, **Real apps (lab)**. Nothing in demo mode resets its data; after you start over with an empty database, run the command again: it takes the packages from its cache, also without internet (`--offline`). More in [LAB-SETUP.md](LAB-SETUP.md#pictures-for-the-guides).

### Following and resuming the setup

Each step shows on the status page while it runs. Signed in, `GET /api/v1/setup` (`mydmctl api GET setup`) lists every step with what it did or why it waits: a step that needs something not there yet (signing keys, staging's first download, a boot image) waits and is tried again every minute. If the container restarts, setup resumes at the first unfinished step.

### Leaving demo mode

A demo server is for a test machine only: never expose it or enroll real devices. Its keys and root CA can't become real ones, so for real use start a new installation without `MDM_DEMO`. On an existing installation the variable adds nothing.

![The About page on a demo server](images/console-about.png)
