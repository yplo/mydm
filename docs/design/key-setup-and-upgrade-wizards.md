# Key setup and upgrade wizards

Build spec for two console flows the owner asked for on 13 Dec 2026: the first-run setup makes the signing keys and certificates itself ("Why the keys and certificates are not setup during first run"), and an upgrade wizard shows what needs attention after a server upgrade, with the path between the versions ("Also add upgrade wizard if settings needs to be updated … can show update path between versions if necessary"). It is step 3 of the build order in [First-run setup, recovery and system status](first-run-setup-recovery-and-system-status-in-the-web-admin.md#build-order-suggested), narrowed to what a working server needs, plus the attention part of its "Choice 4". **Status: approved by the owner (13 Dec 2026), with the five decisions below as proposed; being built on `feature/setup-wizards`. Security path** (keys, certificates, setup): the owner reviews the code before merge.

<!-- toc:begin -->
**Contents**

- [What is wrong today](#what-is-wrong-today)
- [Part 1: signing keys and certificates in the browser](#part-1-signing-keys-and-certificates-in-the-browser)
  - [Where it runs](#where-it-runs)
  - [The steps](#the-steps)
  - [The recovery kit](#the-recovery-kit)
  - [The code in the browser](#the-code-in-the-browser)
  - [Server changes](#server-changes)
  - [Interruptions and running it again](#interruptions-and-running-it-again)
  - [What the server never sees](#what-the-server-never-sees)
- [Part 2: the upgrade wizard](#part-2-the-upgrade-wizard)
  - [When it opens](#when-it-opens)
  - [What it shows](#what-it-shows)
  - [Upgrade checks](#upgrade-checks)
  - [Fix it sections](#fix-it-sections)
  - [The path between versions](#the-path-between-versions)
- [Shared pieces](#shared-pieces)
- [Older agents and existing servers](#older-agents-and-existing-servers)
- [Tests](#tests)
- [Decisions (approved by the owner, 13 Dec 2026)](#decisions-approved-by-the-owner-13-dec-2026)
<!-- toc:end -->

## What is wrong today

- The first-run wizard (`mdm-api/src/wizard.rs`, `console/src/wizard.tsx`) creates accounts, organization, feeds and groups, then stops. Without a trust root, policy key and CAs, no policy publishes, no command signs and the device API's TLS listener can't start. [FIRST-RUN.md](../FIRST-RUN.md#key-setup) sends the admin to `mydmctl keytool` and raw API calls; on the NAS this took a script of its own (`setup-keys.py`, outside the repository).
- `MDM_CA_SHA256` is an environment variable the admin must copy into `.env` and restart for, although the server already holds the root certificate it is the hash of.
- `mdm-device` exits at start when `MDM_DEVICE_TLS_LISTEN` is set and there is no server TLS CA yet, and the supervisor restarts it in a loop; `mdm-broker` already waits.
- After an upgrade nothing tells the admin which "By hand" steps of [UPGRADING.md](../UPGRADING.md) apply to this server.

## Part 1: signing keys and certificates in the browser

### Where it runs

On the console page **Settings → Signing keys → Set up** (route `#/settings/key-setup`), for **Owners only**, signed in. The first-run wizard's last page says "Next: set up signing keys" and the first sign-in of an Owner on a server without an active trust root opens it (with **Later**, which leaves a banner on every page for Owners until it is done).

It does not run inside the public, setup-code part of the wizard. That part has no session, no second factor and no audit actor; the key steps would need new public routes that register a trust root. After sign-in the existing, permission-checked, audited key and PKI endpoints do the job (`key.manage`, Owner only; the same calls `setup-keys.py` and `lab-setup.sh` make), so the only new route surface is small (see [Server changes](#server-changes)). With two-step sign-in on, the Owner has a second factor by then. Demo mode is unchanged (the supervisor's `demo.rs` ceremony).

### The steps

Each step says in plain words what it makes and why, and nothing is sent before step 3.

1. **Choose what to make.** Always: trust root (Ed25519, `root-1`), root CA (P-256, name from `branding.organization`, 20 years). Ticked by default: device identity and server TLS intermediates. Optional: edge and staging intermediates (only if branch sites or remote staging are planned), a release key (for signing agent releases yourself; most sites use the publisher's) and the ML-DSA-65 trust root beside the Ed25519 one (contract §29; ticked when every role gets an ML-DSA key).
2. **Make and save the keys.** The browser makes the private keys in the tab's memory, asks for a **kit passphrase** twice (at least 16 characters, strength shown, never sent), builds the [recovery kit](#the-recovery-kit) and offers it as a download (`mydm-recovery-kit-<organization>-<date>.age`). The page then asks the admin to **open the downloaded file** (file picker) and type the passphrase once more: the browser decrypts it and compares the keys. Only a kit that opens counts as saved. A printable sheet with the fingerprints (trust root `kid` and public key, root CA SHA-256) is offered too.
3. **Register.** In order, each shown with its progress, using the admin API with the Owner's session:
   1. `POST /key-manifests/trust-roots` with the public trust root (and ML-DSA root);
   2. `POST /keys` for each missing role among policy, command and vault (and their ML-DSA keys when chosen); the server makes these online keys under the KEK as today;
   3. `GET /key-manifests/draft`, signed in the browser with the trust root, `POST /key-manifests`, then `POST /keys/{kid}/activate` for each `next` key;
   4. `POST /pki/roots` with the root CA certificate;
   5. for each chosen intermediate, `POST /pki/intermediates` (the server makes the key under the KEK and returns a CSR), signed in the browser with the root CA (`ca-sign-intermediate`'s rules: CA basic constraint, path length 0, key usage, 5 years), then `POST /pki/intermediates/{id}/certificate`;
   6. a release key, when chosen, as an offline key (`/key-manifests/offline-keys`).
4. **Done.** The page shows the root CA hash devices pin, says the device API and MQTT push start within a minute (no restart, see below), and links to Enrollment. The private keys are dropped from memory (the page reloads itself so nothing stays in the tab).

### The recovery kit

One file, encrypted with **age** to the passphrase (scrypt, work factor 2^18, about a second in a browser), so it can also be opened with the plain `age -d` tool on any machine. Inside, one JSON document `recovery_kit@1`:

```json
{
  "format": "recovery_kit@1",
  "made_at": "2026-12-13T08:00:00Z",
  "server": {"console_url": "https://mdm.example", "tenant_id": "…"},
  "trust_roots": [ /* the exact JSON of `keytool root-new` (root-1.json), Ed25519 and ML-DSA */ ],
  "root_ca": { /* the exact JSON of `keytool ca-root-new` (root-ca.json), with sha256 */ },
  "release_keys": [ /* when made */ ],
  "fingerprints": {"trust_root": "…", "root_ca_sha256": "…"}
}
```

The key objects are byte-for-byte what `mydmctl keytool` writes today, so `mydmctl keytool kit-open --in kit.age --out folder/` (new, small) gives back `root-1.json` and `root-ca.json` for every later ceremony done by hand, and the later browser ceremonies (rotation, new intermediate, release signing; not in this spec) open the same kit. `format` is versioned like every interface: readers ignore unknown fields. The reverse, `mydmctl keytool kit-make --key <file>… --out kit.age` (27 Dec 2026), makes a kit from the files `keytool` wrote, for servers whose offline keys were made on the command line: it checks that each private half belongs to its public one, puts the first root CA of each key family in `root_ca` or `root_ca_rsa` and later ones in `next_root_cas`, and opens the sealed kit once before writing it. `--server-root` compares it with the root CA the server uses and refuses to write a kit that can't sign there. Lab: `console/scripts/kit-make-test.mjs`. The backup key of the full design is left out until backups get their console page; adding it is an additive field.

### The code in the browser

A new crate `server/crates/mdm-ceremony` built for `wasm32-unknown-unknown` with `wasm-bindgen`, holding only what the browser needs and reusing the existing code, not a second implementation:

- trust root, manifest signing and the release key through the functions `mdm-keytool` uses (`mdm_core::envelope`, `ed25519-dalek`, `mdm_core::pq` for ML-DSA), moved into a library both build;
- the root CA and intermediate signing through `mdm-pki` with a pure-Rust P-256 signer (`p256`, already in the workspace) behind rcgen's remote key interface, so no C code (`ring`) is compiled to WebAssembly;
- the kit through `age` (passphrase recipient), as `mdm-backup` already uses it;
- randomness from the browser's `crypto.getRandomValues` (`getrandom` with its `js` backend), never `Math.random`.

The console loads the module only on this page, from the server itself, with Subresource Integrity; the page's Content-Security-Policy allows `wasm-unsafe-eval` and nothing from other origins. The module's SHA-256 is shown on the page and printed in the release notes. Tests run the same functions natively (`cargo test -p mdm-ceremony`) and check their output with the server's verifiers (`TrustStore`, `mdm-pki`), so the browser and `keytool` can't drift. CI builds the module in the console job (`wasm-pack`, pinned), and the image carries it in `console/dist`.

### Server changes

Small, all behind sign-in:

- **Root CA hash without an environment variable.** `MDM_CA_SHA256` stays and wins when set (locked, shown read-only on Settings as today). When unset, `mdm-api` and `mdm-device` use the SHA-256 of the tenant's active root CA certificate from the database (`mdm_db::pki`, cached, refreshed on `NOTIFY mdm_pki`). Where both exist and differ, the console's Settings page and the status page warn (the variable is then most likely stale). The one-liners, QR codes and netboot scripts read it through one function, `pki::ca_pin(&st)`.
- **Device TLS waits instead of exiting.** `mdm-device` with `MDM_DEVICE_TLS_LISTEN` and `MDM_TLS_NAMES` but no server TLS CA starts its plain listener and retries the TLS one every 60 seconds and on `NOTIFY mdm_pki` (as `mdm-broker` already does), so step 4 needs no restart. `POST /pki/intermediates/{id}/certificate` sends that notification in its transaction.
- **`GET /api/v1/key-setup`** (`key.view`): what exists and what is missing (trust root, roles with an active key, manifest version, root CA, each intermediate role with its status, the pin and where it comes from). The page decides from it which steps are left, and the upgrade wizard's key check uses it. No secret in it.
- **Audit:** the existing endpoints audit each call; the page adds nothing it could fake. One extra event `keys.setup_finished` with the fingerprints, written by the last call of step 3.

### Interruptions and running it again

The page reads `GET /key-setup` first and does only what is missing, like `setup-keys.py`:

- Nothing registered yet and the tab closed: start again; the earlier kit is useless and the page says so (it was never sent).
- Trust root or root CA registered, rest missing: the page asks for **the kit** (file and passphrase) and continues from there. Without the kit there is no way on from the browser; the page says what can be done (a server with no device and no published policy may replace an unused trust root or root CA: a new endpoint `DELETE /api/v1/key-setup` for the Owner with step-up, refused once any device enrolled or anything was signed with them; this is the only destructive part of this spec).
- All done: the page shows the result and the fingerprints, and a link to download nothing new.

### What the server never sees

The trust root's and root CA's private keys, the release key, the passphrase and the kit. The browser sends only public keys, the signed manifest and signed certificates. The page never posts the kit anywhere, never stores it in `localStorage`, IndexedDB or the console's state, and never logs it to the console. A test drives the page in a headless browser and checks every request body against the private keys.

## Part 2: the upgrade wizard

### When it opens

After an Owner or Admin (`setting.edit`) signs in, when either holds:

- the running version (`mdm_http::SERVER_VERSION`) differs from the last version an admin **acknowledged** on this server, or
- an upgrade check says **needs attention**.

It never blocks: **Later** closes it for this session and leaves the banner "Upgrade: 2 items need attention" for admins; **Done** acknowledges the version (audited `upgrade.acknowledged`). Checks that still need attention stay listed under **Settings → MyDM updates → After the upgrade** until they pass. Installs that skipped the first-run wizard see it too: on the first start of this release the acknowledged version is unset, so the wizard shows this release's items once.

Server: migration adds the table `server_versions` (tenant, version, first started at; insert-only, one row when a version starts for the first time) and the setting `upgrade.acknowledged_version` (`Edit::Admin`). Routes: `GET /api/v1/upgrade` (`setting.view`; versions, path, checks) and `POST /api/v1/upgrade/acknowledge` (`setting.edit`). Both need sign-in, so the version stays hidden from visitors (owner, 7 Dec 2026).

### What it shows

1. **From → to:** the version this server ran before (the previous row of `server_versions`) and the one it runs now, with dates.
2. **Needs your attention:** the checks that fail, each with what to do, a button to the console page that does it (or the variable to set), and the UPGRADING.md item it comes from.
3. **What changed on the way:** the release sections between the two versions (see below), collapsed per release, items with "By hand" opened.

### Upgrade checks

Checks are code, not text parsing, in `mdm-api/src/upgrade_checks.rs`: a list of entries `{id, since, title, link, check}` where `check` reads this server's state and answers `ok`, `needs_attention { what }` or `not_applicable`. A check is shown only when its `since` release is on the path (or is still failing from an earlier one). The first entries:

| Check | Needs attention when |
| --- | --- |
| `signing_keys` | No active trust root, policy, command or vault key, or no device identity or server TLS CA (from `/key-setup`); opens Part 1 |
| `ca_pin` | The device address is set but no root CA hash is known, or `MDM_CA_SHA256` differs from the database's root |
| `kek` | `MDM_KEK` unset (signing, commands and offline codes are off), or without a key that stored secrets still need |
| `staging_intermediate` | A staging machine is paired but there is no active `staging` intermediate |
| `break_glass` | No emergency Owner account exists (UPGRADING.md, emergency Owner) |
| `settings_locked_stale` | An environment variable locks a setting to a value the setting's validation now refuses |

A release that adds a "By hand" step a server can be checked for adds a check here in the same change (an addition to AGENTS.md rule 7: "say what an admin must do, and if the server can tell whether it was done, add an upgrade check"). A step no code can check is still shown in the path below, never as a failing check.

### Fix it sections

Owner, 25 Dec 2026: the link beside a check leads to a section with a Fix it button and a description. Each check's `link` is `#/settings/<part>/<check id>`, and `console/src/fixSections.tsx` shows the section at the top of that Settings part while the check needs attention (at its own address also once it passes, as "This is fixed"). It says what is wrong and what the button changes; a role without the permission is told to ask an Owner. The answer's new optional field `fix` holds what the section works from.

| Check | Settings part | Fix it |
| --- | --- | --- |
| `kek` | Key setup | By hand: the variable to set |
| `signing_keys`, `ca_pin` (no root yet) | Key setup | Goes to the key setup form |
| `ca_pin` (mismatch) | Key setup | By hand: the value to set, or remove the variable |
| `staging_intermediate`, `ca_names` | Certificate authorities | Makes the requests for the intermediates, then signs them with the recovery kit |
| `ca_key_types` | Certificate authorities | The same for P-256 intermediates; makes the next root from the kit; the RSA root by hand |
| `break_glass` | Console accounts | Opens the form for the emergency account |
| `legacy_edge` | Sites | Goes to the form for a new site |
| `windows_agent_signed` | Enrollment and devices | Turns on **Allow an unsigned Windows agent**, after naming the safer way |
| `company_admin` | its own page | **Review and publish** there |
| `settings_locked_stale` | Server environment | By hand: the variables to correct |

A new check gets its text in `fixSections.tsx`; `fixSections.test.tsx` reads `CHECKS` from `upgrade.rs` and fails without it.

### The path between versions

The text comes from `docs/UPGRADING.md`, embedded in `mdm-api` at build time (`include_str!`), so it matches the running code:

- Each released section's heading becomes the release version (`## 26.12.14`); the release workflow renames "Next release (not released yet)" to the tag's version before it tags (a step in `release.yml`, checked by CI: a release tag whose UPGRADING.md has no section of its name fails). Images built from `main` show "Next release" as "Changes since the last release".
- `mdm-api` splits the file into sections and items (top-level `- ` bullets with their sub-bullets) once at start and serves only the sections strictly after the previous version, up to the running one. Versions compare with `mdm_core::release::parse_version`.
- The console renders the items with its existing Markdown subset (bold, code, links; relative links to docs point at the GitHub copy of that version's file). No HTML from the file is rendered.
- A downgrade (previous version newer) shows only a warning that the server runs an older release than before, with the "Rolling back" lines of the sections in between.

## Shared pieces

- **Console:** the step layout, progress list and review page of `console/src/wizard.tsx` move into `console/src/wizardSteps.tsx`, used by the first-run wizard, the key setup page and the upgrade wizard. All words go through `t()` in every catalog.
- **Server:** `setup_steps` keeps recording one-time setup; key setup needs no step of its own, since `/key-setup` reads the real state. The first-run wizard's `apply` answer gains `next: "key_setup"` (additive).
- **CLI:** `mydmctl key-setup status` and `mydmctl upgrade status|acknowledge` over the same routes; `mydmctl keytool kit-open`.
- **Docs:** FIRST-RUN.md replaces "What you set up yourself → Signing keys and certificates" with the page and its screenshots; UPDATES.md gets "After an upgrade"; UPGRADING.md's next section lists the migration, the new setting and the pin fallback.

## Older agents and existing servers

- Devices and agents are not affected: they receive the same trust roots, manifests, certificates and pin as from `keytool`.
- An existing server with keys made by hand (the NAS) shows every key step as done; nothing is made twice. Its `MDM_CA_SHA256` keeps working; it can be removed from `.env` once the Settings page shows the database's value is the same.
- `lab-setup.sh`, `setup-keys.py` and `mydmctl keytool` keep working unchanged.
- Rolling back to the previous release: the table `server_versions` and the setting are ignored; with `MDM_CA_SHA256` unset the older release has no pin, so set it before rolling back (said in UPGRADING.md).

## Tests

- `mdm-ceremony`: native unit tests (keys, manifest signature verified by `TrustStore`, intermediate verified by `mdm-pki`, kit round trip and a kit opened with the `age` crate's own reader, wrong passphrase refused) and `wasm-bindgen-test` in headless Chromium.
- `mdm-device/tests/key_setup_flow.rs`: the page's call sequence against a new server, interruption after each step and resume, `DELETE /key-setup` refused after an enrollment, pin from the database, device TLS listener starting after the intermediate without a restart.
- `mdm-device/tests/upgrade_flow.rs`: versions recorded, path between two versions from a fixture UPGRADING.md, checks, acknowledge, permissions, nothing for callers without a session.
- Console: unit tests for the step logic; a headless-browser run of the whole page against a lab container (`console/scripts/key-setup-run.mjs`) that also checks no request body contains a private key; screenshots for FIRST-RUN.md.
- Lab: a new container from `main`, wizard, key setup, then a Linux VM enrolled with the one-liner the console shows; and an upgrade of the shared lab server showing the path.

## Decisions (approved by the owner, 13 Dec 2026)

1. **Keys after the first sign-in, not inside the public wizard** (proposed above), so every key call is an audited Owner action with a second factor. The alternative, keys in the wizard before the Owner exists, needs public routes that register roots.
2. **Recovery kit:** one age file with a passphrase, and the browser refusing to go on until the downloaded kit has been opened again (proposed). Or also offer the two plain JSON files as `keytool` writes them, for sites that keep them on an encrypted USB stick?
3. **Root CA hash from the database** when `MDM_CA_SHA256` is unset (proposed), so the admin never edits `.env` for it.
4. **Upgrade checks as code plus the UPGRADING.md text** (proposed), with release sections renamed to their version at release time.
5. **Who sees the upgrade wizard:** Owners and Admins (proposed), or Owners only?
