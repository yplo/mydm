// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The steps of key setup in the browser (docs/design/key-setup-and-upgrade-wizards.md, "The steps"):
// what to make, the order of the calls that register it, and what is left after an interruption.
// No DOM and no WebAssembly here: the page hands in the ceremony module and the API, so the order
// and the checks are tested on their own (keySetupSteps.test.ts). Private halves stay in the objects
// the page holds; only public halves go to `api`.

/** What GET /api/v1/key-setup answers (mdm-api key_setup.rs). */
export interface KeyState {
  role: string;
  status: "active" | "next" | "missing" | string;
  kid: string | null;
  algorithm: string | null;
}
export interface CaState {
  role: string;
  status: "active" | "pending" | "missing" | string;
  id: string | null;
  required: boolean;
}
export interface KeySetupState {
  complete: boolean;
  trust_roots: KeyState[];
  keys: KeyState[];
  manifest_version: number | null;
  root_ca: string | null;
  authorities: CaState[];
  /** The RSA 4096 root CA's SHA-256, when one is registered (servers from 16 Dec 2026 on). */
  rsa_root_ca?: string | null;
  /** The RSA intermediates (server_tls), for clients that only take RSA. */
  rsa_authorities?: CaState[];
  pin: { sha256: string | null; source: "environment" | "database" | "none" | string; database: string | null; mismatch: boolean };
  kek: boolean;
}

/** A key file as `mydmctl keytool root-new` writes it. */
export interface KeyFile {
  kid: string;
  alg: string;
  public_key: string;
  seed: string;
}
/** A root CA file as `mydmctl keytool ca-root-new` writes it. */
export interface RootCaFile {
  certificate_pem: string;
  sha256: string;
  key: string;
  /** A next root only: its name and key signed by the root before it. */
  cross_certificate_pem?: string;
}
export interface Kit {
  format: string;
  made_at: string;
  server: { console_url?: string; tenant_id?: string; organization?: string };
  trust_roots: KeyFile[];
  root_ca?: RootCaFile | null;
  /** The RSA 4096 root CA beside the ECDSA P-384 one (kits made from 16 Dec 2026 on). */
  root_ca_rsa?: RootCaFile | null;
  /** Root CAs made later to replace one of the two above, in the order they were made. */
  next_root_cas?: RootCaFile[];
  release_keys?: KeyFile[];
  fingerprints: { trust_root: string; root_ca_sha256: string; root_ca_rsa_sha256?: string };
}

/** The WebAssembly module (server/crates/mdm-ceremony/src/wasm.rs): JSON strings in and out. */
export interface Ceremony {
  newTrustRoot(version: number, alg: string): string;
  newReleaseKey(version: number): string;
  /** `organization` and `country` (two letters) go in the root's O and C; MyDM and none if left out.
   * `keyType`: `ecdsa-p384` (the default) or `rsa-4096`. */
  newRootCa(name: string, years: bigint, organization?: string, country?: string, keyType?: string): string;
  /** The next root from the root CA file in use, with `cross_certificate_pem`. */
  nextRootCa(oldRootCa: string, years: bigint): string;
  /** The kit with a next root added and everything else kept. */
  kitWithRoot(kit: string, rootCa: string, madeAt: string): string;
  /** Certificates in a PEM, CER, DER or P12 file (caFiles.ts `CertInfo[]`), never a key. */
  readCertificates(file: Uint8Array, password?: string): string;
  /** A root CA with its key from a P12 or PEM file: `{root_ca, family}`. */
  readRootCa(file: Uint8Array, password?: string): string;
  /** A root's private key as PEM, and root and key as a P12 file. */
  rootKeyPem(rootCa: string): string;
  rootP12(rootCa: string, password: string): Uint8Array;
  signManifest(draft: string, roots: string): string;
  signIntermediate(rootCa: string, csrPem: string, years: bigint): string;
  makeKit(madeAt: string, server: string, roots: string, rootCa: string, release: string, rootCaRsa?: string | null): string;
  sealKit(kit: string, passphrase: string): Uint8Array;
  openKit(file: Uint8Array, passphrase: string): string;
  passphraseOk(p: string): boolean;
}

export interface Api {
  get<T>(path: string): Promise<T>;
  post<T>(path: string, body?: unknown): Promise<T>;
}

export const ONLINE_ROLES = ["policy", "command", "vault"];
export const ROOT_CA_YEARS = 20n;
export const INTERMEDIATE_YEARS = 5n;

export interface Choices {
  organization: string;
  /** Two-letter country for the root CA's C (the Region setting); empty: none. */
  region?: string;
  /** Intermediates to make: device_identity and server_tls by default, edge and staging on request. */
  intermediates: string[];
  /** An ML-DSA-65 trust root beside the Ed25519 one (contract §29). */
  pqRoot: boolean;
  /** A release key, for signing agent releases yourself. */
  releaseKey: boolean;
  /** Root CAs the admin already has, used instead of new ones. */
  own?: { ecdsa?: RootCaFile; rsa?: RootCaFile };
}

export function defaultChoices(state: KeySetupState, organization: string): Choices {
  return {
    organization,
    intermediates: state.authorities.filter((a) => a.required).map((a) => a.role),
    pqRoot: false,
    releaseKey: false,
  };
}

const active = (s: KeySetupState) => s.trust_roots[0]?.status === "active";

/** Where an existing server stands: `fresh` (nothing offline registered: make new keys),
 * `needs-kit` (a trust root or root CA is registered but something is missing: only the kit that
 * holds them can go on), or `done`. */
export function stage(s: KeySetupState): "fresh" | "needs-kit" | "done" {
  if (s.complete) return "done";
  if (active(s) || s.root_ca) return "needs-kit";
  return "fresh";
}

/** The keys a new kit holds, made in this tab. */
export function makeKeys(c: Ceremony, ch: Choices, madeAt: string, server: Kit["server"]): Kit {
  const roots: KeyFile[] = [JSON.parse(c.newTrustRoot(1, "ed25519"))];
  if (ch.pqRoot) roots.push(JSON.parse(c.newTrustRoot(1, "ml-dsa-65")));
  const org = ch.organization.trim();
  const country = ch.region?.trim() || undefined;
  // Two roots: ECDSA P-384 for agents and modern clients, RSA 4096 for clients that only take RSA.
  const ca: RootCaFile = ch.own?.ecdsa ?? JSON.parse(c.newRootCa(`${org || "MyDM"} Root CA`, ROOT_CA_YEARS, org || undefined, country, "ecdsa-p384"));
  const rsa: RootCaFile = ch.own?.rsa ?? JSON.parse(c.newRootCa(`${org || "MyDM"} Root CA (RSA)`, ROOT_CA_YEARS, org || undefined, country, "rsa-4096"));
  const release: KeyFile[] = ch.releaseKey ? [JSON.parse(c.newReleaseKey(1))] : [];
  return JSON.parse(c.makeKit(madeAt, JSON.stringify(server), JSON.stringify(roots), JSON.stringify(ca), JSON.stringify(release), JSON.stringify(rsa)));
}

/** Which server a kit says it was made for: the organization and address, as far as it names them. */
export function kitOrigin(k: Kit): { name: string; date: string } {
  const { organization, console_url } = k.server ?? {};
  return { name: organization && console_url ? `${organization} (${console_url})` : organization || console_url || "", date: k.made_at };
}

/** Every root CA in a kit, the first ones first. */
export function rootsIn(k: Kit): RootCaFile[] {
  return [k.root_ca, k.root_ca_rsa, ...(k.next_root_cas ?? [])].filter((r): r is RootCaFile => !!r);
}

/** The kit's root CA that the server has registered: the kit's first one of that key family or one
 * made later. Before the server has one, the first. */
function registered(k: Kit, sha256: string | null | undefined, first: RootCaFile | null | undefined): RootCaFile | null {
  if (!sha256) return first ?? null;
  return [first, ...(k.next_root_cas ?? [])].find((r) => r?.sha256.toLowerCase() === sha256.toLowerCase()) ?? null;
}

/** Whether two kits hold the same keys: the downloaded file must open to what the tab made. */
export function sameKeys(a: Kit, b: Kit): boolean {
  const ids = (k: Kit) => JSON.stringify([rootsIn(k).map((r) => [r.sha256, r.key]), k.trust_roots.map((r) => [r.kid, r.seed]), (k.release_keys ?? []).map((r) => [r.kid, r.seed])]);
  return ids(a) === ids(b);
}

/** Whether a kit belongs to this server: its trust root and root CA are the ones registered (where
 * registered), so a kit from another server is refused before anything is signed with it. */
export function kitFits(k: Kit, s: KeySetupState): string | null {
  const root = s.trust_roots[0];
  if (root?.status === "active" && root.kid && !k.trust_roots.some((r) => r.kid === root.kid)) return "trust-root";
  if (s.root_ca && !registered(k, s.root_ca, k.root_ca)) return "root-ca";
  if (s.rsa_root_ca && !registered(k, s.rsa_root_ca, k.root_ca_rsa)) return "root-ca";
  return null;
}

export type StepId = "trust-root" | "online-keys" | "release-key" | "manifest" | "root-ca" | "root-ca-rsa" | `ca:${string}`;

/** One registration step and what it says while it runs. */
export interface Step {
  id: StepId;
  run: () => Promise<void>;
}

/** The registration steps still to do, in order (step 3 of the design). A step whose result is
 * already on the server is left out, so running it again after an interruption continues. */
export function steps(api: Api, c: Ceremony, kit: Kit, ch: Choices, s: KeySetupState): Step[] {
  const out: Step[] = [];
  const roots = kit.trust_roots;
  if (s.trust_roots[0]?.status !== "active") {
    out.push({
      id: "trust-root",
      run: async () => {
        for (const r of roots) await api.post("/key-manifests/trust-roots", { kid: r.kid, algorithm: r.alg, public_key: r.public_key });
      },
    });
  }
  const missing = s.keys.filter((k) => ONLINE_ROLES.includes(k.role) && k.status === "missing");
  if (missing.length || (ch.pqRoot && s.trust_roots.length < 2)) {
    out.push({
      id: "online-keys",
      run: async () => {
        for (const k of missing) await api.post("/keys", { role: k.role });
        // With an ML-DSA root every role gets its ML-DSA key too, so the manifest can require both.
        if (ch.pqRoot) for (const role of ONLINE_ROLES) await api.post("/keys", { role, algorithm: "ml-dsa-65" });
      },
    });
  }
  const release = kit.release_keys ?? [];
  if (release.length) {
    out.push({
      id: "release-key",
      run: async () => {
        for (const r of release) await api.post("/key-manifests/offline-keys", { role: "release", kid: r.kid, algorithm: r.alg, public_key: r.public_key });
      },
    });
  }
  const keysToActivate = missing.length || release.length || ch.pqRoot || s.keys.some((k) => k.status === "next") || s.manifest_version == null;
  if (keysToActivate) {
    out.push({
      id: "manifest",
      run: async () => {
        const draft = await api.get<unknown>("/key-manifests/draft");
        const envelope = JSON.parse(c.signManifest(JSON.stringify(draft), JSON.stringify(roots)));
        await api.post("/key-manifests", { envelope });
        const now = await api.get<{ kid: string; status: string }[]>("/keys");
        for (const k of now.filter((k) => k.status === "next")) await api.post(`/keys/${k.kid}/activate`, {});
      },
    });
  }
  const ca = registered(kit, s.root_ca, kit.root_ca);
  if (ca && !s.root_ca) out.push({ id: "root-ca", run: async () => void (await api.post("/pki/roots", { certificate_pem: ca.certificate_pem })) });
  for (const role of ch.intermediates) {
    const have = s.authorities.find((a) => a.role === role);
    if (have?.status === "active" || !ca) continue;
    out.push({ id: `ca:${role}`, run: () => intermediate(api, c, ca, role, "ecdsa-p384", have) });
  }
  // The RSA chain, when the kit has an RSA root (kits from before 16 Dec 2026 have none: the
  // upgrade check offers to add it later).
  const rsa = registered(kit, s.rsa_root_ca, kit.root_ca_rsa);
  if (rsa && !s.rsa_root_ca) out.push({ id: "root-ca-rsa", run: async () => void (await api.post("/pki/roots", { certificate_pem: rsa.certificate_pem })) });
  if (rsa) {
    for (const a of s.rsa_authorities ?? []) {
      if (a.status === "active") continue;
      out.push({ id: `ca:${a.role}:rsa`, run: () => intermediate(api, c, rsa, a.role, "rsa-4096", a) });
    }
  }
  return out;
}

/** Makes (or picks up a pending) intermediate of `role` and signs it with `root`. */
async function intermediate(api: Api, c: Ceremony, root: RootCaFile, role: string, keyType: string, have?: CaState): Promise<void> {
  // A request left pending by an interrupted run is signed rather than made again.
  let id = have?.status === "pending" ? have.id : null;
  let csr: string | null = null;
  if (id) {
    const pki = await api.get<{ authorities?: { id: string; csr_pem?: string | null }[] }>("/pki");
    csr = pki.authorities?.find((a) => a.id === id)?.csr_pem ?? null;
  }
  if (!id || !csr) {
    const made = await api.post<{ id: string; csr_pem: string }>("/pki/intermediates", { role, key_type: keyType });
    id = made.id;
    csr = made.csr_pem;
  }
  const cert = c.signIntermediate(JSON.stringify(root), csr, INTERMEDIATE_YEARS);
  await api.post(`/pki/intermediates/${id}/certificate`, { certificate_pem: cert });
}

/** The kit's file name: `mydm-recovery-kit-<organization>-<date>.age`, with `-root-<n>` before the
 * ending for a kit that a next root was added to, so it is never mistaken for the one before. */
export function kitFileName(organization: string, date: Date, root = 1): string {
  const org =
    organization
      .toLowerCase()
      .normalize("NFKD")
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40) || "mydm";
  return `mydm-recovery-kit-${org}-${date.toISOString().slice(0, 10)}${root > 1 ? `-root-${root}` : ""}.age`;
}
