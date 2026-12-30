// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The next root in the browser: what is made from which kit, that only certificates are sent, and
// going on after an interruption.
import { describe, expect, it } from "vitest";
import type { Ca, PkiOverview } from "./certAuthorities";
import { type Api, type Ceremony, type Kit, type KeySetupState, kitFileName, kitFits, kitOrigin, type RootCaFile, sameKeys } from "./keySetupSteps";
import { followable, makeNextRoot, registerRoot, rootInKit, signWaiting, unregistered, waiting } from "./nextRootSteps";

const A = "aa".repeat(32);
const R = "cc".repeat(32);
const N = "bb".repeat(32);
const file = (sha256: string): RootCaFile => ({ certificate_pem: `CERT ${sha256.slice(0, 2)}`, sha256, key: `SECRET ${sha256.slice(0, 2)}` });
const kit: Kit = {
  format: "recovery_kit@1",
  made_at: "2026",
  server: { organization: "Example Co" },
  trust_roots: [{ kid: "trust_root-1-x", alg: "ed25519", public_key: "p", seed: "SECRET seed" }],
  root_ca: file(A),
  root_ca_rsa: file(R),
  fingerprints: { trust_root: "trust_root-1-x", root_ca_sha256: A },
};
const c = {
  nextRootCa: (old: string) => JSON.stringify({ ...file(N), cross_certificate_pem: `CROSS bb BY ${(JSON.parse(old) as RootCaFile).sha256.slice(0, 2)}` }),
  kitWithRoot: (k: string, r: string, madeAt: string) => {
    const old = JSON.parse(k) as Kit;
    return JSON.stringify({ ...old, made_at: madeAt, next_root_cas: [...(old.next_root_cas ?? []), JSON.parse(r)] });
  },
  signIntermediate: (root: string, csr: string) => `SIGNED(${csr} BY ${(JSON.parse(root) as RootCaFile).sha256.slice(0, 2)})`,
} as unknown as Ceremony;

const ca = (id: string, role: string, status: string, more: Partial<Ca> = {}): Ca => ({ id, role, status, created_at: "", key_family: "ecdsa", ...more });
const overview = (...authorities: Ca[]): PkiOverview => ({ authorities, rotation: { trust_version: null, devices: { current: 0, behind: 0, not_reported: 0 }, signed_by: [] } });
const rootA = ca("a", "root", "active", { cert_sha256: A, cert_pem: "x" });
const rootR = ca("r", "root", "active", { cert_sha256: R, cert_pem: "x", key_family: "rsa" });

function recorder() {
  const sent: [string, unknown][] = [];
  const api: Api = {
    get: () => Promise.reject(new Error("no reads")),
    post: <T,>(path: string, body?: unknown) => {
      sent.push([path, body]);
      return Promise.resolve({} as T);
    },
  };
  return { api, sent };
}

describe("a kit of another server", () => {
  it("says which server it was made for", () => {
    expect(kitOrigin(kit)).toEqual({ name: "Example Co", date: "2026" });
    expect(kitOrigin({ ...kit, server: { organization: "Lab Org", console_url: "http://localhost:1" } }).name).toBe("Lab Org (http://localhost:1)");
    expect(kitOrigin({ ...kit, server: { console_url: "https://a.example" } }).name).toBe("https://a.example");
    expect(kitOrigin({ ...kit, server: {} }).name).toBe("");
  });
});

describe("the next root in the browser", () => {
  it("makes the root after the one in use and sends only certificates", async () => {
    const made = makeNextRoot(c, kit, { ...rootA, cert_sha256: A.toUpperCase() }, "2031");
    expect(made.root.cross_certificate_pem).toBe("CROSS bb BY aa");
    // The new kit holds everything the old one held, the old root's key too.
    expect(made.kit.root_ca).toEqual(kit.root_ca);
    expect(made.kit.next_root_cas).toEqual([made.root]);
    expect(sameKeys(made.kit, kit)).toBe(false);
    expect(sameKeys(made.kit, JSON.parse(JSON.stringify(made.kit)))).toBe(true);
    const { api, sent } = recorder();
    await registerRoot(api, made.root);
    expect(sent).toEqual([["/pki/roots", { certificate_pem: "CERT bb", cross_certificate_pem: "CROSS bb BY aa" }]]);
    expect(JSON.stringify(sent)).not.toContain("SECRET");
  });

  it("refuses a kit without the root in use", () => {
    expect(() => makeNextRoot(c, kit, { ...rootA, cert_sha256: N }, "t")).toThrow();
    expect(rootInKit(kit, null)).toBeUndefined();
  });

  it("offers a next root per key family, once", () => {
    expect(followable(overview(rootA, rootR)).map((r) => r.id)).toEqual(["a", "r"]);
    expect(followable(overview(rootA, rootR, ca("n", "root", "next"))).map((r) => r.id)).toEqual(["r"]);
    expect(followable(overview(ca("o", "root", "retiring")))).toEqual([]);
  });

  it("finds a root that was made but not registered", () => {
    const made = makeNextRoot(c, kit, rootA, "t");
    expect(unregistered(kit, overview(rootA))).toBeUndefined();
    expect(unregistered(made.kit, overview(rootA))?.sha256).toBe(N);
    // Registered, or given up since: not offered again.
    for (const status of ["next", "active", "retired"]) expect(unregistered(made.kit, overview(rootA, ca("n", "root", status, { cert_sha256: N })))).toBeUndefined();
  });

  it("signs waiting requests with the root in use of their family", async () => {
    const made = makeNextRoot(c, kit, rootA, "t");
    const o = overview(
      { ...rootA, status: "retiring" },
      rootR,
      ca("n", "root", "active", { cert_sha256: N, cert_pem: "x" }),
      ca("i1", "server_tls", "pending", { csr_pem: "CSR1" }),
      ca("i2", "server_tls", "pending", { csr_pem: "CSR2", key_family: "rsa" }),
      ca("i3", "device_identity", "active", { csr_pem: "CSR3", cert_pem: "x" }),
    );
    expect(waiting(o).map((w) => [w.request.id, w.root.id])).toEqual([["i1", "n"], ["i2", "r"]]);
    const { api, sent } = recorder();
    expect((await signWaiting(api, c, made.kit, o)).length).toBe(2);
    expect(sent).toEqual([
      ["/pki/intermediates/i1/certificate", { certificate_pem: "SIGNED(CSR1 BY bb)" }],
      ["/pki/intermediates/i2/certificate", { certificate_pem: "SIGNED(CSR2 BY cc)" }],
    ]);
    expect(JSON.stringify(sent)).not.toContain("SECRET");
    // The old kit doesn't hold the new root: only the RSA request is signed.
    const old = recorder();
    expect((await signWaiting(old.api, c, kit, o)).map((r) => r.id)).toEqual(["i2"]);
  });

  it("key setup takes the extended kit after the switch", () => {
    const made = makeNextRoot(c, kit, rootA, "t");
    const state = { trust_roots: [], root_ca: N, rsa_root_ca: R } as unknown as KeySetupState;
    expect(kitFits(made.kit, state)).toBeNull();
    expect(kitFits(kit, state)).toBe("root-ca");
    expect(kitFileName("Example Co", new Date("2031-01-02T00:00:00Z"), 2)).toBe("mydm-recovery-kit-example-co-2031-01-02-root-2.age");
  });

  it("asks for every waiting request although each waits for a second admin", async () => {
    const asked: string[] = [];
    const held = Object.assign(new Error("waits"), { name: "HeldError" });
    const api: Api = {
      get: () => Promise.reject(new Error("no reads")),
      post: (path: string) => {
        asked.push(path);
        return Promise.reject(held);
      },
    };
    const o = overview(rootA, rootR, ca("i1", "server_tls", "pending", { csr_pem: "CSR1" }), ca("i2", "server_tls", "pending", { csr_pem: "CSR2", key_family: "rsa" }));
    await expect(signWaiting(api, c, kit, o)).rejects.toBe(held);
    expect(asked).toEqual(["/pki/intermediates/i1/certificate", "/pki/intermediates/i2/certificate"]);
  });
});
