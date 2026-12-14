// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Key setup steps: the order of the calls, nothing private sent, and an interrupted run continuing.
import { describe, expect, it } from "vitest";
import { type Api, type Ceremony, type KeySetupState, defaultChoices, kitFileName, kitFits, makeKeys, sameKeys, stage, steps } from "./keySetupSteps";

const fake: Ceremony = {
  newTrustRoot: (v, alg) => JSON.stringify({ kid: `trust_root-${v}-${alg}`, alg, public_key: `pub-${alg}`, seed: `SECRET-${alg}` }),
  newReleaseKey: (v) => JSON.stringify({ kid: `release-${v}-x`, alg: "ed25519", public_key: "pub-rel", seed: "SECRET-rel" }),
  newRootCa: (name) => JSON.stringify({ certificate_pem: `CERT ${name}`, sha256: "ab".repeat(32), key: "SECRET-ca" }),
  signManifest: () => JSON.stringify({ signed: true }),
  signIntermediate: (_root, csr) => `SIGNED(${csr})`,
  makeKit: (madeAt, server, roots, ca, release) =>
    JSON.stringify({ format: "recovery_kit@1", made_at: madeAt, server: JSON.parse(server), trust_roots: JSON.parse(roots), root_ca: JSON.parse(ca), release_keys: JSON.parse(release), fingerprints: { trust_root: JSON.parse(roots)[0].kid, root_ca_sha256: JSON.parse(ca).sha256 } }),
  sealKit: () => new Uint8Array(),
  openKit: () => "",
  passphraseOk: (p) => p.length >= 16,
};

function empty(): KeySetupState {
  return {
    complete: false,
    trust_roots: [{ role: "trust_root", status: "missing", kid: null, algorithm: null }],
    keys: ["policy", "command", "vault"].map((role) => ({ role, status: "missing", kid: null, algorithm: null })),
    manifest_version: null,
    root_ca: null,
    authorities: [
      { role: "device_identity", status: "missing", id: null, required: true },
      { role: "server_tls", status: "missing", id: null, required: true },
      { role: "edge", status: "missing", id: null, required: false },
    ],
    pin: { sha256: null, source: "none", database: null, mismatch: false },
    kek: true,
  };
}

function recorder() {
  const calls: string[] = [];
  const bodies: string[] = [];
  const api: Api = {
    async get<T>(path: string) {
      calls.push(`GET ${path}`);
      if (path === "/keys") return [{ kid: "policy-1", status: "next" }, { kid: "command-1", status: "next" }, { kid: "trust_root-1", status: "active" }] as T;
      if (path === "/pki") return { authorities: [{ id: "ca-9", csr_pem: "OLDCSR" }] } as T;
      return { draft: true } as T;
    },
    async post<T>(path: string, body?: unknown) {
      calls.push(`POST ${path}`);
      bodies.push(JSON.stringify(body ?? null));
      if (path === "/pki/intermediates") return { id: `ca-${(body as { role: string }).role}`, csr_pem: "CSR" } as T;
      return {} as T;
    },
  };
  return { api, calls, bodies };
}

describe("key setup steps", () => {
  it("registers everything in order and sends no private half", async () => {
    const s = empty();
    const ch = defaultChoices(s, "Example Co");
    expect(ch.intermediates).toEqual(["device_identity", "server_tls"]);
    const kit = makeKeys(fake, ch, "2026-12-13T00:00:00Z", { organization: "Example Co" });
    expect(kit.root_ca?.certificate_pem).toBe("CERT Example Co Root CA");
    const { api, calls, bodies } = recorder();
    for (const st of steps(api, fake, kit, ch, s)) await st.run();
    expect(calls).toEqual([
      "POST /key-manifests/trust-roots",
      "POST /keys",
      "POST /keys",
      "POST /keys",
      "GET /key-manifests/draft",
      "POST /key-manifests",
      "GET /keys",
      "POST /keys/policy-1/activate",
      "POST /keys/command-1/activate",
      "POST /pki/roots",
      "POST /pki/intermediates",
      "POST /pki/intermediates/ca-device_identity/certificate",
      "POST /pki/intermediates",
      "POST /pki/intermediates/ca-server_tls/certificate",
    ]);
    expect(bodies.join("\n")).not.toContain("SECRET");
  });

  it("puts a release key in the manifest it signs", async () => {
    const s = empty();
    const ch = { ...defaultChoices(s, ""), releaseKey: true };
    const kit = makeKeys(fake, ch, "t", {});
    const { api, calls } = recorder();
    for (const st of steps(api, fake, kit, ch, s)) await st.run();
    expect(calls.indexOf("POST /key-manifests/offline-keys")).toBeLessThan(calls.indexOf("GET /key-manifests/draft"));
  });

  it("continues an interrupted run with the kit", async () => {
    const s = empty();
    s.trust_roots[0] = { role: "trust_root", status: "active", kid: "trust_root-1-ed25519", algorithm: "ed25519" };
    s.keys = s.keys.map((k) => ({ ...k, status: "active", kid: `${k.role}-1` }));
    s.manifest_version = 1;
    s.root_ca = "AB".repeat(32);
    s.authorities[0] = { role: "device_identity", status: "active", id: "ca-1", required: true };
    s.authorities[1] = { role: "server_tls", status: "pending", id: "ca-9", required: true };
    expect(stage(s)).toBe("needs-kit");
    const ch = defaultChoices(s, "");
    const kit = makeKeys(fake, ch, "t", {});
    expect(kitFits(kit, s)).toBeNull();
    const { api, calls, bodies } = recorder();
    for (const st of steps(api, fake, kit, ch, s)) await st.run();
    // Only the pending request: signed as it is, not made again.
    expect(calls).toEqual(["GET /pki", "POST /pki/intermediates/ca-9/certificate"]);
    expect(bodies[0]).toContain("SIGNED(OLDCSR)");
  });

  it("refuses another server's kit", () => {
    const s = empty();
    s.trust_roots[0] = { role: "trust_root", status: "active", kid: "trust_root-1-other", algorithm: "ed25519" };
    const kit = makeKeys(fake, defaultChoices(s, ""), "t", {});
    expect(kitFits(kit, s)).toBe("trust-root");
    const s2 = empty();
    s2.root_ca = "cd".repeat(32);
    expect(kitFits(kit, s2)).toBe("root-ca");
  });

  it("compares kits and names their files", () => {
    const a = makeKeys(fake, defaultChoices(empty(), ""), "t", {});
    expect(sameKeys(a, JSON.parse(JSON.stringify(a)))).toBe(true);
    expect(sameKeys(a, { ...a, root_ca: { ...a.root_ca!, key: "other" } })).toBe(false);
    expect(kitFileName("Example Co. Pte Ltd", new Date("2026-12-13T05:00:00Z"))).toBe("mydm-recovery-kit-example-co-pte-ltd-2026-12-13.age");
    expect(kitFileName("", new Date("2026-12-13T05:00:00Z"))).toBe("mydm-recovery-kit-mydm-2026-12-13.age");
    expect(stage({ ...empty(), complete: true })).toBe("done");
    expect(stage(empty())).toBe("fresh");
  });
});
