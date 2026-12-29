// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The next root CA in the browser (docs/design/root-ca-rotation.md, "Build spec: the next root in the
// browser"): which root a kit can follow, the kit with the next root in it, what is registered, and
// which waiting requests a kit can sign. No DOM and no WebAssembly here, as in keySetupSteps.ts, so
// nextRootSteps.test.ts covers it. Private halves stay in the objects the page holds.
import type { Ca, PkiOverview } from "./certAuthorities";
import { type Api, type Ceremony, INTERMEDIATE_YEARS, type Kit, ROOT_CA_YEARS, type RootCaFile, rootsIn } from "./keySetupSteps";

const same = (a?: string | null, b?: string | null) => !!a && !!b && a.toLowerCase() === b.toLowerCase();
const familyOf = (c: Ca) => c.key_family ?? "ecdsa";
const rootCas = (o: PkiOverview) => o.authorities.filter((c) => c.role === "root");

/** The root CA in the kit with this fingerprint, key included. */
export function rootInKit(kit: Kit, sha256?: string | null): RootCaFile | undefined {
  return rootsIn(kit).find((r) => same(r.sha256, sha256));
}

/** Roots in use that can be followed by a next one: none of their key family is waiting already. */
export function followable(o: PkiOverview): Ca[] {
  const roots = rootCas(o);
  return roots.filter((r) => r.status === "active" && !roots.some((n) => n.status === "next" && familyOf(n) === familyOf(r)));
}

/** The kit with a root added that follows the one in use, and that root. */
export function makeNextRoot(c: Ceremony, kit: Kit, active: Ca, madeAt: string): { kit: Kit; root: RootCaFile } {
  const old = rootInKit(kit, active.cert_sha256);
  if (!old) throw new Error("the kit doesn't hold the root in use");
  const root: RootCaFile = JSON.parse(c.nextRootCa(JSON.stringify(old), ROOT_CA_YEARS));
  return { kit: JSON.parse(c.kitWithRoot(JSON.stringify(kit), JSON.stringify(root), madeAt)), root };
}

/** A root the kit holds that was made here but never registered (the tab closed in between): the
 * newest one with a cross-signed certificate that the server doesn't know. */
export function unregistered(kit: Kit, o: PkiOverview): RootCaFile | undefined {
  const known = rootCas(o);
  const last = (kit.next_root_cas ?? []).at(-1);
  return last?.cross_certificate_pem && !known.some((r) => same(r.cert_sha256, last.sha256)) ? last : undefined;
}

/** Registers a next root: its two certificates, never its key. */
export async function registerRoot(api: Api, root: RootCaFile): Promise<void> {
  await api.post("/pki/roots", { certificate_pem: root.certificate_pem, cross_certificate_pem: root.cross_certificate_pem });
}

/** Requests waiting for a root's signature, each with the root in use of its key family. */
export function waiting(o: PkiOverview): { request: Ca; root: Ca }[] {
  const roots = rootCas(o).filter((r) => r.status === "active");
  return o.authorities.flatMap((c) => {
    if (c.role === "root" || c.status !== "pending" || c.cert_pem || !c.csr_pem) return [];
    // The newest, where two are active (roots registered twice under an older release).
    const root = roots.filter((r) => familyOf(r) === familyOf(c)).at(-1);
    return root ? [{ request: c, root }] : [];
  });
}

/** Signs every waiting request whose root is in the kit; returns the ones signed. */
export async function signWaiting(api: Api, c: Ceremony, kit: Kit, o: PkiOverview): Promise<Ca[]> {
  const done: Ca[] = [];
  let held: Error | null = null;
  for (const { request, root } of waiting(o)) {
    const key = rootInKit(kit, root.cert_sha256);
    if (!key) continue;
    const cert = c.signIntermediate(JSON.stringify(key), request.csr_pem!, INTERMEDIATE_YEARS);
    try {
      await api.post(`/pki/intermediates/${request.id}/certificate`, { certificate_pem: cert });
      done.push(request);
    } catch (e) {
      // One waits for a second admin (keyRequests.tsx): ask for the others too, then say so.
      if ((e as Error).name !== "HeldError") throw e; // i18n-ignore
      held = e as Error;
    }
  }
  if (held) throw held;
  return done;
}
