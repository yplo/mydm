// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Fix it sections of the upgrade checks (fixSections.tsx): every check of the server has one in a
// Settings part that exists, with its own text and, where a button can fix it, the button.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";
import { FixSections, fixPart, hasButton, mayOpenFix, withoutRequest } from "./fixSections";
import type { PkiOverview } from "./certAuthorities";
import { settingsRedirect, TREE } from "./settingsTree";
import type { Check } from "./upgradeWizard";

const rust = readFileSync("../server/services/mdm-api/src/upgrade.rs", "utf8");
const server = [...rust.matchAll(/id: "([a-z_]+)",\s+since: "[^"]+",\s+title: "([^"]+)",\s+link: "([^"]+)"/g)].map((m) => ({ id: m[1], title: m[2], link: m[3] }));
const parts = new Set(TREE.flatMap((g) => g.nodes.flatMap((n) => n.parts.map((p) => p.id))));
const failing = (c: { id: string; title: string; link: string }, fix?: Check["fix"]): Check => ({ ...c, since: "26.12.2", state: "needs_attention", what: "the server's own words", fix });
const show = (c: Check, can = true, at?: string) =>
  renderToString(<FixSections part={fixPart(c.link) ?? ""} at={at} checks={[c]} can={() => can} owner={can} onFixed={() => {}} />);

describe("Fix it sections", () => {
  it("exist for every check of the server, in a part that exists", () => {
    expect(server.length).toBeGreaterThan(9);
    for (const c of server) {
      expect(parts, c.link).toContain(c.link.split("/")[2]);
      expect(settingsRedirect(c.link.slice(2))).toBeNull();
      if (c.id === "company_admin") continue; // Its page publishes by itself.
      const fix = c.id === "ca_key_types" ? { old_root: true, intermediates: [{ role: "edge", key_type: "ecdsa-p384" }], rsa_root_missing: true } : undefined;
      const html = show(failing(c, fix));
      expect(html, c.id).toContain(`id="fix-${c.id}"`);
      expect(html, `${c.id} has no text of its own`).not.toContain("own words");
      expect(html.includes("<button"), c.id).toBe(hasButton(failing(c, fix)));
    }
  });

  it("say what to do by hand where no button can fix it", () => {
    const pin = server.find((c) => c.id === "ca_pin")!;
    const wrong = failing(pin, { mismatch: true, sha256: "ab12" });
    expect(hasButton(wrong)).toBe(false);
    expect(show(wrong)).not.toContain("<button");
    expect(show(wrong)).toContain("ab12");
    const locked = failing(server.find((c) => c.id === "settings_locked_stale")!, { variables: [{ env: "MDM_X", title: "Some setting" }] });
    expect(show(locked)).toContain("MDM_X");
    expect(hasButton(failing(server.find((c) => c.id === "ca_key_types")!, { intermediates: [], rsa_root_missing: true }))).toBe(false);
  });

  it("offer no button to a role that can't use it", () => {
    for (const c of server.filter((x) => x.id !== "company_admin")) expect(show(failing(c), false), c.id).not.toContain("<button");
    expect(mayOpenFix("#/settings/cert-authorities/ca_names", (p) => p !== "key.view")).toBe(false);
    expect(mayOpenFix("#/settings/enrollment/windows_agent_signed", () => false)).toBe(true);
  });

  it("show a check that passes only at its own address", () => {
    const ok: Check = { ...failing(server.find((c) => c.id === "break_glass")!), state: "ok" };
    expect(show(ok)).toBe("");
    expect(show(ok, true, "break_glass")).toContain("This is fixed.");
  });

  it("make no second request for an intermediate that waits for its signature", () => {
    const ca = (role: string, status: string, key_family = "ecdsa") => ({ id: role + status, role, status, key_family, csr_pem: status === "pending" ? "csr" : null, created_at: "" });
    const o = { authorities: [ca("server_tls", "pending"), ca("edge", "active")] } as unknown as PkiOverview;
    const w = (role: string, key_type = "ecdsa-p384") => ({ role, key_type });
    expect(withoutRequest([w("server_tls"), w("server_tls", "rsa-4096"), w("edge")], o)).toEqual([w("server_tls", "rsa-4096"), w("edge")]);
  });
});
