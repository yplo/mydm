// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// "Confirm it's you" offers only what the account has, and the setup when it has nothing.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";

(globalThis as { localStorage?: unknown }).localStorage ??= { getItem: () => null, setItem: () => {}, removeItem: () => {} };

const { ConfirmForm, methodsOf, noStepUpText } = await import("./stepUp");
const { ApiError } = await import("./api");
const { countedLength, MIN_CHOSEN, strongPassword } = await import("./breakGlass");
type Method = import("./stepUp").Method;

const key = { challenge: "c", webauthn: {} };
const show = (methods: Method[] | null, problem?: string) =>
  renderToString(<ConfirmForm action="Make the account" methods={methods} problem={problem} onSetUp={async () => {}} onConfirm={async () => {}} onCancel={() => {}} />);

describe("ways to confirm", () => {
  it("are what the server says the account has", () => {
    expect(methodsOf({ factors: [] })).toEqual([]);
    expect(methodsOf({ factors: ["totp"] })).toEqual(["totp"]);
    expect(methodsOf({ factors: ["hotp", "webauthn", "totp", "webauthn"], ...key })).toEqual(["totp", "webauthn", "hotp"]);
    expect(methodsOf({ factors: ["webauthn"], ...key })).toEqual(["webauthn"]);
    expect(methodsOf({ factors: ["oidc"], oidc_url: "https://idp.example.org" })).toEqual(["oidc"]);
    // The server can't ask for a key without its address.
    expect(methodsOf({ factors: ["webauthn"] })).toEqual([]);
  });

  it("offer the authenticator setup, no code field and no main button when there is none", () => {
    const html = show([]);
    expect(html).toContain("Add authenticator app");
    expect(html).toContain('href="#/account"');
    expect(html).not.toContain("6-digit code");
    expect(html).not.toContain("Make the account");
  });

  it("show one way without a choice, and several with one", () => {
    const one = show(["totp"]);
    expect(one).toContain("6-digit code");
    expect(one).toContain("Make the account");
    expect(one).not.toContain("<select");
    expect(one).not.toContain("ecurity key");
    expect(one).not.toContain("single sign-on");
    expect(show(["totp", "webauthn"])).toContain("<select");
    const sso = show(["oidc"]);
    expect(sso).toContain("Confirm with single sign-on");
    expect(sso).not.toContain("Make the account");
    expect(show(["webauthn"])).not.toContain("6-digit code");
  });

  it("say why when the account can't confirm at all", () => {
    expect(noStepUpText(new ApiError(403, "step_up_unavailable", "x"))).toContain("emergency account");
    const html = show(null, "Reason");
    expect(html).toContain("Reason");
    expect(html).not.toContain("Make the account");
  });
});

describe("emergency password", () => {
  it("counts what the server counts", () => {
    const rust = readFileSync("../server/services/mdm-api/src/break_glass.rs", "utf8");
    expect(rust).toContain(`MIN_CHOSEN: usize = ${MIN_CHOSEN};`);
    expect(countedLength(" lantern-otter 47 ")).toBe(14);
  });

  it("made here is as strong as the server's own", () => {
    const p = strongPassword();
    expect(p).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$/);
    expect(strongPassword()).not.toBe(p);
  });
});
