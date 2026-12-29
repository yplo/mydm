// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { beforeEach, describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";

const store = new Map<string, string>();
const storage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };
Object.assign(globalThis, { sessionStorage: storage, localStorage: storage });
const window = { location: { hash: "" }, dispatchEvent: () => true, addEventListener: () => {}, top: null as unknown, self: null as unknown };
window.top = window.self = window;
(globalThis as { window?: unknown }).window = window;

const { CliSignInPage, keepForSignIn, RequestCard, takeAfterSignIn } = await import("./cliSignIn");

const request = { code: "ABCD-EFGH", hostname: "ana-laptop", system: "linux x86_64", version: "1", address: "10.0.0.7", same_address: false, expires_at: "2026-12-26T12:00:00Z", session_hours: 12 };

describe("signing in a command line", () => {
  beforeEach(() => {
    store.clear();
    window.top = window;
  });

  it("keeps only its own address through a sign-in, once", () => {
    keepForSignIn("command-line/ABCD-EFGH");
    expect(takeAfterSignIn()).toBe("command-line/ABCD-EFGH");
    expect(takeAfterSignIn()).toBeNull();
    for (const other of ["devices", "command-line/ABCD-EFGH/x", "command-line/a?b", "command-lines"]) {
      keepForSignIn("command-line");
      keepForSignIn(other);
      expect(takeAfterSignIn(), other).toBeNull();
    }
  });

  it("says who asks and what approving gives, and approves only after the code was compared", () => {
    const html = renderToString(<RequestCard request={request} onDecide={() => {}} />);
    for (const s of ["ABCD-EFGH", "10.0.0.7", "ana-laptop", "for up to 12 hours", "another address than your browser"]) expect(html).toContain(s);
    expect(html).toMatch(/<button class="primary" disabled="">/);
    expect(html).toMatch(/<button class="danger">/);
    expect(renderToString(<RequestCard request={{ ...request, same_address: true }} onDecide={() => {}} />)).not.toContain("another address than your browser");
  });

  it("does nothing inside another page or with another account's rights", () => {
    const page = (own: boolean) => renderToString(<CliSignInPage code="ABCD-EFGH" own={own} go={() => {}} />);
    expect(page(true)).toContain("Approve a command line");
    expect(page(false)).not.toContain("Approve a command line");
    window.top = {};
    expect(page(true)).not.toContain("Approve a command line");
  });
});
