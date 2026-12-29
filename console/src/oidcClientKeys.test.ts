// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { endsSoon, testMessage } from "./oidcClientKeys";

describe("client keys at the identity provider", () => {
  const now = Date.parse("2026-12-25T00:00:00Z");
  it("warns 30 days before the certificate of a key in use or waiting ends", () => {
    expect(endsSoon({ status: "active", not_after: "2027-01-20T00:00:00Z" }, now)).toBe(true);
    expect(endsSoon({ status: "next", not_after: "2026-12-01T00:00:00Z" }, now)).toBe(true);
    expect(endsSoon({ status: "active", not_after: "2027-03-01T00:00:00Z" }, now)).toBe(false);
    expect(endsSoon({ status: "retiring", not_after: "2027-01-01T00:00:00Z" }, now)).toBe(false);
    expect(endsSoon({ status: "active", not_after: null }, now)).toBe(false);
  });
  it("says what a test found", () => {
    expect(testMessage({ kid: "oidc-client-1", result: "accepted" })).toContain("oidc-client-1");
    expect(testMessage({ kid: "oidc-client-1", result: "refused", detail: "HTTP 401" })).toMatchObject({ error: expect.stringContaining("HTTP 401") });
    expect(testMessage({ kid: "oidc-client-1", result: "unclear", detail: null })).toHaveProperty("error");
  });
});
