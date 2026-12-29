// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Reminders to replace keys of the server's environment (docs/design/key-inventory-and-rotation.md).
import { describe, expect, it } from "vitest";
import { type EnvironmentKey, reminders } from "./environmentKeys";

const key = (k: Partial<EnvironmentKey>): EnvironmentKey => ({
  kind: "device_proxy",
  variable: "MDM_DEVICE_PROXY_KEYS",
  position: 1,
  first_seen_at: "2026-01-01T00:00:00Z",
  age_known: true,
  days: 400,
  max_age_days: 365,
  warn: true,
  action: "replace",
  ...k,
});

describe("reminders", () => {
  it("names only the keys that are due", () => {
    expect(reminders([key({ warn: false, action: null })])).toEqual([]);
    const [s] = reminders([key({})]);
    expect(s).toContain("MDM_DEVICE_PROXY_KEYS, number 1 in the list");
    expect(s).toContain("in use for 400 days");
  });

  it("doesn't claim an age the server can't know", () => {
    expect(reminders([key({ age_known: false })])[0]).toContain("at least 400 days");
  });

  it("says to take an old key out once a newer one is there", () => {
    expect(reminders([key({ position: 2, action: "remove" })])[0]).toContain("A newer one is there");
  });

  it("asks to take an older key-encryption key out only once nothing needs it", () => {
    expect(reminders([key({ kind: "kek", variable: "MDM_KEK", kid: "kek-1" })])[0]).toContain("only once this page says it can be removed");
  });
});
