// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { nice, passwordProblem, platformLabel } from "./ui";

describe("passwordProblem", () => {
  it("needs the minimum length and a matching confirmation", () => {
    expect(passwordProblem("short", "short")).toBe("At least 10 characters.");
    expect(passwordProblem("long enough pw", "long enough pv")).toBe("The passwords don't match.");
    expect(passwordProblem("long enough pw", "")).toBe("The passwords don't match.");
    expect(passwordProblem("long enough pw", "long enough pw")).toBeNull();
  });
});

describe("ui helpers", () => {
  it("turns wire names into labels", () => {
    expect(nice("non_compliant")).toBe("Non compliant");
    expect(nice("fully_managed")).toBe("Fully managed");
  });
  it("names platforms and passes unknown ones through", () => {
    expect(platformLabel("windows")).toBe("Windows");
    expect(platformLabel("plan9")).toBe("plan9");
  });
});

import { encryptionText } from "./pages";

describe("encryptionText", () => {
  it("summarises BitLocker or LUKS volumes", () => {
    expect(encryptionText({ encryption: { system_encrypted: true, volumes: [{ mount: "/", encrypted: true, method: "luks" }, { mount: "/boot", encrypted: false }] } })).toBe(
      "System disk encrypted (luks); 1 of 2 volumes encrypted",
    );
    expect(encryptionText({ encryption: null })).toBe("—");
    expect(encryptionText(undefined)).toBe("—");
  });
});
