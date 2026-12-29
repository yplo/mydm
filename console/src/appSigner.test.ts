// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The line that says who signed a version's installer.

import { describe, expect, it } from "vitest";
import { signerLine } from "./appUpdates";

describe("signer of an app version", () => {
  it("says who signed it, or that nobody did", () => {
    expect(signerLine({ state: "signed", name: "Example, Inc.", issuer: "Some CA" })).toBe("Signed by Example, Inc. (certificate from Some CA)");
    expect(signerLine({ state: "unsigned" })).toBe("Installer is not signed");
    expect(signerLine({ state: "unverified", reason: "changed" })).toBe("Signature could not be verified: changed");
  });
  it("says nothing where it isn't known", () => {
    expect(signerLine(undefined)).toBeUndefined();
    expect(signerLine({ state: "of a later version" })).toBeUndefined();
  });
});
