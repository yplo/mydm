// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { progressOf, running, signerText, statusLabel } from "./appFromAddress";

describe("apps from an address", () => {
  it("shows how far a download is", () => {
    expect(progressOf({ status: "queued" })?.percent).toBeUndefined();
    expect(progressOf({ status: "downloading", progress_done: 5 << 20, progress_total: 10 << 20 })).toEqual({ percent: 50, text: "Downloading: 5.0 MB of 10.0 MB" });
    // A server that doesn't say how large the file is.
    expect(progressOf({ status: "downloading", progress_done: 2048 })).toEqual({ text: "Downloading 2 KB" });
    expect(progressOf({ status: "stored" })).toBeNull();
    expect(running({ status: "downloading" })).toBe(true);
    expect(running({ status: "stored" })).toBe(false);
  });

  it("never claims more about the signer than was checked", () => {
    expect(signerText({ signature: "signed", signer: "CN=Example" })).toBe("Signed by CN=Example, as its certificate says");
    expect(signerText({ signature: "signed", signer_cert: "ab12" })).toContain("ab12");
    expect(signerText({ signature: "unsigned" })).toBe("Not signed");
    expect(signerText({ signature: "invalid" })).toContain("couldn't be confirmed");
    expect(signerText({ signature: "not_checked" })).toContain("Not checked");
  });

  it("leaves a status of a newer server as it is", () => {
    expect(statusLabel("stored")).toBe("Ready to add");
    expect(statusLabel("something_new")).toBeUndefined();
  });
});
