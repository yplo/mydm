// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The emergency password's file reads back as it was written, also after an editor touched it.
import { describe, expect, it } from "vitest";

(globalThis as { localStorage?: unknown }).localStorage ??= { getItem: () => null, setItem: () => {}, removeItem: () => {} };
const { emergencyFileName, emergencyFileText, readEmergencyFile } = await import("./emergencyFile");

const at = "https://mdm.example.org";

describe("emergency password file", () => {
  it("reads back what was written", () => {
    for (const password of ["ABCD-EFGH-2345-ABCD-EFGH-2345-ABCD-EFGH", "lantern otter: velvet 47", "a#b=c:d-MyDM-Address:x9"]) {
      const text = emergencyFileText({ username: "emergency", password }, at);
      expect(readEmergencyFile(text)).toEqual({ password, address: at });
      expect(readEmergencyFile("\uFEFF" + text.replace(/\r\n/g, "\n"))).toEqual({ password, address: at });
      expect(readEmergencyFile(text.replace(/\r\n/g, "\r"))).toEqual({ password, address: at });
    }
  });

  it("refuses other files", () => {
    for (const text of ["", "hello", "MyDM-Emergency-Password:", "MyDM-Emergency-Password:   \r\nx", '{"password":"x"}']) expect(readEmergencyFile(text)).toBeNull();
  });

  it("is named after the server", () => {
    expect(emergencyFileName(at)).toBe("mydm-emergency-mdm.example.org.txt");
    expect(emergencyFileName("http://[::1]:8080")).toBe("mydm-emergency----1-.txt");
  });
});
