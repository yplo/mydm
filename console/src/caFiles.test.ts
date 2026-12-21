// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { caFileName, type CertInfo, intermediateOf, pemToDer, rootOf } from "./caFiles";

const cert = (name: string, subject: string, is_ca: boolean, is_root: boolean): CertInfo => ({ certificate_pem: name, sha256: name, subject, is_ca, is_root });

describe("CA files", () => {
  it("turns PEM into the bytes of a CER or DER file", () => {
    expect([...pemToDer("-----BEGIN CERTIFICATE-----\r\nMAMC\r\nAQU=\r\n-----END CERTIFICATE-----\r\n")]).toEqual([0x30, 3, 2, 1, 5]);
    expect(() => pemToDer("hello")).toThrow();
  });

  it("names files by what they are and the certificate's hash", () => {
    expect(caFileName("server_tls", "3FA9C1D2EE")).toBe("mydm-server-tls-3fa9c1d2");
    expect(caFileName("root")).toBe("mydm-root");
  });

  const root = cert("root", "CN=R", true, true);
  const cross = cert("cross", "CN=R", true, false);
  const int = cert("int", "CN=I", true, false);
  const leaf = cert("leaf", "CN=L", false, false);

  it("finds the root of a file, and its cross-signed certificate", () => {
    expect(rootOf([int, root])).toEqual({ certificate_pem: "root" });
    expect(rootOf([cross, root])).toEqual({ certificate_pem: "root", cross_certificate_pem: "cross" });
    expect(rootOf([int, leaf])).toBeNull();
  });

  it("finds the intermediate in a chain", () => {
    expect(intermediateOf([root, leaf, int])).toBe("int");
    expect(intermediateOf([root])).toBeNull();
  });
});
