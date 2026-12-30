// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// How the device page names a container image's newer version.
import { describe, expect, it } from "vitest";
import { newestName, shortDigest, type ImageSource } from "./containerImages";

const source = (o: Partial<ImageSource>): ImageSource => ({
  source_id: "s",
  app_id: "a",
  feed_name: "Docker Hub",
  follows: "latest",
  applies: true,
  ...o,
});

describe("container image updates", () => {
  it("names a pattern's version by its tag", () => {
    expect(newestName(source({ follows: "17.x", newest_version: "17.2" }))).toBe("17.2");
  });

  it("names a followed tag's version by the image's label, else its digest", () => {
    const d = `sha256:${"ab".repeat(32)}`;
    const v = `2026.12.09.080000+${"ab".repeat(32)}`;
    expect(newestName(source({ newest_version: v, newest_label: "1.27.3", newest_digest: d }))).toBe("1.27.3");
    expect(newestName(source({ newest_version: v, newest_digest: d }))).toBe("abababababab");
    expect(newestName(source({}))).toBe("");
  });

  it("shortens digests", () => {
    expect(shortDigest(`sha256:${"0123456789abcdef".repeat(4)}`)).toBe("0123456789ab");
    expect(shortDigest(null)).toBe("");
  });
});
