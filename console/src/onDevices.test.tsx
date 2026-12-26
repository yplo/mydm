// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { setLinkPermissions } from "./navTree";
import { OnDevices } from "./onDevices";

setLinkPermissions(["*"]);

const on = (n: number) => Array.from({ length: n }, (_, i) => ({ device_id: `id-${i}`, hostname: `pc${i}` }));

describe("the devices of an app's version", () => {
  it("links each device to its page", () => {
    const h = renderToStaticMarkup(<OnDevices installed={[{ version: "2.7.12", devices: 1, on: on(1) }]} />);
    expect(h).toContain("2.7.12");
    expect(h).toMatch(/<a href="#\/device\/id-0"[^>]*>pc0<\/a>/);
    expect(h).not.toContain("<details>");
  });
  it("folds a long list away, and says what the server left out", () => {
    const h = renderToStaticMarkup(<OnDevices installed={[{ version: "1", devices: 300, on: on(200) }]} />);
    expect(h).toContain("and 295 more");
    expect(h).toContain("and 100 more");
    expect(h.match(/<a /g)).toHaveLength(200);
  });
  it("shows the number alone to someone who may not see devices", () => {
    expect(renderToStaticMarkup(<OnDevices installed={[{ version: "", devices: 2 }]} />)).toContain("2 devices");
  });
});
