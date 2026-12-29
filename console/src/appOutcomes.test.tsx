// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { OutcomeDetails, verdict, type AppOutcomes } from "./appOutcomes";
import { setLinkPermissions } from "./navTree";

setLinkPermissions(["*"]);

const none: AppOutcomes = { installed: 0, failed: 0, waiting: 0, not_asked: 0, unsupported: 0, not_reported: 0, failures: [] };

describe("has an app worked here", () => {
  it("warns about a failure even where the app is installed elsewhere", () => {
    expect(verdict({ ...none, installed: 5, failed: 1 }).tone).toBe("bad");
    expect(verdict({ ...none, installed: 5 }).tone).toBe("ok");
  });
  it("doesn't call an app good that nobody has installed", () => {
    const v = verdict({ ...none, not_asked: 3 });
    expect(v.tone).toBe("info");
    expect(v.text).toContain("Try it on one device");
  });
  it("says why and where it failed", () => {
    const h = renderToStaticMarkup(<OutcomeDetails o={{ ...none, failed: 3, not_reported: 1, failures: [{ detail: "the installer finished but X is not detected", devices: 3, on: [{ device_id: "d1", hostname: "pc1" }] }] }} />);
    expect(h).toContain("not detected");
    expect(h).toMatch(/href="#\/device\/d1"[^>]*>pc1</);
    expect(h).toContain("and 2 more");
    expect(h).toContain("hasn&#x27;t reported yet");
  });
});
