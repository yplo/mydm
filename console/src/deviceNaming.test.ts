// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { ruleBody } from "./deviceNaming";
import { caseOf, fieldLabel, insertAt, presetLabel, withCase } from "./namingTemplate";

describe("device naming", () => {
  it("sends a restart only with a host name change, and says whether it is on", () => {
    expect(ruleBody({ enabled: true, template: " {user}-{model} ", host: false, restart: true })).toEqual({ enabled: true, template: "{user}-{model}", change_hostname: false, restart: false });
    expect(ruleBody({ enabled: false, template: "{serial}", host: true, restart: true })).toEqual({ enabled: false, template: "{serial}", change_hostname: true, restart: true });
  });
  it("puts a placeholder where the cursor is", () => {
    expect(insertAt("PC-", "{n}", 3)).toEqual(["PC-{n}", 6]);
    expect(insertAt("{user} ", "{model}", 0)).toEqual(["{model}{user} ", 7]);
  });
  it("sets the case of the whole name at the start of the template", () => {
    expect(withCase("{user}-{model}", "upper")).toBe("{upper}{user}-{model}");
    expect(withCase("{upper}{user}", "lower")).toBe("{lower}{user}");
    expect(withCase(" {lower}{user}", "")).toBe("{user}");
    expect(withCase("{user}", "")).toBe("{user}");
    expect([caseOf("{upper}{user}"), caseOf("{user}{upper}"), caseOf("{user:upper}")]).toEqual(["upper", "", ""]);
  });
  it("names what a newer server adds as it is", () => {
    expect(presetLabel("later", "Later one")).toBe("Later one");
    expect(fieldLabel("later")).toBe("later");
    expect([fieldLabel("maker"), fieldLabel("shortmodel")]).toEqual(["Maker (short)", "Model (short)"]);
  });
});
