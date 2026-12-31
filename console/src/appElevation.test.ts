// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import type { Setting } from "./api";
import { ELEVATION, elevationOf, isElevation, programsOf, withElevation } from "./appElevation";

const app = "01A2A8E2-391A-7525-8701-8E2BCA6F371F";
const install = { type: "desktop.applications@1", id: "cpuz", value: { mdm: { app_id: app.toLowerCase() } } } as Setting;
const elev = (reason: string) =>
  ({ type: ELEVATION, id: `elevate-${app}`, value: { mdm: { app_id: app.toLowerCase() }, programs: [{ file: "cpuz.exe", publisher: "CPUID", product: "CPU-Z" }], reason } }) as Setting;

describe("administrator rights of an app", () => {
  it("is found by the app, whatever the letter case", () => {
    expect(elevationOf([install, elev("x")], app)).toBeTruthy();
    expect(elevationOf([install], app)).toBeUndefined();
    expect(isElevation(elev("x"))).toBe(true);
    expect(isElevation(install)).toBe(false);
  });

  it("is added, replaced and taken out without touching the app", () => {
    const on = withElevation([install], app, elev("first"));
    expect(on).toHaveLength(2);
    const again = withElevation(on, app, elev("second"));
    expect(again).toHaveLength(2);
    expect((elevationOf(again, app)!.value as { reason: string }).reason).toBe("second");
    expect(withElevation(again, app, null)).toEqual([install]);
    expect(programsOf(elev("x"))[0].file).toBe("cpuz.exe");
  });
});
