// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Automatic setup in the readiness report (contract §48): what an admin can approve.

import { describe, expect, it } from "vitest";
import { recipeLabel, toApprove, type Outcome, type Readiness } from "./readinessView";

const outcome = (recipe: string | undefined, recipe_state: string | undefined): Outcome => ({ id: recipe ?? "x", title: recipe ?? "x", state: "setup", restart: false, recipe, recipe_state });

const report = (...per: Outcome[][]): Readiness =>
  ({ server: [], settings: per.map((outcomes, i) => ({ type: `t${i}`, id: "default", outcomes })) }) as unknown as Readiness;

describe("automatic setup in the readiness report", () => {
  it("offers only what waits for an approval, each once", () => {
    expect(toApprove(report([outcome("tpm2-tools", "waiting_approval"), outcome("nftables", "missing")], [outcome("tpm2-tools", "waiting_approval"), outcome("a", "failed")]))).toEqual(["tpm2-tools"]);
    expect(toApprove(report([outcome(undefined, undefined)]))).toEqual([]);
  });

  it("takes reports without outcomes and later states", () => {
    expect(toApprove({ server: [], settings: [{ type: "t" }] } as unknown as Readiness)).toEqual([]);
    expect(recipeLabel("a_later_state")).toBeNull();
    expect(recipeLabel(undefined)).toBeNull();
    expect(recipeLabel("waiting_approval")).toBe("waiting for approval");
  });
});
