// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// When a kind of code signature can be left, and which files signing again can move.
import { describe, expect, it } from "vitest";
import { canSignAgain, cannotStop, type Side, type SignedFile } from "./codeSigning";

const side = (key_family: string, ca: boolean, stopped = false): Side => ({ key_family, ca_id: ca ? "x" : null, stopped_at: stopped ? "2026-12-29T00:00:00Z" : null, stopped_by: null });

describe("kinds of code signature", () => {
  it("never leaves both, nor the only one with a CA", () => {
    const [e, r] = [side("ecdsa", true), side("rsa", true)];
    expect(cannotStop(e, [e, r])).toBeNull();
    expect(cannotStop(r, [e, r])).toBeNull();
    expect(cannotStop(e, [e, side("rsa", false)])).toBe("no_other_ca");
    const gone = side("rsa", true, true);
    expect(cannotStop(gone, [e, gone])).toBe("stopped");
    expect(cannotStop(e, [e, gone])).toBe("other_stopped");
  });
  it("leaves drafts and older versions alone", () => {
    const file = (...p: [boolean, boolean][]): SignedFile => ({ sha256: "a", filename: null, policies: p.map(([older, draft]) => ({ policy_id: "p", name: "P", version: 1, older, draft })) });
    expect(canSignAgain(file([true, false], [false, true]))).toBe(false);
    expect(canSignAgain(file([true, false], [false, false]))).toBe(true);
  });
});
