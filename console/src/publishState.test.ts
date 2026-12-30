// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// When a policy can be signed or saved as a draft.
import { describe, expect, it } from "vitest";
import { type EditorState, publishState } from "./publishState";

const at = (over: Partial<EditorState>) =>
  publishState({ server: { version: 20, reasons: [] }, latest: 20, dirty: false, hasDraft: false, changes: null, stackChanged: false, filled: true, ...over });

describe("publishState", () => {
  it("has nothing to sign or save without a change", () => {
    expect(at({})).toEqual({ publish: false, save: false, signAgain: false, others: [] });
    expect(at({ server: null }).publish).toBe(false);
  });
  it("takes a change that was put back as none", () => {
    expect(at({ dirty: true, changes: 2 })).toMatchObject({ publish: true, save: true });
    expect(at({ dirty: true, changes: 0 })).toMatchObject({ publish: false, save: false });
    // The saved draft still holds it, so saving takes it out there.
    expect(at({ dirty: true, changes: 0, hasDraft: true, server: { version: 20, reasons: [], draft: true } })).toMatchObject({ publish: false, save: true });
  });
  it("asks the server about a saved draft", () => {
    expect(at({ hasDraft: true, changes: 0, server: { version: 20, reasons: [], draft: true } }).publish).toBe(true);
    expect(at({ hasDraft: true, changes: 0, server: { version: 20, reasons: [], draft: false } }).publish).toBe(false);
  });
  it("counts what changed outside the editor, and a layer", () => {
    expect(at({ server: { version: 20, reasons: ["name"] } })).toMatchObject({ publish: true, others: ["name"] });
    expect(at({ dirty: true, changes: 0, stackChanged: true })).toMatchObject({ publish: true, save: true });
  });
  it("offers to sign again only where nothing else changed", () => {
    expect(at({ server: { version: 20, reasons: ["signature"] } })).toMatchObject({ publish: false, signAgain: true });
    expect(at({ dirty: true, changes: 1, server: { version: 20, reasons: ["signature"] } })).toMatchObject({ publish: true, signAgain: false });
  });
  it("signs a first version once it has something in it", () => {
    expect(at({ latest: 0, server: { version: null, reasons: [] }, filled: false }).publish).toBe(false);
    expect(at({ latest: 0, server: { version: null, reasons: [] }, dirty: true, changes: 1 }).publish).toBe(true);
  });
});
