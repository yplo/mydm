// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Copying says it worked only when it did, with and without the browser's clipboard interface.
import { afterEach, describe, expect, it, vi } from "vitest";

(globalThis as { localStorage?: unknown }).localStorage ??= { getItem: () => null, setItem: () => {}, removeItem: () => {} };
const { copyText } = await import("./copy");

function page(copies: boolean) {
  const field = { style: {}, value: "", setAttribute: vi.fn(), focus: vi.fn(), setSelectionRange: vi.fn(), remove: vi.fn() };
  vi.stubGlobal("HTMLElement", class {});
  vi.stubGlobal("document", { activeElement: null, body: {}, createElement: () => field, execCommand: vi.fn(() => copies) });
  return { field, near: { appendChild: vi.fn() } as unknown as HTMLElement };
}

afterEach(() => vi.unstubAllGlobals());

describe("copyText", () => {
  it("uses the browser's clipboard", async () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    expect(await copyText("ABCD", {} as HTMLElement)).toBe(true);
    expect(writeText).toHaveBeenCalledWith("ABCD");
  });

  it("copies a selection when there is no clipboard, or it refuses, and leaves nothing behind", async () => {
    for (const clipboard of [undefined, { writeText: async () => Promise.reject(new Error("no")) }]) {
      vi.stubGlobal("navigator", { clipboard });
      const { field, near } = page(true);
      expect(await copyText("ABCD", near)).toBe(true);
      expect(field.value).toBe("ABCD");
      expect(field.setSelectionRange).toHaveBeenCalledWith(0, 4);
      expect(field.remove).toHaveBeenCalled();
    }
  });

  it("says so when nothing was copied", async () => {
    vi.stubGlobal("navigator", {});
    const { near, field } = page(false);
    expect(await copyText("ABCD", near)).toBe(false);
    expect(field.remove).toHaveBeenCalled();
  });
});
