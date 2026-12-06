// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";

// The theme switch in the header reads the saved theme while rendering.
(globalThis as { localStorage?: unknown }).localStorage ??= { getItem: () => null, setItem: () => {}, removeItem: () => {} };

describe("sign-in header", () => {
  // Regression: Brand rendered <Brand /> inside itself, so every second step (authenticator setup,
  // code entry, security key) recursed until the page hung and local accounts could never sign in.
  it("renders without recursing", async () => {
    const { Brand } = await import("./signin");
    const html = renderToString(<Brand />);
    expect(html).toContain("<h1>MyDM</h1>");
    expect(html).toContain("My Device Management");
  });
});
