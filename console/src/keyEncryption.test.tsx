// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The key-encryption key section: when it says that an old key can go, and when it must not.
import { readFileSync } from "node:fs";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { KeyEncryptionView, kindLabel, type KeyEncryptionState } from "./keyEncryption";

const show = (v: KeyEncryptionState) => renderToString(<KeyEncryptionView v={v} />).replace(/<!-- -->/g, "").replace(/&#x27;/g, "'");
const key = (kid: string, more: object) => ({ kid, loaded: true, current: false, items: 0, removable: false, ...more });

describe("key-encryption keys", () => {
  it("offers a key for removal only when the server says so", () => {
    const moving = show({
      state: "moving",
      keys: [key("kek-2", { current: true, items: 3 }), key("kek-1", { items: 2 })],
      items: [
        { kind: "signing_keys", kid: "kek-2", items: 3, failed: 0 },
        { kind: "offline_secrets", kid: "kek-1", items: 2, failed: 1 },
      ],
    });
    expect(moving).toContain("Still needed");
    expect(moving).toContain("Offline code secrets: 2");
    expect(moving).toContain("1 secret doesn't open");
    expect(moving).not.toContain("remove it from MDM_KEK");
    const done = show({ state: "ok", keys: [key("kek-2", { current: true }), key("kek-1", { removable: true })], items: [] });
    expect(done).toContain("Nothing needs kek-1 any more");
  });

  it("says when a key is missing", () => {
    const gone = show({ state: "missing", keys: [key("kek-2", { current: true }), key("kek-1", { loaded: false, items: 1 })], items: [] });
    expect(gone).toContain("Missing from MDM_KEK");
    expect(gone).toContain("Put it back");
  });

  it("has a name for every kind the server knows", () => {
    const list = readFileSync(new URL("../../server/crates/mdm-db/src/sealed.rs", import.meta.url), "utf8");
    const kinds = [...list.matchAll(/^ {8}id: "([a-z_]+)",$/gm)].map((m) => m[1]);
    expect(kinds.length).toBeGreaterThan(10);
    for (const k of kinds) expect(kindLabel(k)).not.toBe(k);
  });
});
