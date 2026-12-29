// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The list of what the active signing keys haven't signed.

import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { UnsignedItems, unsignedPlace } from "./unsignedItems";

const item = (payload_type: string, target: string, reason?: string) => ({ payload_type, target, item: "3", kid: "policy-1", reason });

describe("items without a signature of the active keys", () => {
  it("shows nothing when there are none", () => {
    expect(renderToStaticMarkup(<UnsignedItems items={[]} />)).toBe("");
  });

  it("leads to where an admin deals with each", () => {
    expect(unsignedPlace(item("policy_version", "policy:a"))).toEqual({ label: "Policy version 3", href: "#/policy/a" });
    expect(unsignedPlace(item("group_manifest", "device_group:b")).href).toBe("#/groups/b");
    expect(unsignedPlace(item("command", "device:c")).href).toBe("#/device/c");
    expect(unsignedPlace(item("server_trust", "server_trust:3")).href).toBeUndefined();
    expect(unsignedPlace(item("later", "later:9")).label).toBe("later:9");
  });

  it("warns only about refused ones", () => {
    const refused = renderToStaticMarkup(<UnsignedItems items={[item("policy_version", "policy:a", "the audit log has no entry for it")]} />);
    expect(refused).toContain("note-bad");
    expect(refused).toContain("the audit log has no entry for it");
    expect(renderToStaticMarkup(<UnsignedItems items={[item("policy_version", "policy:a")]} />)).toContain("note-info");
  });
});
