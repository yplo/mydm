// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Changes of roles and accounts that wait for a second admin (roleRequests.tsx): a held answer is
// told from a done one and keeps what is shown only once, and who sees which button.
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToString } from "react-dom/server";
import { api } from "./api";
import { heldChange, heldOrFail, roleApi, RoleHeldError, type RoleRequest, RoleRequestList } from "./roleRequests";

const request: RoleRequest = {
  id: "r1",
  operation: "update_account",
  target: "user:u1",
  digest: "ab".repeat(32),
  summary: [
    { name: "username", value: "cy" },
    { name: "role_before", value: "helpdesk" },
    { name: "role", value: "Techs (custom:techs)" },
    { name: "device_groups", value: null },
    { name: "something_new", value: ["a", "b"] },
  ],
  requested_by: "user:ana",
  requested_at: "2026-12-25T08:00:00Z",
  expires_at: "2026-12-26T08:00:00Z",
  status: "pending",
};

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("roles and accounts with a second admin", () => {
  it("tells a held change from a done one", async () => {
    expect(heldChange({ request })?.request).toBe(request);
    for (const done of [null, undefined, [], { id: "u1", username: "cy" }, { request: { ...request, status: "done" } }]) expect(heldChange(done)).toBeNull();

    const seen = vi.fn();
    vi.stubGlobal("window", { dispatchEvent: seen });
    const post = vi.spyOn(api, "post");
    post.mockResolvedValueOnce({ token: "t" });
    expect(await roleApi.post("/api-tokens", {})).toEqual({ token: "t" });
    expect(seen).not.toHaveBeenCalled();
    post.mockResolvedValueOnce({ request, token: "shown once" });
    const e = await roleApi.post("/api-tokens", {}).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(RoleHeldError);
    expect((e as RoleHeldError).held.token).toBe("shown once");
    expect(seen).toHaveBeenCalledOnce();
    // Waiting is news, not an error.
    expect(typeof heldOrFail(e)).toBe("string");
    expect(heldOrFail(new Error("no"))).toEqual({ error: "no" });
  });

  it("offers Approve to others and Withdraw to the one who asked", () => {
    const html = (me: string, decide?: () => void) => renderToString(<RoleRequestList items={[request]} me={me} decide={decide} />);
    const ben = html("user:ben", () => undefined);
    for (const s of ["Approve", "Deny", "Techs (custom:techs)", "all devices", "Something new"]) expect(ben).toContain(s);
    const ana = html("user:ana", () => undefined);
    expect(ana).not.toContain("Approve");
    expect(ana).toContain("Withdraw");
    expect(html("user:cy")).not.toContain("<button");
  });

  it("shows what the emergency account did among the earlier ones", () => {
    const html = renderToString(<RoleRequestList items={[{ ...request, operation: "reset_account", status: "emergency", decided_by: "user:emergency" }]} me="user:ben" decide={() => undefined} />);
    expect(html).toContain("Done at once with the emergency account");
    expect(html).not.toContain("<button");
  });
});
