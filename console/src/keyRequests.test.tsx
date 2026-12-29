// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Key operations that wait for a second admin (keyRequests.tsx): a held answer is told from a done
// one, and who sees which button.
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToString } from "react-dom/server";
import { api } from "./api";
import { HeldError, heldRequest, keyApi, type KeyRequest, KeyRequestList } from "./keyRequests";

const request: KeyRequest = {
  id: "r1",
  operation: "activate_key",
  target: "signing_key:policy-2",
  digest: "ab".repeat(32),
  summary: [
    { name: "kid", value: "policy-2" },
    { name: "replaces", value: "policy-1" },
    { name: "something_new", value: ["a", "b"] },
  ],
  requested_by: "user:ana",
  requested_at: "2026-12-25T08:00:00Z",
  expires_at: "2026-12-26T08:00:00Z",
  status: "pending",
};

afterEach(() => vi.restoreAllMocks());

describe("key operations with a second admin", () => {
  it("tells a held operation from a done one", async () => {
    expect(heldRequest({ request })).toBe(request);
    for (const done of [null, [], { kid: "policy-2", status: "active" }, { request: { ...request, status: "done" } }]) expect(heldRequest(done)).toBeNull();

    const seen = vi.fn();
    vi.stubGlobal("window", { dispatchEvent: seen });
    const post = vi.spyOn(api, "post");
    post.mockResolvedValueOnce({ kid: "policy-2" });
    expect(await keyApi.post("/keys", {})).toEqual({ kid: "policy-2" });
    expect(seen).not.toHaveBeenCalled();
    post.mockResolvedValueOnce({ request });
    await expect(keyApi.post("/keys", {})).rejects.toBeInstanceOf(HeldError);
    expect(seen).toHaveBeenCalledOnce();
    vi.unstubAllGlobals();
  });

  it("offers Approve to others and Withdraw to the one who asked", () => {
    const html = (me: string, decide?: () => void) => renderToString(<KeyRequestList items={[request]} me={me} decide={decide} />);
    const ben = html("user:ben", () => undefined);
    expect(ben).toContain("Approve");
    expect(ben).toContain("Deny");
    expect(ben).toContain("policy-1");
    expect(ben).toContain("Something new");
    const ana = html("user:ana", () => undefined);
    expect(ana).not.toContain("Approve");
    expect(ana).toContain("Withdraw");
    expect(html("user:cy")).not.toContain("<button");
  });

  it("shows what one admin did alone among the earlier ones", () => {
    const html = renderToString(<KeyRequestList items={[{ ...request, operation: "revoke_key", status: "emergency", decided_by: "user:ana" }]} me="user:ben" decide={() => undefined} />);
    expect(html).toContain("Done at once by one admin");
    expect(html).not.toContain("<button");
  });
});
