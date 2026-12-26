// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the device page says about a Helm app's updates.
import { describe, expect, it } from "vitest";
import { updateState, waitLabelOf, type HelmApp } from "./helmApps";

const app = (newest?: string, update_available = false): HelmApp => ({
  cluster: "k3s",
  namespace: "ci",
  name: "runner",
  chart: "gitlab-runner",
  version: "0.95.2",
  sources: newest === undefined ? [] : [{ source_id: "1", feed_name: "x", newest_version: newest || null, update_available }],
});

describe("Helm app updates", () => {
  it("never calls an app up to date that nobody looks after", () => {
    expect(updateState(app())).toBe("untracked");
    expect(updateState(app(""))).toBe("unknown");
    expect(updateState({ ...app("0.96.0"), version: null })).toBe("unknown");
    expect(updateState(app("0.95.2"))).toBe("current");
    expect(updateState(app("0.96.0", true))).toBe("available");
  });
  it("waits for GitLab jobs by default", () => {
    expect(waitLabelOf("gitlab-runner")).toBe("job.runner.gitlab.com/pod");
    expect(waitLabelOf("nginx")).toBe("");
  });
});
