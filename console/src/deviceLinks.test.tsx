// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";
import { DeviceLinks, GroupLink, groupsPath } from "./deviceLinks";
import { setLinkPermissions } from "./navTree";

const device = { primary_user_id: "u1", primary_user_name: "Developer", device_group_id: "g1" };
const groups = [{ id: "g1", name: "Workstations" }];
const html = (d: object = device) => renderToStaticMarkup(<DeviceLinks device={d} groups={groups} />);

afterEach(() => setLinkPermissions(null));

describe("a device's links to its user and group", () => {
  it("opens both for someone who may see them", () => {
    setLinkPermissions(["device.view", "user.view", "group.view"]);
    expect(html()).toContain('href="#/end-user/u1"');
    expect(html()).toContain('href="#/groups/g1"');
    expect(html()).toContain("Workstations");
  });

  it("names the user without a link, and leaves the group out, without the rights", () => {
    setLinkPermissions(["device.view"]);
    expect(groupsPath()).toBeNull();
    expect(html()).toContain("Developer");
    expect(html()).not.toContain("href=");
    expect(html()).not.toContain("Group");
  });

  it("says when there is no user or group", () => {
    setLinkPermissions(["*"]);
    expect(html({})).toContain("Not assigned");
    expect(html({})).toContain("No group");
    expect(html({})).not.toContain("href=");
  });

  it("doesn't link a group that isn't in the caller's list", () => {
    setLinkPermissions(["*"]);
    expect(renderToStaticMarkup(<GroupLink id="g2" groups={groups} />)).toBe("—");
  });
});
