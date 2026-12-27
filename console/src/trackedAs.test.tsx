// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a device's software list and the fleet's list say an installed app is tracked as.
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { appRef, TrackedAs, type AppLink, type InstalledMatch, type Tracking } from "./trackedAs";

const zip = { platform: "windows", app_key: "win:7-Zip" };
const link: AppLink = { ...zip, source_id: "s1", tracked_name: "7-Zip", package_id: "7zip.7zip", feed_name: "winget community", newest_approved: "26.06", devices: 1 };
const pkg = { feed_id: "f1", feed_name: "winget community", package_id: "7zip.7zip", name: "7-Zip", version: "26.06", score: 100, certainty: "sure" as const, source_id: null, blocked: null };

function cell(over: Partial<Tracking>, app = zip): string {
  const tracking: Tracking = { links: [], matches: null, busy: "", msg: null, work: async () => undefined, track: async () => undefined, reload: () => undefined, ...over };
  return renderToStaticMarkup(<TrackedAs app={app} tracking={tracking} onLink={() => undefined} approved={(l) => l.newest_approved} />);
}
const matched = (package_: InstalledMatch["package"]) => new Map([[appRef(zip), { ...zip, package: package_, catalog: null }]]);

describe("tracked as", () => {
  it("links to the tracked app and offers nothing more", () => {
    const html = cell({ links: [link], matches: matched(pkg) });
    expect(html).toContain("#/app-update/s1");
    expect(html).toContain("26.06");
    expect(html).not.toContain("<button");
  });

  it("offers Track for a package a feed has, Link for one that is tracked", () => {
    expect(cell({ matches: matched(pkg) })).toContain(">Track<");
    expect(cell({ matches: matched({ ...pkg, source_id: "s1" }) })).toContain(">Link<");
  });

  it("never offers to track a blocked package", () => {
    const html = cell({ matches: matched({ ...pkg, blocked: "7zip.*" }) });
    expect(html).toContain("Blocked");
    expect(html).not.toContain(">Track<");
  });

  it("searches the feeds when nothing fits, on Windows and Linux only", () => {
    expect(cell({})).toContain("Link to package");
    expect(cell({}, { platform: "android", app_key: "org.mozilla.firefox" })).not.toContain("<button");
  });

  it("only says what the app is where the row has buttons of its own", () => {
    const tracking: Tracking = { links: [], matches: matched(pkg), busy: "", msg: null, work: async () => undefined, track: async () => undefined, reload: () => undefined };
    const html = renderToStaticMarkup(<TrackedAs app={zip} tracking={tracking} approved={() => null} />);
    expect(html).toContain("Looks like");
    expect(html).not.toContain("<button");
    expect(renderToStaticMarkup(<TrackedAs app={zip} tracking={{ ...tracking, matches: null }} approved={() => null} />)).toContain("—");
  });
});
