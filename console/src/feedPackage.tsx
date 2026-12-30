// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// How an app's package shows: an app tracked from a feed has the catalog identifier
// "feed:<feed id>:<package>" (mdm-api app_updates.rs), which people see as the package and the feed's name.
import { t } from "./i18n";

interface Identified {
  identifier: string;
  sources?: { feed_id: string; feed_name: string; package_id: string; portable?: boolean }[];
}

/** The package and the name of the feed it comes from (none for uploads and Google Play apps; null
 * when the feed is no longer tracked, so its name isn't known here). */
export function feedPackage(a: Identified): { pkg: string; feed?: string | null } {
  const m = /^feed:([0-9a-f-]{36}):(.+)$/i.exec(a.identifier);
  if (!m) return { pkg: a.identifier };
  const s = a.sources?.find((x) => x.feed_id.toLowerCase() === m[1].toLowerCase());
  return { pkg: s?.package_id ?? m[2], feed: s?.feed_name ?? null };
}

/** What a person can search an app's package by: the package and the feed's name, never the feed's ID. */
export function packageText(a: Identified): string {
  const { pkg, feed } = feedPackage(a);
  return feed ? `${pkg} ${feed}` : pkg;
}

/** Marks a portable version: a zip file or a single program, without an installer. */
export function PortableTag() {
  return (
    <span className="tag" title={t("A portable version: a zip file or a single program, without an installer.")}>
      {t("Portable")}
    </span>
  );
}

/** Whether a tracked app comes without an installer: its versions do, or its package says so. */
export function isPortable(a: Identified): boolean {
  return !!a.sources?.some((s) => s.portable || /.[.-]portable$/i.test(s.package_id));
}

/** An app's package and feed, e.g. "htop · Debian 12 main"; the full identifier is in the tooltip. */
export function PackageName({ app }: { app: Identified }) {
  const { pkg, feed } = feedPackage(app);
  return (
    <span title={feed === undefined ? undefined : app.identifier}>
      <span className="mono">{pkg}</span>
      {feed !== undefined && <span className="muted"> · {feed ?? t("feed no longer tracked")}</span>}
      {isPortable(app) && <PortableTag />}
    </span>
  );
}
