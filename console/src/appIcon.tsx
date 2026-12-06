// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// An app's icon from the catalog (GET /api/v1/apps/{id}/icon, copied from its feed by staging).
// Fetched with the session's token (an <img src> can't send it) and shown from a blob URL.

import { useEffect, useState } from "react";
import { AppWindow } from "lucide-react";
import { getToken } from "./api";

const cache = new Map<string, Promise<string | null>>();

function load(appId: string, sha: string): Promise<string | null> {
  const key = `${appId}:${sha}`;
  let p = cache.get(key);
  if (!p) {
    const token = getToken();
    p = fetch(`/api/v1/apps/${appId}/icon`, { headers: token ? { Authorization: `Bearer ${token}` } : {} }) // i18n-ignore
      .then((r) => (r.ok ? r.blob() : null))
      .then((b) => (b && b.type.startsWith("image/") ? URL.createObjectURL(b) : null))
      .catch(() => null);
    cache.set(key, p);
  }
  return p;
}

/** The app's icon, or a generic one when it has none (`sha` = `icon_sha256`). */
export function AppIcon({ appId, sha, size = 20 }: { appId: string; sha?: string | null; size?: number }) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setUrl(null);
    if (sha) load(appId, sha).then((u) => live && setUrl(u));
    return () => {
      live = false;
    };
  }, [appId, sha]);
  return url ? (
    <img className="app-icon" src={url} width={size} height={size} alt="" />
  ) : (
    <AppWindow size={size} aria-hidden="true" />
  );
}
