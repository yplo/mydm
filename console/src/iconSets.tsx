// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The App Store icon set picker (`x-editor: "icon_set"`, mdm.agent_ui@1 `store_icons`; owner,
// 5 Dec 2026): one card per set with sample icons from the server's bundled sets
// (GET /api/v1/store-icons/{set}/{kind}, mdm_core::store_icons). The words come from the schema.

import { useEffect, useState } from "react";
import { fetchBlob, type JsonSchema } from "./api";
import { enumLabel } from "./schemaForm";
import { t } from "./i18n";

/** Sample kinds shown on each card. */
const SAMPLE = ["store", "notification", "message", "office", "compliant", "warning"];
/** "Automatic" shows one icon from each set. */
const AUTO_SAMPLE: [string, string][] = [
  ["windows7", "office"],
  ["metro", "development"],
  ["windows11", "graphics"],
  ["ios", "media"],
  ["ios_classic", "games"],
  ["material", "internet"],
  ["gnome", "store"],
  ["kde", "settings"],
  ["win31", "office"],
  ["comic", "store"],
  ["wacky", "delete"],
  ["blocks", "games"],
  ["cubie", "store"],
];

const cache = new Map<string, Promise<string>>();

/** An object URL for a bundled icon, fetched once per page. */
function iconUrl(set: string, kind: string): Promise<string> {
  const key = `${set}/${kind}`;
  let p = cache.get(key);
  if (!p) {
    p = fetchBlob(`/store-icons/${set}/${kind}`).then((b) => URL.createObjectURL(b));
    cache.set(key, p);
  }
  return p;
}

function Icon({ set, kind }: { set: string; kind: string }) {
  const [src, setSrc] = useState<string>();
  useEffect(() => {
    let live = true;
    iconUrl(set, kind)
      .then((u) => live && setSrc(u))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [set, kind]);
  return src ? <img src={src} alt="" width={36} height={36} /> : <span className="icon-set-blank" />;
}

/** A built-in set's package (`.mdmicons`), the starting point of an own package. */
async function downloadPack(set: string) {
  const b = await fetchBlob(`/store-icons/packs/${set}`);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(b);
  a.download = `mydm-icons-${set}.mdmicons`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

export function IconSetPicker({
  label,
  schema,
  value,
  onChange,
}: {
  label: React.ReactNode;
  schema: JsonSchema;
  value: unknown;
  onChange: (v: string) => void;
}) {
  const options = (schema.enum ?? []).map(String);
  const current = typeof value === "string" ? value : String(schema.default ?? "auto");
  return (
    <div className="icon-set-picker">
      {label}
      <div className="icon-set-cards" role="radiogroup">
        {options.map((o) => {
          const sample: [string, string][] = o === "auto" ? AUTO_SAMPLE : SAMPLE.map((k) => [o, k]);
          return (
            <div key={o} className="icon-set-slot">
              <button
                type="button"
                role="radio"
                aria-checked={current === o}
                className={current === o ? "icon-set-card selected" : "icon-set-card"}
                onClick={() => onChange(o)}
              >
                <span className="icon-set-icons">
                  {sample.map(([s, k]) => (
                    <Icon key={`${s}/${k}`} set={s} kind={k} />
                  ))}
                </span>
                <span className="icon-set-name">{enumLabel(schema, o)}</span>
              </button>
              {o !== "auto" && (
                <button type="button" className="link icon-set-download" onClick={() => void downloadPack(o)}>
                  {t("Download as a package")}
                </button>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
