// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps > Updates, "Behind the approved version": the apps device groups still have in an older
// version than the newest approved one, and updating all of them or the ticked ones at once.
import { useState } from "react";
import { Send, Users } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Note, ObjLink, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { movable, reach, rowKey, selectable, type OutdatedApp } from "./outdated";
import { Paged } from "./readable";
import { pickRows, SelectionBar, type Picked } from "./selection";
import { batches } from "./versionDecision";

interface UpdateOut {
  moved: { source_id: string; group_id: string }[];
  skipped: { reason: string }[];
}

function heldText(r: OutdatedApp): string {
  if (r.held === "pinned") return t("Pinned to {version}", { version: r.held_detail ?? "" });
  return t("Rollout paused");
}

/** `stamp` changes when the page loaded its apps again, so this list follows. */
export function OutdatedApps({ stamp, onChanged }: { stamp: unknown; onChanged: () => void }) {
  const [data, err, reload] = useLoad<{ items: OutdatedApp[] }>("/app-updates/outdated", [stamp]);
  const [picked, setPicked] = useState<Picked<OutdatedApp>>(new Map());
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const rows = data?.items ?? [];
  // Ticked rows as they are now; one that has moved meanwhile is gone.
  const chosen = rows.filter((r) => picked.has(rowKey(r)));
  const all = movable(rows);
  const update = async (go: OutdatedApp[]) => {
    const { apps, groups } = reach(go);
    const ask = [
      tn(apps, "Update {n} app to its newest approved version?", "Update {n} apps to their newest approved versions?"),
      tn(groups, "The devices of {n} device group install it within their update schedule.", "The devices of {n} device groups install them within their update schedule."),
    ].join(" ");
    if (!window.confirm(ask)) return;
    setBusy(true);
    try {
      let moved = 0;
      let skipped = 0;
      // Always the rows on screen, with the version each showed, also for all of them.
      for (const b of batches(go, 2000)) {
        const r = await api.post<UpdateOut>("/app-updates/update", { items: b.map((x) => ({ source_id: x.source_id, group_id: x.group_id, version: x.newest_version })) });
        moved += new Set(r.moved.map((m) => `${m.source_id} ${m.group_id}`)).size;
        skipped += r.skipped.length;
      }
      setPicked(new Map());
      setMsg([tn(moved, "{n} update rolled out.", "{n} updates rolled out."), skipped > 0 && tn(skipped, "{n} was left as it is, because it changed meanwhile.", "{n} were left as they are, because they changed meanwhile.")].filter(Boolean).join(" "));
    } catch (e) {
      setMsg(fail(e));
    }
    setBusy(false);
    reload();
    onChanged();
  };
  // Nothing behind and nothing to say: the page stays short.
  if (!err && !msg && rows.length === 0) return null;
  return (
    <Section
      title={t("Behind the approved version")}
      icon={Users}
      actions={
        <>
          <button className="primary" disabled={busy || !chosen.length} onClick={() => update(chosen)}>
            <Send size={16} aria-hidden="true" /> {t("Update selected")} {chosen.length || ""}
          </button>
          <button disabled={busy || !all.length} onClick={() => update(all)}>
            {t("Update all")} {all.length || ""}
          </button>
        </>
      }
    >
      <p className="hint">{t("Device groups whose policies hold an app in an older version than the newest approved one. Update all leaves out groups pinned to a version and apps whose rollout is paused.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      <Msg msg={msg} />
      <Paged rows={rows} list="outdatedApps">
        {(page) => {
          const open = page.filter(selectable);
          return (
            <>
              <SelectionBar count={chosen.length} onPage={page.filter((r) => picked.has(rowKey(r))).length} onClear={() => setPicked(new Map())} />
              {page.length > 0 && (
                <table>
                  <thead>
                    <tr>
                      <th>
                        <input
                          type="checkbox"
                          aria-label={t("Select all on this page")}
                          disabled={!open.length}
                          checked={open.length > 0 && open.every((r) => picked.has(rowKey(r)))}
                          onChange={(e) => setPicked(pickRows(picked, open, rowKey, e.target.checked))}
                        />
                      </th>
                      <th>{t("App")}</th>
                      <th>{t("Device group")}</th>
                      <th>{t("In the policy")}</th>
                      <th>{t("Newest approved")}</th>
                      <th>{t("Rollout")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.map((r) => (
                      <tr key={rowKey(r)}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={t("Select {name} in {group}", { name: r.name, group: r.group_name })}
                            disabled={!selectable(r)}
                            checked={picked.has(rowKey(r))}
                            onChange={(e) => setPicked(pickRows(picked, [r], rowKey, e.target.checked))}
                          />
                        </td>
                        <td>
                          <a href={`#/app-update/${r.source_id}`}>
                            <strong>{r.name}</strong>
                          </a>
                          <div className="muted small-text">{r.feed_name}</div>
                        </td>
                        <td><ObjLink kind="group" id={r.group_id}>{r.group_name}</ObjLink></td>
                        <td className="mono nowrap">{r.current_version ?? "—"}</td>
                        <td className="mono nowrap">{r.newest_version}</td>
                        <td>
                          {r.rollout === "automatic" ? t("Automatic") : t("Manual")}
                          {r.held && (
                            <div title={r.held === "paused" ? r.held_detail : undefined}>
                              <Status value="pending" label={heldText(r)} />
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          );
        }}
      </Paged>
    </Section>
  );
}
