// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// App control, "Approved files" (docs/design/app-provenance-tracing.md): for each app of an app list the file paths
// tied to it, with version, hash and what approves them, and a warning for files nothing approves.

import { useState } from "react";
import { FileCheck, FolderCheck } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { InnerLink, Empty, Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { usePaged } from "./readable";
import { signerText } from "./provenance";
import { byText, isOpen, searchFiles, type Allowed, type AppFile } from "./appFiles";
import { describeRule } from "./appControl";
import { Copyable } from "./copyField";
import { useKeptFlag, useKeptText } from "./place";

const FIRST = 5;

type Decide = (files: string[], state: "approved" | "refused") => void;

function FileLine({ f, decide }: { f: AppFile; decide?: Decide }) {
  return (
    <div className="small-text file-line">
      <span className="mono">{f.path ?? t("Path not known")}</span>
      {f.builds.map((b, i) => (
        <div key={i} className="file-tree">
          {b.by ? byText(b.by) : <Status value={b.refused ? "retired" : "failed"} label={b.refused ? t("refused") : byText(b.by)} />}
          {b.malware && <Status value="failed" label={t("Malware: {name}", { name: b.malware })} />}
          {b.later && <span> · {t("Added or changed after the install")}</span>}
          <span className="muted"> · {[b.version ? t("Version {version}", { version: b.version }) : "", signerText(b.signer), tn(b.devices, "{n} device", "{n} devices")].filter(Boolean).join(" · ")}</span>
          {b.sha256 && <div className="mono muted">SHA-256 <Copyable quiet="touch" value={b.sha256} what="SHA-256" /></div>}
          {!b.by && b.sha256 && decide && (
            <div className="row">
              <button type="button" onClick={() => decide([b.sha256!], "approved")}>
                {t("Approve")}
              </button>
              {!b.refused && (
                <button type="button" onClick={() => decide([b.sha256!], "refused")}>
                  {t("Refuse")}
                </button>
              )}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

interface ListRow {
  id: string;
  name: string;
  platform: string;
  kind: string;
}

/** `#/apps/control/files[/<list>]` */
export function ApprovedFiles({ listId, go }: { listId?: string; go: (r: string) => void }) {
  const [lists, err] = useLoad<ListRow[]>("/app-lists");
  if (err) return <Note tone="bad">{err}</Note>;
  if (!lists) return null;
  const list = lists.find((l) => l.id === listId) ?? lists.find((l) => l.kind === "allow") ?? lists[0];
  if (!list) return <Empty icon={FileCheck}>{t("No lists yet.")}</Empty>;
  return (
    <Section title={t("Approved files")} icon={FolderCheck}>
      <p className="hint">{t("The files of each app on a list, as your devices report them, and what approves each: the folder, the file's hash, the signer or the package. A file name alone never approves anything.")}</p>
      <div className="row">
        <select aria-label={t("App list")} value={list.id} onChange={(e) => go(`apps/control/files/${e.target.value}`)}>
          {lists.map((l) => (
            <option key={l.id} value={l.id}>
              {l.name}
            </option>
          ))}
        </select>
        <a href={`#/apps/control/list/${list.id}`}>{t("Edit this list")}</a>
      </div>
      <Files key={list.id} list={list} />
    </Section>
  );
}

function Files({ list }: { list: ListRow }) {
  const [data, err, reload] = useLoad<{ items: Allowed[] }>(`/app-lists/${list.id}/files`);
  const [q, setQ] = useKeptText("approvedFiles");
  const [only, setOnly] = useKeptFlag("approvedFiles.open");
  const [msg, setMsg] = useState<Flash>(null);
  const decideFor = (e: Allowed): Decide | undefined =>
    e.app_id && list.kind === "allow" && e.action === "allow"
      ? async (files, state) => {
          try {
            await api.post(`/app-lists/${list.id}/files`, { app_id: e.app_id, files, state });
            setMsg(state === "approved" ? t("Added to the list. Publish the list, and the policies that use it, so devices allow the files.") : t("Refused. Devices keep blocking the file where the list is enforced."));
            reload();
          } catch (x) {
            setMsg(fail(x));
          }
        }
      : undefined;
  const typed = q.trim().toLowerCase();
  const found = (data?.items ?? [])
    .filter((e) => !only || e.deviations > 0)
    .map((e) => {
      const named = e.name.toLowerCase().includes(typed) || e.rules.some((r) => describeRule(r).toLowerCase().includes(typed));
      const files = named ? e.files : searchFiles(e.files, q);
      return { e, named, files: only ? files.map((f) => ({ ...f, builds: f.builds.filter(isOpen) })).filter((f) => f.builds.length) : files };
    })
    .filter((x) => x.named || x.files.length > 0);
  const paged = usePaged(found, "approvedFiles");
  if (err) return <Note tone="bad">{err}</Note>;
  if (!data) return null;
  if (data.items.length === 0) return <Empty icon={FileCheck}>{t("This list has no entries.")}</Empty>;
  const odd = data.items.filter((e) => e.deviations > 0).length;
  return (
    <>
      <Msg msg={msg} />
      {odd > 0 && <Note tone="bad">{tn(odd, "{n} app has files no entry approves. Devices block them where the list is enforced.", "{n} apps have files no entry approves. Devices block them where the list is enforced.")}</Note>}
      <div className="row">
        <input type="search" aria-label={t("Search by app, path, hash or signer")} placeholder={t("Search by app, path, hash or signer")} value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="inline">
          <input type="checkbox" checked={only} onChange={(e) => setOnly(e.target.checked)} /> {t("Only files not approved")}
        </label>
      </div>
      {found.length === 0 ? (
        <Empty icon={FileCheck}>{t("Nothing on this list matches.")}</Empty>
      ) : (
        <>
          <table>
            <thead>
              <tr>
                <th>{t("App")}</th>
                <th>{t("Files")}</th>
              </tr>
            </thead>
            <tbody>
              {paged.page.map(({ e, files }, n) => (
                <tr key={e.app_id ? e.app_id + e.action : `${e.name} ${n}`}>
                  <td>
                    {e.app_id ? (
                      <InnerLink href={`#/app/${e.app_id}`}>
                        <strong>{e.name}</strong>
                      </InnerLink>
                    ) : (
                      <strong>{e.name}</strong>
                    )}
                    {(e.action === "block" || list.kind === "block") && <Status value="failed" label={t("blocked")} />}
                    {!e.published && <Status value="pending" label={t("changes not published")} />}
                    {e.rules
                      .filter((r) => r.kind !== "hash")
                      .map((r, i) => (
                        <div key={i} className="small-text muted" style={{ overflowWrap: "anywhere" }}>
                          {describeRule(r)}
                          {r.signing_cert_sha256 && <div className="mono">SHA-256 {r.signing_cert_sha256}</div>}
                        </div>
                      ))}
                  </td>
                  <td>
                    {e.folders.map((f) => (
                      <div key={f.path} className="small-text file-line">
                        <span className="mono">{f.path}</span>
                        <div className="file-tree">
                          {f.whole > 0 ? t("Every program in this folder") : t("Only the files that were here after the install")} <span className="muted">· {tn(f.devices, "{n} device", "{n} devices")}</span>
                        </div>
                      </div>
                    ))}
                    {decideFor(e) && e.deviations > 1 && (
                      <button type="button" onClick={() => decideFor(e)!([...new Set(e.files.flatMap((f) => f.builds.filter(isOpen).flatMap((b) => b.sha256 ?? [])))], "approved")}>
                        {tn(e.deviations, "Approve {n} file", "Approve all {n} files")}
                      </button>
                    )}
                    {files.slice(0, FIRST).map((f, i) => (
                      <FileLine key={i} f={f} decide={decideFor(e)} />
                    ))}
                    {files.length > FIRST && (
                      <details>
                        <summary className="small-text">{t("{n} more", { n: files.length - FIRST })}</summary>
                        {files.slice(FIRST).map((f, i) => (
                          <FileLine key={i} f={f} decide={decideFor(e)} />
                        ))}
                      </details>
                    )}
                    {e.files.length === 0 && e.app_id && list.platform !== "android" && <div className="muted small-text">{t("Not reported by any device yet")}</div>}
                    {e.more_files && <div className="muted small-text">{t("The app has more files than are listed here.")}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {paged.pager}
        </>
      )}
    </>
  );
}
