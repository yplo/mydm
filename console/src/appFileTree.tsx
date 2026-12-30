// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// On an app's page: its files over all devices as one folder tree, each with the versions devices have and what
// approves them (docs/design/app-provenance-tracing.md, "Approved files"). The same data as App control's list.
import { FolderTree } from "lucide-react";
import { useLoad } from "./pages";
import { Note, Section, Status } from "./ui";
import { t, tn } from "./i18n";
import { fileTree, type TreeNode } from "./fileTree";
import { installedBy, signerText } from "./provenance";
import { byText, searchFiles, type AppFile, type AppFiles } from "./appFiles";
import { useKeptText } from "./place";

type Found = AppFile & { path: string };

function Folder({ node, own, checked }: { node: TreeNode<Found>; own: Set<string>; checked: boolean }) {
  return (
    <details open>
      <summary>
        <strong>{node.name}</strong>
        {own.has(node.path.toLowerCase()) && <span className="muted small-text"> · {t("the app's own folder")}</span>}
      </summary>
      <div className="file-tree">
        {node.folders.map((f) => (
          <Folder key={f.path} node={f} own={own} checked={checked} />
        ))}
        {node.files.map(({ name, item }) => (
          <details key={item.path}>
            <summary>
              {name} <span className="muted small-text">{[...new Set(item.builds.map((b) => b.version).filter(Boolean))].join(", ")}</span> {checked && item.builds.some((b) => !b.by) && <Status value="failed" label={byText(null)} />}
            </summary>
            {item.builds.map((b, i) => (
              <div key={i} className="file-tree small-text file-line">
                <strong>{b.version ?? t("Not known")}</strong> · {tn(b.devices, "{n} device", "{n} devices")}
                {checked && <> · {b.by ? t("Approved by: {what}", { what: byText(b.by) }) : byText(null)}</>}
                {b.malware && <Status value="failed" label={t("Malware: {name}", { name: b.malware })} />}
                {b.later && <div>{t("Added or changed after the install")}</div>}
                <div className="muted">{[t("Installed by {who}", { who: installedBy(b.channel) }), signerText(b.signer)].filter(Boolean).join(" · ")}</div>
                {b.sha256 && <div className="mono">SHA-256 {b.sha256}</div>}
              </div>
            ))}
          </details>
        ))}
      </div>
    </details>
  );
}

export function AppFileTree({ appId }: { appId: string }) {
  const [d, err] = useLoad<AppFiles>(`/apps/${appId}/files`);
  const [q, setQ] = useKeptText("appFiles");
  const hits = searchFiles(d?.files ?? [], q).filter((f): f is Found => !!f.path);
  const own = new Set(d?.folders.map((f) => f.path.toLowerCase()));
  return (
    <Section title={t("Files on all devices")} icon={FolderTree} fold={{ id: "app-files", closed: true, attention: !!d?.deviations, summary: d && (d.deviations ? tn(d.deviations, "{n} file isn't approved", "{n} files aren't approved") : d.files.length ? tn(d.files.length, "{n} file", "{n} files") : t("Not reported by any device yet")) }}>
      <p className="hint">{t("The app's programs as your devices report them, merged into one tree. Open a file to see its versions and hashes, and how many devices have each.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {d && d.files.length === 0 && <p className="muted">{t("Not reported by any device yet")}</p>}
      {d && d.files.length > 0 && (
        <>
          {d.deviations > 0 && <Note tone="bad">{t("Some files are not approved by any app list of this app ({lists}). Devices block them where the list is enforced.", { lists: d.lists.join(", ") })}</Note>}
          <input type="search" aria-label={t("Search by path, version, hash or signer")} placeholder={t("Search by path, version, hash or signer")} value={q} onChange={(e) => setQ(e.target.value)} />
          {hits.length === 0 && <p className="muted">{t("No file matches.")}</p>}
          {fileTree(hits).map((n) => (
            <Folder key={n.path} node={n} own={own} checked={d.lists.length > 0} />
          ))}
          <p className="muted small-text">
            {tn(d.devices, "Reported by {n} device.", "Reported by {n} devices.")} {d.more_files && t("The app has more files than are listed here.")}
          </p>
        </>
      )}
    </Section>
  );
}
