// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps > Add apps: a zip file or a single program that needs no installer. The server lists its
// programs; the person picks the folder, the commands and the Start menu entries, and gets a
// windows.archive_app@1 value (docs/design/archive-apps-and-script-packages.md).
import { useState } from "react";
import { FileArchive } from "lucide-react";
import { api } from "./api";
import { archiveValue, below, twice, type Row } from "./archiveApps";
import { t, tj, tn } from "./i18n";
import { fail, Msg, type Flash } from "./pages";
import { JsonToggle } from "./readable";
import { Note, Platforms, Section } from "./ui";

type Uploaded = { files: number; programs: { path: string; name: string }[]; folders: string[]; setting: Record<string, unknown> };

export function ArchiveUpload() {
  const [msg, setMsg] = useState<Flash>(null);
  const [res, setRes] = useState<Uploaded | null>(null);
  const [base, setBase] = useState<Record<string, unknown>>({});
  const [root, setRoot] = useState("");
  const [rows, setRows] = useState<Row[]>([]);

  const upload = async (file: File | undefined) => {
    if (!file) return;
    setRes(null);
    setMsg(t("Uploading {name}…", { name: file.name }));
    try {
      const r = await api.upload<Uploaded>("/apps/archive", file, { "X-Filename": file.name.replace(/[^ -~]/g, "_") });
      const start = String(r.setting.root ?? "");
      const commands = (r.setting.commands ?? []) as { path: string }[];
      setBase(r.setting);
      setRoot(start);
      setRows(r.programs.map((p) => ({ path: start ? `${start}/${p.path}` : p.path, name: p.name, command: commands.some((c) => c.path === p.path), shortcut: false })));
      setRes(r);
      setMsg(t("Uploaded {name}.", { name: file.name }));
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const change = (path: string, c: Partial<Row>) => setRows((rs) => rs.map((r) => (r.path === path ? { ...r, ...c } : r)));
  const text = (key: string) => ({ value: String(base[key] ?? ""), onChange: (e: { target: { value: string } }) => setBase((b) => ({ ...b, [key]: e.target.value })) });
  const double = twice(rows, root);
  const shown = rows.filter((r) => below(r.path, root) !== null);

  return (
    <Section title={<>{t("Apps without an installer")} <Platforms list={["windows"]} /></>} icon={FileArchive}>
      <p className="hint">
        {tj("Upload a zip file or a single program (.exe) that needs no installer. Devices check it, unpack it into Program Files themselves and make its programs available by name; nothing in it is run. Add the value below to a policy as a {type} setting.", { type: <span className="mono">windows.archive_app@1</span> })}
      </p>
      <label className="field">
        <span className="label">{t("Upload a zip file or program")}</span>
        <input type="file" accept=".zip,.exe" onChange={(e) => upload(e.target.files?.[0])} />
      </label>
      {res && (
        <>
          <p className="small-text">{tn(res.files, "{n} file", "{n} files")}</p>
          <label className="field">
            <span className="label">{t("Name")}</span>
            <input maxLength={100} {...text("name")} />
          </label>
          <label className="field">
            <span className="label">{t("Version")}</span>
            <input maxLength={64} {...text("version")} />
          </label>
          <label className="field">
            <span className="label">
              {t("Folder on the PC")}
              <small className="hint">{t("Below C:\\Program Files\\MyDM Apps. Keep it once devices have the app.")}</small>
            </span>
            <input maxLength={64} pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" {...text("folder")} />
          </label>
          {res.setting.kind === "zip" && (
            <label className="field">
              <span className="label">{t("Folder inside the zip")}</span>
              <select value={root} onChange={(e) => setRoot(e.target.value)}>
                <option value="">{t("The whole zip")}</option>
                {res.folders.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </select>
            </label>
          )}
          {shown.length === 0 ? (
            <Note tone="bad">{t("This folder holds no program.")}</Note>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("Program")}</th>
                    <th>{t("Name")}</th>
                    <th>{t("Command")}</th>
                    <th>{t("Start menu")}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.path}>
                      <td className="mono">{below(r.path, root)}</td>
                      <td>
                        <input aria-label={t("Name of {program}", { program: r.path })} maxLength={60} value={r.name} onChange={(e) => change(r.path, { name: e.target.value })} />
                      </td>
                      <td>
                        <input type="checkbox" aria-label={t("Command for {program}", { program: r.path })} checked={r.command} onChange={(e) => change(r.path, { command: e.target.checked })} />
                      </td>
                      <td>
                        <input type="checkbox" aria-label={t("Start menu entry for {program}", { program: r.path })} checked={r.shortcut} onChange={(e) => change(r.path, { shortcut: e.target.checked })} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {double.length > 0 && <Note tone="bad">{t("Two programs have the same command name: {names}. Rename or untick one.", { names: double.join(", ") })}</Note>}
          <JsonToggle value={archiveValue(base, root, rows)} name="setting" pageKey="archiveSetting" />
        </>
      )}
      <Msg msg={msg} />
    </Section>
  );
}
