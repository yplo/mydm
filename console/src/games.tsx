// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps, Games (docs/design/games-inventory.md): games installed through launchers and stores across the
// fleet, the devices that have one, and blocking one through an app control list.
import { Fragment, useEffect, useState } from "react";
import { Gamepad2, Search, ShieldBan, X } from "lucide-react";
import { api } from "./api";
import type { AppList } from "./appControl";
import { t, tn } from "./i18n";
import { Pager } from "./pager";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { LAUNCHER_IDS, launcherLabel, usePageSize } from "./readable";
import { Empty, Note, Platforms, platformLabel, Section } from "./ui";
import { useKept, useKeptOffset, useKeptText, useLastPage } from "./place";

export interface GameRow {
  platform: string;
  launcher: string;
  id: string;
  name: string;
  app_key?: string | null;
  devices: number;
  paths: string[];
}

export interface LauncherRow {
  platform: string;
  id: string;
  app_key?: string | null;
  devices: number;
  unreadable: number;
}

interface Answer {
  items: GameRow[];
  total: number;
  devices: number;
  reporting: number;
  launchers: LauncherRow[];
}

/** What **Block** can add to a list: `label` for the person, `entry` for `POST /app-lists/{id}/entries`. */
export interface BlockChoice {
  key: string;
  label: string;
  entry: Record<string, unknown>;
}

/**
 * The rules that stop a game: its package on Android, else each folder it is in and its launcher. A
 * folder in somebody's home (`~`) has another address for every person, so no rule can name it.
 */
export function blockChoices(g: GameRow, launchers: LauncherRow[]): BlockChoice[] {
  const app = (key: string, name: string) => ({ app_key: key, name, source: "inventory" });
  if (g.platform === "android") return g.app_key ? [{ key: g.app_key, label: g.app_key, entry: app(g.app_key, g.name) }] : [];
  const sep = g.platform === "windows" ? "\\" : "/";
  const folders = g.paths
    .filter((p) => !p.startsWith("~") && !p.includes(".."))
    .map((p) => (p.endsWith(sep) ? p : p + sep))
    .map((path) => ({ key: path, label: path, entry: { match: { kind: "path", path }, name: g.name, source: "inventory" } }));
  const l = launchers.find((x) => x.platform === g.platform && x.id === g.launcher && x.app_key);
  const name = launcherLabel(g.launcher);
  return l ? [...folders, { key: "launcher", label: t("The launcher {name}, which also stops new installs", { name }), entry: app(l.app_key as string, name) }] : folders;
}

function BlockGame({ game, launchers, onClose }: { game: GameRow; launchers: LauncherRow[]; onClose: () => void }) {
  const [lists] = useLoad<AppList[]>("/app-lists");
  const fitting = (lists ?? []).filter((l) => l.kind === "block" && l.platform === game.platform);
  const choices = blockChoices(game, launchers);
  const [list, setList] = useState("");
  // The launcher is everybody's, so it is never ticked for the admin.
  const [picked, setPicked] = useState<string[]>(choices.map((c) => c.key).filter((k) => k !== "launcher"));
  const [msg, setMsg] = useState<Flash>(null);
  const [busy, setBusy] = useState(false);
  const target = list || fitting[0]?.id || "";
  const add = async () => {
    setBusy(true);
    try {
      let added = 0;
      for (const c of choices.filter((x) => picked.includes(x.key))) {
        const r = await api.post<{ created: boolean }>(`/app-lists/${target}/entries`, c.entry);
        if (r.created) added++;
      }
      setMsg(added ? tn(added, "Added {n} entry. Publish the list to send it to devices.", "Added {n} entries. Publish the list to send them to devices.") : t("The list has it already."));
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={t("Block {name}", { name: game.name })} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{t("Block {name}", { name: game.name })}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        {choices.length === 0 ? (
          <Note>{t("Devices reported nothing a rule could name: the game is in people's home folders, and its launcher isn't in the app list. Block the launcher under App control instead.")}</Note>
        ) : lists && fitting.length === 0 ? (
          <Note>{t("There is no block list for {platform} yet. Make one under App control first.", { platform: platformLabel(game.platform) })}</Note>
        ) : (
          <>
            <label className="field">
              <span className="label">{t("Block list")}</span>
              <select value={target} onChange={(e) => setList(e.target.value)}>
                {fitting.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.name}
                  </option>
                ))}
              </select>
            </label>
            {choices.map((c) => (
              <label key={c.key} className="check">
                <input type="checkbox" checked={picked.includes(c.key)} onChange={(e) => setPicked(e.target.checked ? [...picked, c.key] : picked.filter((k) => k !== c.key))} />{" "}
                <span className={c.key === "launcher" ? undefined : "mono"}>{c.label}</span>
              </label>
            ))}
            {game.platform !== "android" && <p className="hint">{t("A folder rule follows the place, not the game: people who can write to another folder can move the game there. Blocking the launcher also stops new installs.")}</p>}
            <div className="row">
              <button className="primary" disabled={busy || !target || picked.length === 0} onClick={add}>
                <ShieldBan size={16} aria-hidden="true" /> {t("Add to block list")}
              </button>
              <a href="#/apps/control">{t("App control")}</a>
            </div>
          </>
        )}
        <Msg msg={msg} />
      </div>
    </div>
  );
}

function Holders({ game }: { game: GameRow }) {
  const q = new URLSearchParams({ platform: game.platform, launcher: game.launcher, id: game.id });
  const [r, err] = useLoad<{ items: { device_id: string; hostname?: string | null; path?: string | null }[] }>(`/games/devices?${q}`);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!r) return <p className="muted">{t("Loading…")}</p>;
  return (
    <ul className="plain">
      {r.items.map((d, i) => (
        <li key={i}>
          <a href={`#/device/${d.device_id}`}>{d.hostname || d.device_id}</a> {d.path && <span className="muted small-text mono">{d.path}</span>}
        </li>
      ))}
    </ul>
  );
}

/** Apps, Games. */
export function GamesPage({ can }: { can: (perm: string) => boolean }) {
  const [groups] = useLoad<{ id: string; name: string }[]>("/device-groups");
  const [group, setGroup] = useKept("games.group", "", groups && ["", ...groups.map((g) => g.id)]);
  const [launcher, setLauncher] = useKept("games.launcher", "");
  const [q, setQ] = useKeptText("games");
  const [search, setSearch] = useState(q.trim());
  const [limit, setLimit] = usePageSize("games");
  const [offset, setOffset] = useKeptOffset("games", limit);
  const [open, setOpen] = useState("");
  const [blocking, setBlocking] = useState<GameRow | null>(null);
  useEffect(() => {
    if (q.trim() === search) return;
    const timer = setTimeout(() => {
      setSearch(q.trim());
      setOffset(0);
    }, 300);
    return () => clearTimeout(timer);
  }, [q]);
  const p = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (group) p.set("device_group_id", group);
  if (launcher) p.set("launcher", launcher);
  if (search) p.set("q", search);
  const [data, err] = useLoad<Answer>(`/games?${p}`);
  useLastPage(data?.total, offset, limit, setOffset);
  const unreadable = (data?.launchers ?? []).filter((l) => l.unreadable > 0);
  const known = [...new Set([...LAUNCHER_IDS, ...(data?.launchers ?? []).map((l) => l.id)])];
  const silent = data ? data.devices - data.reporting : 0;
  const key = (g: GameRow) => `${g.platform}:${g.launcher}:${g.id}`;
  return (
    <Section title={t("Games on devices")} icon={Gamepad2}>
      <p className="hint">{t("Games installed through Steam, Epic Games, GOG, the Xbox app and Android, as devices report them. Personal phones never report games.")}</p>
      {err && <Note tone="bad">{err}</Note>}
      {data && data.reporting === 0 ? (
        <Empty icon={Gamepad2}>
          {t("No device reports games.")} {can("setting.edit") && <a href="#/settings/agent_timing">{t("Turn on Report installed games in the settings")}</a>}
        </Empty>
      ) : (
        <>
          <div className="row">
            <div className="searchbox">
              <Search size={16} aria-hidden="true" />
              <input className="search" placeholder={t("Search games")} value={q} maxLength={100} onChange={(e) => setQ(e.target.value)} />
            </div>
            <select aria-label={t("Device group")} value={group} onChange={(e) => (setGroup(e.target.value), setOffset(0))}>
              <option value="">{t("All groups")}</option>
              {(groups ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            <select aria-label={t("Launcher")} value={launcher} onChange={(e) => (setLauncher(e.target.value), setOffset(0))}>
              <option value="">{t("All launchers")}</option>
              {known.map((l) => (
                <option key={l} value={l}>
                  {launcherLabel(l)}
                </option>
              ))}
            </select>
          </div>
          {silent > 0 && <p className="muted small-text">{tn(silent, "{n} device doesn't report games; what it has is unknown.", "{n} devices don't report games; what they have is unknown.")}</p>}
          {unreadable.map((l) => (
            <Note key={l.platform + l.id}>
              {tn(l.unreadable, "{launcher} is installed on {n} {platform} device where its list of games could not be read.", "{launcher} is installed on {n} {platform} devices where its list of games could not be read.", { launcher: launcherLabel(l.id), platform: platformLabel(l.platform) })}
            </Note>
          ))}
          {data && data.items.length === 0 ? (
            <Empty icon={Gamepad2}>{t("No games found.")}</Empty>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("Game")}</th>
                    <th>{t("Launcher")}</th>
                    <th>{t("Platform")}</th>
                    <th>{t("Devices")}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {(data?.items ?? []).map((g) => (
                    <Fragment key={key(g)}>
                      <tr>
                        <td>
                          <strong>{g.name}</strong>
                          {g.paths[0] && <div className="muted small-text mono">{g.paths[0]}</div>}
                        </td>
                        <td>{launcherLabel(g.launcher)}</td>
                        <td>
                          <Platforms list={[g.platform]} />
                        </td>
                        <td>
                          <button className="link" aria-expanded={open === key(g)} onClick={() => setOpen(open === key(g) ? "" : key(g))}>
                            {tn(g.devices, "{n} device", "{n} devices")}
                          </button>
                        </td>
                        <td>
                          {can("app_control.manage") && (
                            <button onClick={() => setBlocking(g)}>
                              <ShieldBan size={16} aria-hidden="true" /> {t("Block")}
                            </button>
                          )}
                        </td>
                      </tr>
                      {open === key(g) && (
                        <tr>
                          <td colSpan={5}>
                            <Holders game={g} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data && <Pager offset={offset} limit={limit} total={data.total} onOffset={setOffset} onLimit={setLimit} />}
        </>
      )}
      {blocking && <BlockGame game={blocking} launchers={data?.launchers ?? []} onClose={() => setBlocking(null)} />}
    </Section>
  );
}
