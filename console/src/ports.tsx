// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** Listening ports (docs/design/listening-ports.md): the page under Security (groups in training,
 * the exceptions proposed from it, the ports of all devices) and the block on a device's page. */
import { Fragment, useEffect, useState } from "react";
import { DoorOpen, GraduationCap, Radar } from "lucide-react";
import { api } from "./api";
import { fmtDate, fmtDateTime, fmtNumber, t, tn } from "./i18n";
import { Pager } from "./pager";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, InnerLink, Note, Platforms, Section, Status } from "./ui";
import { usePageSize } from "./readable";
import { useKept, useKeptOffset, useKeptText, useLastPage } from "./place";

export interface PortRow {
  platform: string;
  protocol: string;
  port: number;
  dynamic: boolean;
  program?: string | null;
  service?: string | null;
  path?: string | null;
  devices: number;
  new_devices: number;
  closed: number;
  excepted: number;
  first_seen: string;
  flags: string[];
}

export interface PortGroup {
  device_group_id: string | null;
  name: string | null;
  devices: number;
  reporting: number;
  training: number;
  enforcing: number;
  problems: number;
  new_ports: number;
  training_since: string | null;
}

export interface PortRule {
  name: string;
  protocol: string;
  ports?: string[];
  program?: string;
  service?: string;
  remote?: string[];
}

export interface Suggestion {
  platform: string;
  rule: PortRule;
  networks: string[];
  devices: number;
  excepted: number;
  connections: number;
  blocked: number;
  program?: string | null;
  path?: string | null;
  first_day: string;
  last_at: string;
  flags: string[];
}

interface DevicePort {
  device_id: string;
  hostname?: string | null;
  protocol: string;
  port: number;
  dynamic: boolean;
  addresses: string[];
  program?: string | null;
  path?: string | null;
  service?: string | null;
  state?: string | null;
  exception?: string | null;
  first_seen: string;
  is_new: boolean;
  connections: number;
  blocked: number;
  networks: string[];
  last_at?: string | null;
}

export interface PortPerms {
  /** Mark ports as known. */
  review: boolean;
  /** Create the policy with the exceptions. */
  publish: boolean;
  /** Give the policy to the group. */
  assign: boolean;
  /** Close or open a group's ports. */
  close: boolean;
}

const PAGE = 50;

export function portText(p: { protocol: string; port: number; dynamic: boolean }): string {
  return p.dynamic ? t("Changing port ({protocol})", { protocol: p.protocol.toUpperCase() }) : `${p.protocol.toUpperCase()} ${p.port}`;
}

/** Whole days a group has trained: counted from the device that began last. */
export function trainedDays(since: string | null, now = Date.now()): number {
  if (!since) return 0;
  return Math.max(0, Math.floor((now - Date.parse(since)) / 86_400_000));
}

/** Proposals ticked at first: what is in use and not covered, except what an admin should look at twice. */
export function preselected(s: Suggestion): boolean {
  return uncovered(s) && !s.flags.includes("from_internet") && !s.flags.includes("user_folder");
}

/** In use on a device where no exception covers it: closing the ports would stop it. */
export function uncovered(s: Suggestion): boolean {
  return s.excepted < s.devices;
}

export const suggestionKey = (s: Suggestion) => `${s.platform} ${s.rule.protocol} ${s.rule.ports?.join(",")} ${s.rule.service ?? s.rule.program ?? ""}`;

/** The exceptions of the ticked proposals. The same rule from two platforms is written once. */
export function rulesOf(list: Suggestion[], limited: Set<string>): PortRule[] {
  const out = new Map<string, PortRule>();
  for (const s of list) {
    const only = limited.has(suggestionKey(s)) && s.networks.length > 0;
    const { name: _, ...rest } = s.rule;
    const key = JSON.stringify(rest);
    const before = out.get(key);
    if (!before) out.set(key, only ? { ...s.rule, remote: s.networks } : s.rule);
    // Open to everyone on one platform wins; two lists of networks become one.
    else if (!only) out.set(key, s.rule);
    else if (before.remote) out.set(key, { ...before, remote: [...new Set([...before.remote, ...s.networks])] });
  }
  return [...out.values()];
}

function flagText(f: string): string | null {
  const m: Record<string, string> = {
    remote_access: t("Remote access"),
    sensitive: t("Sensitive service"),
    user_folder: t("Runs from a user's folder"),
    from_internet: t("Used from the internet"),
    one_device: t("One device only"),
  };
  return m[f] ?? null;
}

function Flags({ flags }: { flags: string[] }) {
  const shown = flags.map((f) => [f, flagText(f)] as const).filter(([, text]) => text);
  if (shown.length === 0) return null;
  return (
    <span className="chips">
      {shown.map(([f, text]) => (
        <span key={f} className="tag">
          {text}
        </span>
      ))}
    </span>
  );
}

function Program({ p }: { p: { program?: string | null; service?: string | null; path?: string | null } }) {
  const program = p.program === "system" ? t("The system itself") : p.program;
  return (
    <>
      <strong>{program ?? p.service ?? t("Unknown program")}</strong>
      {p.service && p.service !== program && <div className="muted small-text">{p.service}</div>}
      {p.path && <div className="muted small-text mono wrap-any">{p.path}</div>}
    </>
  );
}

// ---- Groups -----------------------------------------------------------------------------------

function groupState(g: PortGroup, days: number): [string, string] {
  if (g.reporting === 0) return ["unknown", t("Not reported yet")];
  if (g.enforcing === g.reporting) return ["done", t("Ports closed")];
  if (g.enforcing > 0) return ["pending", t("Ports closed on {n} of {total}", { n: g.enforcing, total: g.reporting })];
  if (g.training === 0) return ["unknown", t("Not recording")];
  const d = trainedDays(g.training_since);
  return d >= days ? ["done", t("Ready to check")] : ["pending", t("Training: day {n} of {total}", { n: d + 1, total: days })];
}

function Groups({ data, chosen, onChoose }: { data: { items: PortGroup[]; training_days: number }; chosen: string | null; onChoose: (id: string) => void }) {
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Device group")}</th>
          <th>{t("State")}</th>
          <th>{t("Devices reporting")}</th>
          <th>{t("New ports")}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {data.items.map((g) => {
          const [tone, label] = groupState(g, data.training_days);
          return (
            <tr key={g.device_group_id ?? "none"} className={g.device_group_id && g.device_group_id === chosen ? "selected" : undefined}>
              <td>{g.name ? <InnerLink href={`#/groups/${g.device_group_id}`}>{g.name}</InnerLink> : <span className="muted">{t("No group")}</span>}</td>
              <td>
                <Status value={tone} label={label} />
                {g.problems > 0 && <div className="small-text">{tn(g.problems, "{n} device can't do it", "{n} devices can't do it")}</div>}
              </td>
              <td>{t("{n} of {total}", { n: g.reporting, total: g.devices })}</td>
              <td>{g.new_ports > 0 ? <strong>{fmtNumber(g.new_ports)}</strong> : <span className="muted">0</span>}</td>
              <td>
                {g.device_group_id && g.reporting > 0 && (
                  <button type="button" aria-pressed={g.device_group_id === chosen} onClick={() => onChoose(g.device_group_id!)}>
                    {t("Check exceptions")}
                  </button>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

// ---- What training proposes --------------------------------------------------------------------

/** One group: tick the exceptions, make them a policy, then close the other ports. */
function Exceptions({ group, days, perms, onChanged }: { group: PortGroup; days: number; perms: PortPerms; onChanged: () => void }) {
  const id = group.device_group_id!;
  const [data, err, reload] = useLoad<{ items: Suggestion[] }>(`/ports/suggestions?device_group_id=${id}`, [id]);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [limited, setLimited] = useState<Set<string>>(new Set());
  const [assign, setAssign] = useState(perms.assign);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  useEffect(() => {
    if (!data) return;
    setTicked(new Set(data.items.filter(preselected).map(suggestionKey)));
    // Remote access is worth a limit at once; for the rest it is a choice.
    setLimited(new Set(data.items.filter((s) => s.flags.includes("remote_access") && s.networks.length > 0).map(suggestionKey)));
  }, [data]);
  const flip = (set: Set<string>, put: (s: Set<string>) => void, k: string) => {
    const next = new Set(set);
    if (!next.delete(k)) next.add(k);
    put(next);
  };
  const chosen = (data?.items ?? []).filter((s) => ticked.has(suggestionKey(s)));
  const rules = rulesOf(chosen, limited);
  const missing = (data?.items ?? []).filter(uncovered);
  const closing = group.enforcing > 0;

  const create = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const p = await api.post<{ id: string }>("/policies", { name: t("Open ports: {group}", { group: group.name ?? "" }), description: t("Exceptions checked after port training") });
      const v = await api.post<{ version: number }>(`/policies/${p.id}/versions`, { settings: [{ type: "desktop.port_exceptions@1", value: { rules } }] });
      if (assign) {
        const now = await api.get<{ assignments: { policy_id: string; version: number; priority: number }[] }>(`/device-groups/${id}/policies`);
        const kept = now.assignments.map(({ policy_id, version, priority }) => ({ policy_id, version, priority }));
        await api.put(`/device-groups/${id}/policies`, { assignments: [...kept, { policy_id: p.id, version: v.version, priority: 0 }] });
      }
      setMsg(
        assign
          ? t("The exceptions are a policy of this group now. Its devices report them as covered after their next check-in.")
          : t("The policy is ready under Policies. Give it to the group before you close its ports."),
      );
      reload();
      onChanged();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const setMode = async (mode: "enforce" | "train") => {
    setBusy(true);
    setMsg(null);
    try {
      await api.patch(`/settings/groups/${id}`, { values: { "ports.hardening": mode } });
      setMsg(mode === "enforce" ? t("The devices of this group close their ports at their next check-in.") : t("The devices of this group open their ports again at their next check-in and keep recording."));
      setAsking(false);
      onChanged();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section
      title={t("Exceptions for {group}", { group: group.name ?? "" })}
      icon={DoorOpen}
      actions={
        perms.close &&
        (closing ? (
          <button type="button" disabled={busy} onClick={() => setMode("train")}>
            {t("Open the ports again")}
          </button>
        ) : (
          <button type="button" className="primary" disabled={busy || asking} onClick={() => setAsking(true)}>
            {t("Close ports…")}
          </button>
        ))
      }
    >
      <p className="hint">{t("These ports were used from other machines while the devices recorded. Tick the ones that should stay open and create a policy with them. Every other port closes when you turn closing on.")}</p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {asking && (
        <div className="impact">
          <p>
            <strong>{t("Close the ports of {group}?", { group: group.name ?? "" })}</strong>
          </p>
          <p>{t("Incoming connections that no exception covers are dropped. Outgoing connections, and with them the connection to MyDM, stay as they are.")}</p>
          <p>{t("The computers of the group also stop answering ping, unless an exception allows it.")}</p>
          {trainedDays(group.training_since) < days && <Note tone="bad">{t("The group has trained for {n} of {total} days. Something used once a month may be missing here.", { n: trainedDays(group.training_since), total: days })}</Note>}
          {missing.length > 0 && (
            <Note tone="bad">
              {tn(missing.length, "{n} port in use has no exception yet and stops working:", "{n} ports in use have no exception yet and stop working:")} {missing.map((s) => s.rule.name).join(", ")}
            </Note>
          )}
          <div className="buttons">
            <button type="button" className="danger" disabled={busy} onClick={() => setMode("enforce")}>
              {t("Close ports")}
            </button>
            <button type="button" onClick={() => setAsking(false)}>
              {t("Cancel")}
            </button>
          </div>
        </div>
      )}
      {data && data.items.length === 0 && <Empty icon={GraduationCap}>{t("Nothing recorded in the last 30 days.")}</Empty>}
      {data && data.items.length > 0 && (
        <>
          <table>
            <thead>
              <tr>
                <th></th>
                <th>{t("Port")}</th>
                <th>{t("Program")}</th>
                <th>{t("Used on")}</th>
                <th>{t("Connections")}</th>
                <th>{t("From")}</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((s) => {
                const k = suggestionKey(s);
                return (
                  <tr key={k}>
                    <td>{uncovered(s) ? <input type="checkbox" aria-label={s.rule.name} checked={ticked.has(k)} onChange={() => flip(ticked, setTicked, k)} /> : null}</td>
                    <td>
                      <strong className="nowrap">{s.rule.ports?.length ? `${s.rule.protocol.toUpperCase()} ${s.rule.ports.join(", ")}` : portText({ protocol: s.rule.protocol, port: 0, dynamic: true })}</strong> <Platforms list={[s.platform]} />
                      {!uncovered(s) && (
                        <div>
                          <Status value="done" label={t("Exception in place")} />
                        </div>
                      )}
                    </td>
                    <td>
                      <Program p={{ program: s.program, service: s.rule.service, path: s.path }} />
                      <Flags flags={s.flags} />
                    </td>
                    <td className="nowrap">{tn(s.devices, "{n} device", "{n} devices")}</td>
                    <td>
                      {fmtNumber(s.connections)}
                      {s.blocked > 0 && <div className="small-text">{t("{n} blocked", { n: fmtNumber(s.blocked) })}</div>}
                      <div className="muted small-text">{t("last {when}", { when: fmtDate(s.last_at) })}</div>
                    </td>
                    <td>
                      <div className="mono small-text">
                        {s.networks.slice(0, 3).join(", ")}
                        {s.networks.length > 3 && ` +${s.networks.length - 3}`}
                      </div>
                      {uncovered(s) && s.networks.length > 0 && (
                        <label className="inline small-text">
                          <input type="checkbox" checked={limited.has(k)} disabled={!ticked.has(k)} onChange={() => flip(limited, setLimited, k)} /> {tn(s.networks.length, "Only from this network", "Only from these networks")}
                        </label>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {perms.publish && (
            <div className="buttons">
              <button type="button" className="primary" disabled={busy || rules.length === 0} onClick={create}>
                {tn(rules.length, "Create a policy with {n} exception", "Create a policy with {n} exceptions")}
              </button>
              {perms.assign && (
                <label className="inline">
                  <input type="checkbox" checked={assign} onChange={(e) => setAssign(e.target.checked)} /> {t("Give it to this group right away")}
                </label>
              )}
            </div>
          )}
        </>
      )}
    </Section>
  );
}

// ---- All ports ---------------------------------------------------------------------------------

function Holders({ p }: { p: PortRow }) {
  const q = new URLSearchParams({ platform: p.platform, protocol: p.protocol, port: String(p.port) });
  if (p.program) q.set("program", p.program);
  if (p.service) q.set("service", p.service);
  const [data, err] = useLoad<{ items: DevicePort[] }>(`/ports/devices?${q}`, [q.toString()]);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!data) return <span className="muted">{t("Loading…")}</span>;
  return (
    <table>
      <thead>
        <tr>
          <th>{t("Device")}</th>
          <th>{t("State")}</th>
          <th>{t("First seen")}</th>
          <th>{t("Connections in 30 days")}</th>
        </tr>
      </thead>
      <tbody>
        {data.items.map((d) => (
          <tr key={d.device_id}>
            <td>
              <InnerLink href={`#/device/${d.device_id}/ports`}>{d.hostname ?? d.device_id.slice(0, 8)}</InnerLink>
              {d.is_new && <span className="tag">{t("New")}</span>}
            </td>
            <td>
              <PortState p={d} />
            </td>
            <td>{fmtDateTime(d.first_seen)}</td>
            <td>{fmtNumber(d.connections)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function PortState({ p }: { p: { state?: string | null; exception?: string | null } }) {
  if (p.state === "closed") return <Status value="done" label={t("Closed")} />;
  return (
    <>
      <Status value="unknown" label={p.state === "open" ? t("Open") : t("Open, as far as MyDM knows")} />
      {p.exception && <div className="muted small-text">{t("exception {name}", { name: p.exception })}</div>}
    </>
  );
}

function AllPorts({ canReview, onChanged }: { canReview: boolean; onChanged: () => void }) {
  const [q, setQ] = useKeptText("ports");
  const [state, setState] = useKept("ports.state", "");
  const [platform, setPlatform] = useKept("ports.platform", "");
  const [limit, setLimit] = usePageSize("ports", PAGE);
  const [offset, setOffset] = useKeptOffset("ports", limit);
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<Flash>(null);
  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (q.trim()) query.set("q", q.trim());
  if (state) query.set("state", state);
  if (platform) query.set("platform", platform);
  const [page, err, reload] = useLoad<{ items: PortRow[]; total: number }>(`/ports?${query}`, [query.toString()]);
  useLastPage(page?.total, offset, limit, setOffset);
  const known = async (p: PortRow) => {
    try {
      await api.post("/ports/review", { platform: p.platform, protocol: p.protocol, port: p.port, program: p.program ?? undefined, service: p.service ?? undefined });
      setMsg(null);
      reload();
      onChanged();
    } catch (e) {
      setMsg(fail(e));
    }
  };
  const set = (f: (v: string) => void) => (e: { target: { value: string } }) => {
    f(e.target.value);
    setOffset(0);
  };
  return (
    <Section title={t("Ports on all devices")} icon={Radar}>
      <p className="hint">{t("What programs on Windows and Linux devices listen on for other machines. A port is new when it appears after a device's first report. Android doesn't let apps see this.")}</p>
      <div className="buttons">
        <input type="search" placeholder={t("Port, program or service")} aria-label={t("Port, program or service")} value={q} onChange={set(setQ)} />
        <select aria-label={t("State")} value={state} onChange={set(setState)}>
          <option value="">{t("Every state")}</option>
          <option value="new">{t("New")}</option>
          <option value="open">{t("Open")}</option>
          <option value="closed">{t("Closed")}</option>
          <option value="exception">{t("With an exception")}</option>
        </select>
        <select aria-label={t("Platform")} value={platform} onChange={set(setPlatform)}>
          <option value="">{t("Every platform")}</option>
          <option value="windows">Windows</option> {/* i18n-ignore */}
          <option value="linux">Linux</option> {/* i18n-ignore */}
        </select>
      </div>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {page && page.items.length === 0 && <Empty icon={Radar}>{q || state || platform ? t("No port matches.") : t("No device has reported its ports yet. The agent needs to be up to date for it.")}</Empty>}
      {page && page.items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Port")}</th>
              <th>{t("Program")}</th>
              <th>{t("Devices")}</th>
              <th>{t("State")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {page.items.map((p) => {
              const k = `${p.platform} ${p.protocol} ${p.port} ${p.service ?? p.program}`;
              return (
                <Fragment key={k}>
                  <tr>
                    <td>
                      <strong className="nowrap">{portText(p)}</strong> <Platforms list={[p.platform]} />
                    </td>
                    <td>
                      <Program p={p} />
                      <Flags flags={p.flags} />
                    </td>
                    <td>
                      <button type="button" className="link nowrap" aria-expanded={open === k} onClick={() => setOpen(open === k ? null : k)}>
                        {tn(p.devices, "{n} device", "{n} devices")}
                      </button>
                    </td>
                    <td>
                      {p.new_devices > 0 && <Status value="pending" label={p.new_devices === p.devices ? t("New") : t("New on {n}", { n: p.new_devices })} />}
                      {p.closed > 0 && <Status value="done" label={p.closed === p.devices ? t("Closed") : t("Closed on {n}", { n: p.closed })} />}
                      {p.excepted > 0 && <div className="muted small-text">{p.excepted === p.devices ? t("With an exception") : t("Exception on {n}", { n: p.excepted })}</div>}
                      {p.closed + p.new_devices === 0 && p.excepted < p.devices && <span className="muted">{t("Open")}</span>}
                    </td>
                    <td>
                      {canReview && p.new_devices > 0 && (
                        <button type="button" className="nowrap" onClick={() => known(p)}>
                          {t("Mark as known")}
                        </button>
                      )}
                    </td>
                  </tr>
                  {open === k && (
                    <tr>
                      <td colSpan={5}>
                        <Holders p={p} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      )}
      {page && <Pager offset={offset} limit={limit} total={page.total} onOffset={setOffset} onLimit={(n) => (setLimit(n), setOffset(0))} />}
    </Section>
  );
}

/** Security → Listening ports. */
export function PortsPage({ perms }: { perms: PortPerms }) {
  const [groups, err, reload] = useLoad<{ items: PortGroup[]; training_days: number }>("/ports/groups");
  const [chosen, setChosen] = useState<string | null>(null);
  const group = groups?.items.find((g) => g.device_group_id !== null && g.device_group_id === chosen);
  return (
    <>
      <Section title={t("Training and closing")} icon={GraduationCap}>
        <p className="hint">{t("Devices first record which ports are used and from which networks, and close nothing. When a group has trained long enough, check the exceptions and turn closing on for it.")}</p>
        {err && <Note tone="bad">{err}</Note>}
        {groups && groups.items.length === 0 && <Empty icon={GraduationCap}>{t("No Windows or Linux device yet.")}</Empty>}
        {groups && groups.items.length > 0 && <Groups data={groups} chosen={chosen} onChoose={(id) => setChosen(id === chosen ? null : id)} />}
      </Section>
      {group && <Exceptions key={chosen} group={group} days={groups!.training_days} perms={perms} onChanged={reload} />}
      <AllPorts canReview={perms.review} onChanged={reload} />
    </>
  );
}

/** The ports of one device, on its page. */
export function DevicePorts({ deviceId, section }: { deviceId: string; section: unknown }) {
  const [data, err] = useLoad<{ items: DevicePort[] }>(`/devices/${deviceId}/ports`, [deviceId]);
  const s = (section ?? {}) as { mode?: string; problem?: string; warnings?: string[]; training_since?: string; local_only?: number; truncated?: boolean };
  return (
    <Section title={t("Listening ports")} icon={Radar}>
      <p>
        {s.mode === "enforce" ? t("This device closes every port without an exception.") : s.mode === "off" ? t("This device lists its ports and records no use.") : t("This device records which ports are used and closes none.")}
        {s.mode === "train" && s.training_since && ` ${t("Recording since {when}.", { when: fmtDateTime(s.training_since) })}`}
      </p>
      {s.problem && <Note tone="bad">{s.problem}</Note>}
      {s.warnings?.map((w) => <Note key={w} tone="bad">{w}</Note>)}
      {s.truncated && <Note>{t("The device listens on more ports than MyDM lists.")}</Note>}
      {err && <Note tone="bad">{err}</Note>}
      {data && data.items.length === 0 && <Empty icon={Radar}>{t("Nothing listens for other machines.")}</Empty>}
      {data && data.items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("Port")}</th>
              <th>{t("Program")}</th>
              <th>{t("State")}</th>
              <th>{t("Connections in 30 days")}</th>
              <th>{t("First seen")}</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((p) => (
              <tr key={`${p.protocol} ${p.port} ${p.service ?? p.program}`}>
                <td>
                  <strong className="nowrap">{portText(p)}</strong>
                  <div className="muted small-text">{p.addresses.length > 0 ? <span className="mono wrap-any">{p.addresses.join(", ")}</span> : t("every address")}</div>
                </td>
                <td>
                  <Program p={p} />
                </td>
                <td>
                  <PortState p={p} />
                  {p.is_new && <Status value="pending" label={t("New")} />}
                </td>
                <td>
                  {fmtNumber(p.connections)}
                  {p.blocked > 0 && <div className="small-text">{t("{n} blocked", { n: fmtNumber(p.blocked) })}</div>}
                  {p.networks.length > 0 && <div className="muted small-text mono">{p.networks.join(", ")}</div>}
                </td>
                <td>{fmtDate(p.first_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!!s.local_only && <p className="muted">{tn(s.local_only, "{n} more port is only for the device itself.", "{n} more ports are only for the device itself.")}</p>}
    </Section>
  );
}
