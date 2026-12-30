// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Driver packages for Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md;
// mdm-api/src/driver_packages.rs): feed packages whose kernel modules serve hardware the
// platform's devices report, how many devices each is an update for, approving, rolling back,
// blocking (held on the devices) and linking a package to hardware by hand. Each platform keeps
// its own list: a rule never reaches another platform's devices.

import { useEffect, useMemo, useState } from "react";
import { Ban, Check, Cpu, Link2, RotateCcw, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "./api";
import { usePaged } from "./readable";
import { Empty, Note, ObjLink, Section, Stat, Status } from "./ui";
import { useLoad } from "./pages";
import { can, type Me } from "./access";
import { t, tn } from "./i18n";
import { useKeptText } from "./place";

export type DriverPlatform = "linux" | "freebsd";

interface Approval {
  id: string;
  group_id?: string | null;
  action: string;
}
interface Row {
  feed_id: string;
  feed_name: string;
  package_id: string;
  version: string;
  style: string;
  release?: string | null;
  patterns: string[];
  linked: boolean;
  item_id: string;
  devices_with_hardware: number;
  devices_needing: number;
  devices_keeping_own: number;
  signed_for_secure_boot: boolean;
  blocked_everywhere: boolean;
  blocked_groups: string[];
  approvals: Approval[];
}
interface List {
  platform: DriverPlatform;
  reporting: number;
  packages: Row[];
}
interface Link {
  id: string;
  platform: string;
  feed_id: string;
  package_id: string;
  hardware_id: string;
}
interface Block {
  id: string;
  device_group_id?: string | null;
  platform?: string;
  package?: string | null;
  update_id?: string | null;
  driver_class?: string | null;
  provider?: string | null;
}
interface Group {
  id: string;
  name: string;
}
interface Feed {
  id: string;
  name: string;
  kind: string;
}

/** What MyDM does with the package now. */
function state(r: Row): { value: string; label: string } {
  if (r.blocked_everywhere) return { value: "disabled", label: t("Blocked") };
  const installs = r.approvals.filter((a) => a.action === "install");
  if (r.approvals.some((a) => a.action === "uninstall") && installs.length === 0) return { value: "needs_review", label: t("Rolled back") };
  if (installs.length === 0) return { value: "pending", label: t("Not approved") };
  return { value: "approved", label: t("Approved") };
}

/** Feeds a platform's driver packages come from. */
const feedFits = (platform: DriverPlatform, kind: string) => (platform === "freebsd" ? kind === "freebsd" : kind === "apt" || kind === "rpm");

export function DriverPackages({ platform }: { platform: DriverPlatform }) {
  const [data, setData] = useState<List | null>(null);
  const [links, setLinks] = useState<Link[]>([]);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [feeds] = useLoad<Feed[]>("/app-feeds");
  const [me] = useLoad<Me>("/me");
  const [target, setTarget] = useState("");
  const [q, setQ] = useKeptText(`driver-packages-${platform}`);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [link, setLink] = useState({ feed_id: "", package_id: "", hardware_id: "" });
  const editable = can(me, "app.update.approve");
  const load = () => {
    api
      .get<List>(`/drivers/packages?platform=${platform}`)
      .then(setData)
      .catch((x) => setMsg({ ok: false, text: (x as Error).message }));
    api
      .get<{ links: Link[] }>("/drivers/packages/links")
      .then((l) => setLinks(l.links.filter((x) => x.platform === platform)))
      .catch(() => undefined);
    api
      .get<{ blocks: Block[] }>("/drivers/blocks")
      .then((b) => setBlocks(b.blocks.filter((x) => (x.platform ?? "windows") === platform)))
      .catch(() => undefined);
  };
  useEffect(() => {
    setData(null);
    setMsg(null);
    load();
  }, [platform]);
  useEffect(() => {
    api
      .get<Group[]>("/device-groups")
      .then(setGroups)
      .catch(() => undefined);
  }, []);
  const groupName = (id?: string | null) => (id ? groups.find((g) => g.id === id)?.name ?? id : t("All groups"));
  const feedName = (id: string) => feeds?.find((f) => f.id === id)?.name ?? id;
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (data?.packages ?? []).filter((r) => !s || [r.package_id, r.feed_name].some((x) => x.toLowerCase().includes(s)));
  }, [data, q]);
  const { page, pager } = usePaged(rows, `driver-packages-${platform}`);
  const run = async (f: () => Promise<unknown>, done: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      setMsg({ ok: true, text: done });
      load();
    } catch (x) {
      setMsg({ ok: false, text: (x as Error).message });
    }
    setBusy(false);
  };
  const decide = (r: Row, action: "install" | "uninstall") => {
    const where = target ? groupName(target) : t("All groups");
    const ask =
      action === "install"
        ? t("Approve {driver} {version} for {where}? The MDM downloads it once and devices with fitting hardware install it.", { driver: r.package_id, version: r.version, where })
        : t("Roll back {driver} for {where}? Devices where MyDM installed it remove it, and the system's own driver is used again.", { driver: r.package_id, where });
    if (!window.confirm(ask)) return;
    void run(() => api.post("/drivers/packages/approve", { feed_id: r.feed_id, package_id: r.package_id, version: r.version, group_id: target || null, action }), action === "install" ? t("Approved.") : t("Rollback approved."));
  };
  const markSigned = (r: Row, signed: boolean) =>
    void run(
      () => api.post("/drivers/packages/approve", { feed_id: r.feed_id, package_id: r.package_id, version: r.version, group_id: target || null, action: "install", signed_for_secure_boot: signed }),
      signed ? t("Marked as signed for Secure Boot, and approved.") : t("No longer marked as signed for Secure Boot."),
    );
  const block = (r: Row) => {
    if (!window.confirm(t("Block {driver} for {where}? Devices never get it from MyDM, and where it is installed it is held at its version.", { driver: r.package_id, where: target ? groupName(target) : t("All groups") }))) return;
    void run(() => api.post("/drivers/blocks", { platform, package: r.package_id, group_id: target || null }), t("Blocked."));
  };
  const lift = (b: Block) => {
    if (!window.confirm(t("Lift the block of {drivers} for {where}? Approved drivers are then installed again.", { drivers: b.package ?? t("every driver"), where: groupName(b.device_group_id) }))) return;
    void run(() => api.del(`/drivers/blocks/${b.id}`), t("Block lifted."));
  };
  if (!data) return msg ? <Note tone="bad">{msg.text}</Note> : <p className="hint">{t("Loading…")}</p>;
  return (
    <>
      <div className="stats">
        <Stat icon={Cpu} label={platform === "linux" ? t("Linux devices reporting hardware") : t("FreeBSD devices reporting hardware")} value={String(data.reporting)} />
        <Stat icon={Link2} label={t("Packages linked by hand")} value={String(links.length)} />
      </div>
      <Note>
        {platform === "linux"
          ? t("Driver packages come from the apt and dnf feeds you added: packages that say which hardware they serve, or that you link to hardware below. Only packages for hardware your Linux devices report are listed. A working driver that didn't come from the distribution or MyDM (DKMS, akmod, a maker's installer) is never replaced.")
          : t("FreeBSD packages don't say which hardware they serve: link a package from a FreeBSD feed to hardware your devices report below. A working driver that didn't come from the base system or MyDM is never replaced.")}
      </Note>
      {msg && <Note tone={msg.ok ? "ok" : "bad"}>{msg.text}</Note>}
      <Section
        title={t("Driver packages")}
        icon={Cpu}
        actions={
          <>
            <input type="search" placeholder={t("Search")} value={q} onChange={(e) => setQ(e.target.value)} />
            <select value={target} onChange={(e) => setTarget(e.target.value)} aria-label={t("Approve for")}>
              <option value="">{t("All groups")}</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </>
        }
      >
        {rows.length === 0 ? (
          <Empty icon={Cpu}>{q.trim() ? t("No driver matches the search.") : t("No driver package fits the hardware your devices report yet.")}</Empty>
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th>{t("Package")}</th>
                  <th>{t("Version")}</th>
                  <th>{t("Devices")}</th>
                  <th>{t("State")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {page.map((r) => {
                  const s = state(r);
                  return (
                    <tr key={`${r.feed_id}/${r.package_id}`}>
                      <td>
                        <strong>{r.package_id}</strong>
                        <div className="hint">{[r.feed_name, r.release, r.linked ? t("Linked by hand") : null].filter(Boolean).join(" · ")}</div>
                        <div className="hint">{tn(r.patterns.length, "{n} hardware pattern", "{n} hardware patterns")}</div>
                      </td>
                      <td>{r.version}</td>
                      <td>
                        {r.devices_needing}
                        <div className="hint">{tn(r.devices_with_hardware, "{n} with the hardware", "{n} with the hardware")}</div>
                        {r.devices_keeping_own > 0 && <div className="hint">{tn(r.devices_keeping_own, "{n} keeps a driver from elsewhere", "{n} keep a driver from elsewhere")}</div>}
                      </td>
                      <td>
                        <Status value={s.value} label={s.label} />
                        {r.approvals.map((a) => (
                          <div key={a.id} className="hint">
                            {a.action === "install" ? t("Install: {group}", { group: groupName(a.group_id) }) : t("Roll back: {group}", { group: groupName(a.group_id) })}
                          </div>
                        ))}
                        {r.blocked_groups.map((g) => (
                          <div key={g} className="hint">
                            {t("Blocked: {group}", { group: groupName(g) })}
                          </div>
                        ))}
                        {platform === "linux" && <div className="hint">{r.signed_for_secure_boot ? t("Signed for Secure Boot") : t("Waits on PCs with Secure Boot on")}</div>}
                      </td>
                      <td className="actions">
                        {editable && (
                          <>
                            <button disabled={busy || r.blocked_everywhere} onClick={() => decide(r, "install")}>
                              <Check size={16} aria-hidden="true" /> {t("Approve")}
                            </button>
                            {r.approvals.some((a) => a.action === "install") && (
                              <button disabled={busy} onClick={() => decide(r, "uninstall")}>
                                <RotateCcw size={16} aria-hidden="true" /> {t("Roll back")}
                              </button>
                            )}
                            {platform === "linux" && (
                              <button
                                disabled={busy || r.blocked_everywhere}
                                onClick={() => markSigned(r, !r.signed_for_secure_boot)}
                                title={t("Its kernel modules are signed with a key the devices' firmware already trusts")}
                              >
                                <ShieldCheck size={16} aria-hidden="true" /> {r.signed_for_secure_boot ? t("Not signed for Secure Boot") : t("Signed for Secure Boot")}
                              </button>
                            )}
                            {!r.blocked_everywhere && (
                              <button disabled={busy} onClick={() => block(r)}>
                                <Ban size={16} aria-hidden="true" /> {t("Block")}
                              </button>
                            )}
                          </>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {pager}
          </>
        )}
      </Section>
      <Section title={t("Linked by hand")} icon={Link2}>
        {editable && (
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => api.post("/drivers/packages/links", { platform, ...link }), t("Linked.")).then(() => setLink({ feed_id: link.feed_id, package_id: "", hardware_id: "" }));
            }}
          >
            <select required value={link.feed_id} onChange={(e) => setLink({ ...link, feed_id: e.target.value })} aria-label={t("Feed")}>
              <option value="">{t("Feed")}</option>
              {(feeds ?? [])
                .filter((f) => feedFits(platform, f.kind))
                .map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
            </select>
            <input required placeholder={t("Package")} aria-label={t("Package")} value={link.package_id} onChange={(e) => setLink({ ...link, package_id: e.target.value })} />
            <input required placeholder={platform === "linux" ? "pci:v000010ECd00008125sv*sd*bc*sc*i*" : "pci:v000010DEd00001E84*"} aria-label={t("Hardware ID")} value={link.hardware_id} onChange={(e) => setLink({ ...link, hardware_id: e.target.value })} />
            <button disabled={busy} type="submit">
              <Link2 size={16} aria-hidden="true" /> {t("Link")}
            </button>
          </form>
        )}
        {links.length === 0 ? (
          <p className="hint">{t("No package is linked by hand.")}</p>
        ) : (
          <table>
            <tbody>
              {links.map((l) => (
                <tr key={l.id}>
                  <td>
                    <strong>{l.package_id}</strong>
                    <div className="hint">{feedName(l.feed_id)}</div>
                  </td>
                  <td>
                    <code>{l.hardware_id}</code>
                  </td>
                  <td className="actions">
                    {editable && (
                      <button className="danger" disabled={busy} onClick={() => void run(() => api.del(`/drivers/packages/links/${l.id}`), t("Link removed."))}>
                        <Trash2 size={16} aria-hidden="true" /> {t("Remove")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
      <Section title={t("Blocked drivers")} icon={Ban}>
        {blocks.length === 0 ? (
          <p className="hint">{t("No driver package is blocked.")}</p>
        ) : (
          <table>
            <tbody>
              {blocks.map((b) => (
                <tr key={b.id}>
                  <td>
                    <strong>{b.package ?? t("Every driver")}</strong>
                    <div className="hint"><ObjLink kind="group" id={b.device_group_id}>{groupName(b.device_group_id)}</ObjLink></div>
                  </td>
                  <td className="actions">
                    {editable && (
                      <button disabled={busy} onClick={() => lift(b)}>
                        {t("Lift")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}
