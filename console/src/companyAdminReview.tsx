// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Settings → Devices → Company administrator and sign-in: the upgrade wizard's review
// (docs/design/company-admin-and-default-sign-in.md, "New and existing installations"). Shows what
// would be added to each default policy and which devices, device users and boot profiles that
// concerns (GET /api/v1/upgrade/company-admin); nothing changes until "Publish" (POST). "Not now"
// stops the upgrade check from asking; this page stays.
import { useEffect, useState } from "react";
import { UserCog } from "lucide-react";
import { api } from "./api";
import { t } from "./i18n";
import { Note, Section, platformLabel } from "./ui";

export interface DeviceNames {
  count: number;
  items: { id: string; hostname: string | null }[];
}
export interface PolicyReview {
  platform: string;
  policy_id: string;
  name: string;
  version: number;
  admin: string | null;
  signin: boolean | null;
  adds: unknown[];
  devices: number;
  existing: DeviceNames;
  at_risk: DeviceNames;
  old_agents: number;
  builtin_enabled: DeviceNames;
}
export interface Review {
  decided: { admin: boolean; name: string; disable_builtin: boolean; signin: boolean } | null;
  name: string;
  name_problem: string | null;
  suggested: string;
  policies: PolicyReview[];
  users: string[];
  profiles: { id: string; name: string; platform: string; admins: string[] }[];
}
export interface Ticks {
  admin: Record<string, boolean>;
  signin: Record<string, boolean>;
  /** Platforms to publish although old agents would take an account over. */
  accept: Record<string, boolean>;
  builtin: boolean;
  profiles: string[];
}

/** Whether a platform's policy gets the administrator with these ticks. */
export function getsAdmin(p: PolicyReview, x: Ticks): boolean {
  return !!x.admin[p.platform] && !p.admin && (p.at_risk.count === 0 || !!x.accept[p.platform]);
}

/** The request body for POST /api/v1/upgrade/company-admin. */
export function publishBody(r: Review, name: string, x: Ticks) {
  const windows = r.policies.find((p) => p.platform === "windows");
  return {
    name: name.trim(),
    platforms: r.policies.map((p) => ({
      platform: p.platform,
      admin: getsAdmin(p, x),
      signin: p.signin === false && !!x.signin[p.platform],
      accept_old_agents: !!x.accept[p.platform],
    })),
    disable_builtin: x.builtin && !!windows && getsAdmin(windows, x),
    profiles: x.profiles,
  };
}

/** Device names, at most ten, then how many more. */
function Names({ d }: { d: DeviceNames }) {
  const shown = d.items.slice(0, 10);
  return (
    <>
      {shown.map((x, i) => (
        <span key={x.id}>
          {i > 0 && ", "}
          <a href={`#/device/${x.id}`}>{x.hostname ?? x.id}</a>
        </span>
      ))}
      {d.count > shown.length && ` ${t("and {n} more", { n: d.count - shown.length })}`}
    </>
  );
}

export function CompanyAdminReview({ canPublish, canDecide }: { canPublish: boolean; canDecide: boolean }) {
  const [r, setR] = useState<Review | null>(null);
  const [name, setName] = useState("");
  const [x, setX] = useState<Ticks>({ admin: {}, signin: {}, accept: {}, builtin: true, profiles: [] });
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async (n?: string) => {
    try {
      const v = await api.get<Review>(`/upgrade/company-admin${n === undefined ? "" : `?name=${encodeURIComponent(n)}`}`);
      setR(v);
      if (n === undefined) {
        setName(v.name);
        // Everything that is missing starts ticked; nothing happens before Publish.
        const every = Object.fromEntries(v.policies.map((p) => [p.platform, true]));
        setX({ admin: every, signin: every, accept: {}, builtin: true, profiles: [] });
      }
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  useEffect(() => void load(), []);
  // Another name concerns other devices: look again once typing stops.
  useEffect(() => {
    if (!r || name === r.name) return;
    const h = setTimeout(() => void load(name), 400);
    return () => clearTimeout(h);
  }, [name, r]);

  if (!r) return err ? <Note tone="bad">{err}</Note> : <p className="muted">{t("Loading…")}</p>;
  const body = publishBody(r, name, x);
  const admins = body.platforms.some((p) => p.admin);
  const something = admins || body.platforms.some((p) => p.signin) || x.profiles.length > 0;
  const checked = r.name === name.trim();
  const open = r.policies.some((p) => !p.admin || p.signin === false) || r.profiles.length > 0;

  const run = async (what: () => Promise<string>) => {
    setBusy(true);
    setErr(null);
    setDone(null);
    try {
      const text = await what();
      await load();
      setDone(text);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const publish = () =>
    run(async () => {
      const v = await api.post<{ policies: { platform: string; version: number }[]; profiles: number }>("/upgrade/company-admin", body);
      return v.policies.length
        ? t("Published: {policies}. Devices get it at their next check-in.", { policies: v.policies.map((p) => `${platformLabel(p.platform)} v${p.version}`).join(", ") })
        : t("Saved.");
    });
  const notNow = () =>
    run(async () => {
      await api.post("/upgrade/company-admin/not-now");
      return t("Nothing was changed. You can come back to this page at any time.");
    });

  return (
    <Section title={t("Company administrator and sign-in")} icon={UserCog}>
      <p>{t("Give every device a local administrator named after your organization, and let people sign in with their MyDM username. Nothing changes on devices until you publish.")}</p>
      <p className="muted">{t("Each device makes its own password for the administrator, keeps it in the credential vault and replaces it regularly. Console accounts can't sign in on devices; device users can.")}</p>
      {done && <Note>{done}</Note>}
      {err && <Note tone="bad">{err}</Note>}
      {r.policies.length === 0 && <Note>{t("The default policies are not published yet: finish Key setup first.")}</Note>}
      {r.policies.length > 0 && !open && <Note>{t("The default policies have both already.")}</Note>}
      {r.policies.length > 0 && (
        <>
          {open && (
            <label className="field">
              <span className="label">{t("Account name")}</span>
              <input value={name} maxLength={20} spellCheck={false} autoComplete="off" onChange={(e) => setName(e.target.value.toLowerCase())} />
            </label>
          )}
          {open && checked && r.name_problem && <p className="error">{r.name_problem}</p>}
          {open && r.users.length > 0 && <Note tone="bad">{t("These device users would get the same account name and couldn't sign in: {users}. Choose another name.", { users: r.users.join(", ") })}</Note>}
          {r.policies.map((p) => (
            <fieldset key={p.platform}>
              <legend>
                {platformLabel(p.platform)}: <a href={`#/policy/${p.policy_id}`}>{p.name}</a>
              </legend>
              <p className="small muted">{t("Devices that get it: {n}", { n: p.devices })}</p>
              {p.admin ? (
                <p>{t("Has the administrator {name} already; it stays as it is.", { name: p.admin })}</p>
              ) : (
                <label className="check">
                  <input type="checkbox" checked={!!x.admin[p.platform]} onChange={(e) => setX({ ...x, admin: { ...x.admin, [p.platform]: e.target.checked } })} />
                  {t("Make the local administrator")}
                </label>
              )}
              {!p.admin && p.at_risk.count > 0 && (
                <Note tone="bad">
                  {t("These devices have an agent that is too old to leave an account of this name alone, and have one or don't report their accounts. Update their agents first:")} <Names d={p.at_risk} />
                  <label className="check">
                    <input type="checkbox" checked={!!x.accept[p.platform]} onChange={(e) => setX({ ...x, accept: { ...x.accept, [p.platform]: e.target.checked } })} />
                    {t("Publish anyway: such an account gets a new password and becomes MyDM's")}
                  </label>
                </Note>
              )}
              {!p.admin && p.existing.count > 0 && (
                <p className="small">
                  {t("These devices have an account of this name that MyDM didn't make. It is left alone and the setting is reported as failed there:")} <Names d={p.existing} />
                </p>
              )}
              {p.platform === "windows" && !p.admin && (
                <>
                  <label className="check">
                    <input type="checkbox" checked={body.disable_builtin} disabled={!getsAdmin(p, x)} onChange={(e) => setX({ ...x, builtin: e.target.checked })} />
                    {t("Disable the built-in Windows Administrator")}
                  </label>
                  <p className="small muted">
                    {t("Only once the new administrator's password is in the vault and it works. Devices where it is enabled now: {n}", { n: p.builtin_enabled.count })} <Names d={p.builtin_enabled} />
                    {p.old_agents > 0 && ` ${t("Agents too old to do this: {n}", { n: p.old_agents })}`}
                  </p>
                </>
              )}
              {p.signin === true && <p>{t("Has the sign-in with a MyDM username already.")}</p>}
              {p.signin === false && (
                <label className="check">
                  <input type="checkbox" checked={!!x.signin[p.platform]} onChange={(e) => setX({ ...x, signin: { ...x.signin, [p.platform]: e.target.checked } })} />
                  {t("Let people sign in with their MyDM username")}
                </label>
              )}
            </fieldset>
          ))}
          {r.profiles.length > 0 && (
            <fieldset>
              <legend>{t("Network boot profiles")}</legend>
              <p className="small muted">{t("These make an administrator typed in by hand. Tick the ones that should make the administrator of the device group's policies instead.")}</p>
              {r.profiles.map((p) => (
                <label key={p.id} className="check">
                  <input type="checkbox" checked={x.profiles.includes(p.id)} onChange={(e) => setX({ ...x, profiles: e.target.checked ? [...x.profiles, p.id] : x.profiles.filter((i) => i !== p.id) })} />
                  {p.name} ({p.admins.join(", ")})
                </label>
              ))}
            </fieldset>
          )}
          {open && canPublish && (
            <button className="primary" disabled={busy || !something || !checked || (admins && !!r.name_problem)} onClick={publish}>
              {t("Publish")}
            </button>
          )}
          {open && canDecide && !r.decided && (
            <button disabled={busy} onClick={notNow}>
              {t("Not now")}
            </button>
          )}
        </>
      )}
    </Section>
  );
}
