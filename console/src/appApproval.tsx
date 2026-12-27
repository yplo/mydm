// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// App control on an app's page (docs/design/app-provenance-tracing.md, "Step 1: install-origin trust in app
// control"): the chain from the feed to the devices MyDM installed the app on to the allow lists that approve
// it, with Remove approval and Approve again.
import { useState } from "react";
import { ShieldCheck, ShieldOff } from "lucide-react";
import { api } from "./api";
import { describeRule, type Rule } from "./appControl";
import { fail, Msg, type Flash } from "./pages";
import { Section, Status } from "./ui";
import { fmtNumber, t, tn } from "./i18n";
import { DevicesLink } from "./onDevices";

/** An allow list that approves the app. */
export interface AppApproval {
  list_id: string;
  list_name: string;
  entry_id: string;
  match: Rule;
  /** Made when the app was added, not by hand. */
  automatic: boolean;
  published: boolean;
}

export interface Install {
  version?: string | null;
  devices: number;
}

interface Changed {
  list_name: string;
  published: boolean;
  policies: { name: string; version: number }[];
}

/** What approving or removing an approval did, in words. */
export function approvalResult(name: string, lists: Changed[], approved: boolean): string {
  if (lists.length === 0) return t("Nothing changed.");
  return lists
    .map((l) => {
      if (!l.published) return t("{name} changed on the list {list}. The list isn't published yet: publish it under App control to apply.", { name, list: l.list_name });
      const policies = l.policies.map((p) => `${p.name} v${p.version}`).join(", ");
      if (!policies) return approved ? t("{name} is approved on {list}. No policy uses that list yet.", { name, list: l.list_name }) : t("{name} is no longer approved on {list}.", { name, list: l.list_name });
      return approved ? t("{name} is approved on {list}; updated {policies}.", { name, list: l.list_name, policies }) : t("{name} is no longer approved on {list}; updated {policies}.", { name, list: l.list_name, policies });
    })
    .join(" ");
}

export function AppApprovalSection({
  app,
  feeds,
  installs,
  approved,
  removed,
  onChange,
}: {
  app: { id: string; name: string };
  feeds: string[];
  installs: Install[];
  approved: AppApproval[];
  removed: { list_id: string; list_name: string }[];
  onChange: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Flash>(null);
  const run = async (approve: boolean, list?: string) => {
    if (!approve && !confirm(t("Remove the approval of {name}? Devices with an enforced allow list then block it, unless another entry allows it.", { name: app.name }))) return;
    setBusy(true);
    try {
      const path = `/apps/${app.id}/approve`;
      const r = approve ? await api.post<{ lists: Changed[] }>(path, list ? { list_id: list } : {}) : await api.del<{ lists: Changed[] }>(list ? `${path}?list_id=${list}` : path);
      setMsg(approvalResult(app.name, r.lists, approve));
      onChange();
    } catch (e) {
      setMsg(fail(e));
    } finally {
      setBusy(false);
    }
  };
  const devices = installs.reduce((n, i) => n + i.devices, 0);
  return (
    <Section
      title={t("App control")}
      icon={ShieldCheck}
      fold={{ id: "app-control", closed: true, summary: approved.length ? t("On the allow lists {lists}", { lists: approved.map((x) => x.list_name).join(", ") }) : t("On no allow list") }}
      actions={
        approved.length === 0 && (
          <button disabled={busy} onClick={() => void run(true)}>
            <ShieldCheck size={16} aria-hidden="true" /> {t("Approve")}
          </button>
        )
      }
    >
      <dl>
        <dt>{t("Feed")}</dt>
        <dd>{feeds.join(", ") || t("None: uploaded or added by hand")}</dd>
        <dt>{t("Installed by MyDM")}</dt>
        <dd>
          {devices === 0
            ? t("Not reported by any device yet")
            : (
                <>
                  <DevicesLink filter={{ appId: app.id }}>{tn(devices, "{n} device", "{n} devices")}</DevicesLink>{" "}
                  {installs.map((i) => (
                    <DevicesLink key={i.version ?? ""} tag filter={{ appId: app.id, appVersion: i.version ?? "" }}>
                      {i.version || t("unknown version")} × {fmtNumber(i.devices)}
                    </DevicesLink>
                  ))}
                </>
              )}
        </dd>
        <dt>{t("Allow lists")}</dt>
        <dd>
          {approved.length === 0 && removed.length === 0 && t("Not on an allow list")}
          {approved.map((a) => (
            <div key={a.entry_id} className="row">
              <a href={`#/apps/control/list/${a.list_id}`}>{a.list_name}</a>
              <Status value={a.published ? "done" : "pending"} label={a.published ? t("Approved") : t("Approved, not published yet")} />
              <span className="small-text">
                {describeRule(a.match)}
                {a.automatic && ` · ${t("added automatically")}`}
              </span>
              <button disabled={busy} onClick={() => void run(false, a.list_id)}>
                <ShieldOff size={16} aria-hidden="true" /> {t("Remove approval")}
              </button>
            </div>
          ))}
          {removed
            .filter((r) => !approved.some((a) => a.list_id === r.list_id))
            .map((r) => (
              <div key={r.list_id} className="row">
                <a href={`#/apps/control/list/${r.list_id}`}>{r.list_name}</a>
                <Status value="failed" label={t("Approval removed")} />
                <button disabled={busy} onClick={() => void run(true, r.list_id)}>
                  <ShieldCheck size={16} aria-hidden="true" /> {t("Approve again")}
                </button>
              </div>
            ))}
        </dd>
      </dl>
      <p className="hint">
        {t("Allow lists with the App catalog rule approve an app when it is added. On Windows and Linux only the copy MyDM installed counts, not another program with the same name; on Android the app's signer, or Google Play as the installer.")}
      </p>
      <Msg msg={msg} />
    </Section>
  );
}
