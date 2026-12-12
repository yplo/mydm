// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// App store requests: people asked on their device for an app the store doesn't offer (only where
// a policy's "Agent app on the device" setting lets the store list unapproved apps). Approving
// tracks the package, so it goes through quarantine and version approval, then Add to a policy.
// PLAN.md, "App lifecycle and internal app store" (full-screen store, unapproved apps).
import { useState } from "react";
import { Check, Inbox, X } from "lucide-react";
import { api } from "./api";
import { fail, Msg, useLoad, type Flash } from "./pages";
import { Empty, Note, Section, Status } from "./ui";
import { fmtDateTime, t } from "./i18n";
import { categoryCounts, ofCategory } from "./packageCategories";

export type StoreRequest = {
  id: string;
  device_id: string;
  hostname?: string | null;
  feed_id: string;
  feed_name?: string | null;
  package_id: string;
  name: string;
  reason?: string | null;
  user_name?: string | null;
  state: "pending" | "approved" | "denied";
  requested_at: string;
  decided_at?: string | null;
  decided_by?: string | null;
  note?: string | null;
  app_id?: string | null;
  /** The package's category in the feed's offline catalogue; null when there is none. */
  category?: string | null;
};

const requestCategory = (r: StoreRequest) => r.category;

export function StoreRequests({ go }: { go: (r: string) => void }) {
  const [finished, setFinished] = useState(false);
  const [rows, err, reload] = useLoad<StoreRequest[]>(`/store-requests?limit=200${finished ? "" : "&state=pending"}`, [finished]);
  const [msg, setMsg] = useState<Flash>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [category, setCategory] = useState("");
  const shown = ofCategory(rows ?? [], category, requestCategory);
  const decide = async (r: StoreRequest, what: "approve" | "deny") => {
    try {
      const note = notes[r.id]?.trim();
      const out = await api.post<{ source_id?: string }>(`/store-requests/${r.id}/${what}`, note ? { note } : {});
      setMsg(what === "approve" ? t("Approved {name}: it is tracked now and follows the usual approval.", { name: r.name }) : t("Denied {name}.", { name: r.name }));
      reload();
      if (what === "approve" && out.source_id) go(`app-update/${out.source_id}`);
    } catch (e) {
      setMsg(fail(e));
    }
  };
  return (
    <Section
      title={t("App store requests")}
      icon={Inbox}
      actions={
        <label className="inline">
          <input type="checkbox" checked={finished} onChange={(e) => setFinished(e.target.checked)} /> {t("Show finished requests")}
        </label>
      }
    >
      <p className="hint">
        {t(
          "People ask for apps the store doesn't offer when a policy lets their store list unapproved apps. Approve tracks the package: its newest version waits out the quarantine, then you approve it and offer it with Add to a policy. Every open request for the same app is decided at once.",
        )}
      </p>
      <Msg msg={msg} />
      {err && <Note tone="bad">{err}</Note>}
      {rows && rows.length === 0 && <Empty icon={Inbox}>{t("No requests waiting.")}</Empty>}
      {rows && rows.some((r) => r.category) && (
        <div className="row filters">
          <select aria-label={t("Category")} value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">{t("All categories")}</option>
            {categoryCounts(rows, requestCategory).map((c) => (
              <option key={c.category} value={c.category}>
                {c.label} ({c.count})
              </option>
            ))}
          </select>
        </div>
      )}
      {rows && rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("App")}</th>
              <th>{t("Device")}</th>
              <th>{t("Reason")}</th>
              <th>{t("State")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.id}>
                <td>
                  <strong>{r.name}</strong>
                  <div className="muted small-text mono">
                    {r.package_id}
                    {r.feed_name ? ` · ${r.feed_name}` : ""}
                  </div>
                </td>
                <td>
                  <a href={`#/device/${r.device_id}`} onClick={(e) => (e.preventDefault(), go(`device/${r.device_id}`))}>
                    {r.hostname ?? r.device_id.slice(0, 8)}
                  </a>
                  {r.user_name && <div className="muted small-text">{r.user_name}</div>}
                  <div className="muted small-text">{fmtDateTime(r.requested_at)}</div>
                </td>
                <td>{r.reason ?? <span className="muted">—</span>}</td>
                <td>
                  <Status value={r.state === "approved" ? "done" : r.state === "denied" ? "failed" : r.state} label={r.state === "approved" ? t("approved") : r.state === "denied" ? t("denied") : t("pending")} />
                  {r.note && <div className="muted small-text">{r.note}</div>}
                </td>
                <td>
                  {r.state === "pending" && (
                    <div className="row">
                      <input
                        value={notes[r.id] ?? ""}
                        onChange={(e) => setNotes({ ...notes, [r.id]: e.target.value })}
                        placeholder={t("Note for the user (optional)")}
                        aria-label={t("Note for the user (optional)")}
                        maxLength={500}
                      />
                      <button onClick={() => decide(r, "approve")}>
                        <Check size={16} aria-hidden="true" /> {t("Approve")}
                      </button>
                      <button className="secondary" onClick={() => decide(r, "deny")}>
                        <X size={16} aria-hidden="true" /> {t("Deny")}
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
