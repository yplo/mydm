// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** Which tracked apps follow the setting Approval (`updates.approval`) and which have a rule of
 * their own, with one step to let the others follow it too (docs/design/
 * app-lifecycle-and-internal-app-store.md, "Approval rule"). */
import { useState } from "react";
import { CircleCheck } from "lucide-react";
import { api, ApiError } from "./api";
import type { Source } from "./appUpdates";
import { t, tn } from "./i18n";
import { useLoad } from "./pages";
import { InnerLink, Note, Section } from "./ui";

/** An approval rule in words. */
export function ruleName(approval: string): string {
  return approval === "manual" ? t("Manual") : approval === "automatic" ? t("Automatic after the quarantine") : t("Automatic once enough earlier versions were approved by a person");
}

/** The rule of one app in words: one without a waiting time says so. */
export function ruleOf(src: Pick<Source, "approval" | "quarantine_days" | "min_watch_hours">): string {
  return src.approval === "automatic" && src.quarantine_days === 0 && src.min_watch_hours === 0 ? t("Automatic straight away") : ruleName(src.approval);
}

/** What a policy's row says about versions to come, and where that rule comes from. */
export function ruleLine(src: Pick<Source, "approval" | "approval_follows">): string {
  const rule = src.approval === "manual" ? t("New versions: you approve them") : src.approval === "automatic" ? t("New versions: approved automatically") : t("New versions: automatic after enough approvals");
  return `${rule} (${src.approval_follows ? t("server setting") : t("this app's own rule")})`;
}

/** Tracked apps with a rule of their own. Packages tracked only as drivers are left out: they are
 * approved on the driver pages. So are Helm charts and container images: they change what already
 * runs, so an admin chooses that for each one on its page. */
export function ownRule(sources: Source[]): Source[] {
  return sources.filter((s) => !s.approval_follows && s.prefs?.driver !== true && s.feed_kind !== "helm" && s.feed_kind !== "oci").sort((a, b) => a.name.localeCompare(b.name));
}

/** Settings > App updates, under the setting: the apps that don't follow it. */
export function ApprovalFollow({ approval, canChange }: { approval: string; canChange: boolean }) {
  const [sources, err, reload] = useLoad<Source[]>("/app-updates/sources");
  const [off, setOff] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!sources?.length) return null;
  const own = ownRule(sources);
  const picked = own.filter((s) => !off.has(s.id));
  const following = sources.filter((s) => s.approval_follows).length;
  const go = async () => {
    const what = tn(picked.length, "Let {n} app follow the setting?", "Let {n} apps follow the setting?");
    const then =
      approval === "manual"
        ? t("Their new versions then wait for an admin.")
        : t("Their new versions are then approved by themselves. Versions that already waited out their quarantine are approved within minutes, and device groups that update automatically get them.");
    if (!window.confirm(`${what}\n\n${then}`)) return;
    setBusy(true);
    try {
      const r = await api.post<{ changed: string[] }>("/app-updates/follow-approval", { source_ids: picked.map((s) => s.id) });
      setMsg({ tone: "ok", text: tn(r.changed.length, "{n} app follows the setting now.", "{n} apps follow the setting now.") });
      setOff(new Set());
      reload();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };
  return (
    <Section title={t("Apps with their own approval rule")} icon={CircleCheck}>
      <p className="hint">
        {tn(following, "{n} tracked app follows the setting above.", "{n} tracked apps follow the setting above.")}{" "}
        {own.length > 0 && t("The apps below have a rule of their own, so the setting doesn't reach them. Apps tracked before an upgrade kept the rule they had.")}
      </p>
      {msg && <Note tone={msg.tone}>{msg.text}</Note>}
      {own.length > 0 && (
        <>
          <details>
            <summary>{tn(own.length, "{n} app", "{n} apps")}</summary>
            <table>
              <thead>
                <tr>
                  {canChange && <th>{t("Follow the setting")}</th>}
                  <th>{t("App")}</th>
                  <th>{t("Its rule")}</th>
                </tr>
              </thead>
              <tbody>
                {own.map((s) => (
                  <tr key={s.id}>
                    {canChange && (
                      <td>
                        <input
                          type="checkbox"
                          aria-label={s.name}
                          checked={!off.has(s.id)}
                          onChange={(e) => {
                            const n = new Set(off);
                            if (e.target.checked) n.delete(s.id);
                            else n.add(s.id);
                            setOff(n);
                          }}
                        />
                      </td>
                    )}
                    <td>
                      <InnerLink href={`#/app/${s.app_id}`}>{s.name}</InnerLink> <span className="muted small-text">{s.feed_name}</span>
                    </td>
                    <td>{ruleName(s.approval)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
          {canChange && (
            <div className="row">
              <button className="primary" disabled={busy || !picked.length} onClick={go}>
                <CircleCheck size={16} aria-hidden="true" /> {tn(picked.length, "Let {n} app follow the setting", "Let {n} apps follow the setting")}
              </button>
              <span className="muted">{t("The setting now: {rule}", { rule: ruleName(approval) })}</span>
            </div>
          )}
        </>
      )}
    </Section>
  );
}
