// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Install plan section of a device's Effective policy tab: the new versions the device last
// asked to install and what the server answered (docs/contracts/v1.md §38,
// docs/design/policy-drafts-and-install-plans.md).

import { ClipboardCheck } from "lucide-react";
import { t } from "./i18n";
import { useLoad } from "./pages";
import { Section, Status } from "./ui";

interface PlanItem {
  kind: string;
  id: string;
  version?: string | null;
  sha256?: string | null;
  size?: number | null;
}
interface HeldItem extends PlanItem {
  reason: string;
  retry_after?: string | null;
}
export interface LatestPlan {
  device_id: string;
  merged_policy_sha256: string;
  items: PlanItem[];
  approved: PlanItem[];
  held: HeldItem[];
  asked_at: string;
  expires_at: string;
}

/** Plain words for an item kind. */
export function kindLabel(kind: string): string {
  switch (kind) {
    case "app":
      return t("App");
    case "store_app":
      return t("App Store app");
    case "app_upgrade":
      return t("App upgrade");
    case "os_update":
      return t("Windows update");
    case "driver":
      return t("Driver");
    case "android_app":
      return t("Android app");
    case "agent":
      return t("Agent update");
    default:
      return kind;
  }
}

/** Plain words for why the server held an item. */
export function reasonLabel(reason: string): string {
  switch (reason) {
    case "stale_policy":
      return t("The device held an older policy");
    case "not_in_policy":
      return t("Not named by the device's policy");
    case "not_approved":
      return t("Not approved");
    case "approval_revoked":
      return t("Approval revoked");
    case "rollout_halted":
      return t("Rollout halted");
    case "not_yet":
      return t("Not yet in this device's rollout phase");
    case "wrong_architecture":
      return t("Built for another processor");
    default:
      return reason;
  }
}

/** The device's latest install plan; nothing when it never asked. */
export function InstallPlanSection({ deviceId }: { deviceId: string }) {
  const [plan] = useLoad<LatestPlan | null>(`/devices/${deviceId}/install-plan`, [deviceId]);
  if (!plan) return null;
  const approved = new Set(plan.approved.map((i) => `${i.kind}#${i.id}#${i.version ?? ""}`));
  const held = new Map(plan.held.map((i) => [`${i.kind}#${i.id}#${i.version ?? ""}`, i]));
  const expired = new Date(plan.expires_at).getTime() < Date.now();
  return (
    <Section title={t("Install plan")} icon={ClipboardCheck}>
      <p className="hint">
        {t("Before installing new versions, the device asked the server which of them it may install. Approvals are signed and short-lived; held items stay as they are and are reported pending.")}
      </p>
      <p className="muted small-text">
        {t("Asked {when} · answer valid until {until}", { when: new Date(plan.asked_at).toLocaleString(), until: new Date(plan.expires_at).toLocaleString() })}
        {expired ? ` · ${t("expired")}` : ""}
      </p>
      <table className="data-table">
        <thead>
          <tr>
            <th>{t("Item")}</th>
            <th>{t("Kind")}</th>
            <th>{t("Version")}</th>
            <th>{t("Answer")}</th>
          </tr>
        </thead>
        <tbody>
          {plan.items.map((i) => {
            const k = `${i.kind}#${i.id}#${i.version ?? ""}`;
            const h = held.get(k);
            return (
              <tr key={k}>
                <td className="mono">{i.id}</td>
                <td>{kindLabel(i.kind)}</td>
                <td>{i.version ?? "—"}</td>
                <td>
                  {approved.has(k) ? (
                    <Status value="compliant" label={t("Approved")} />
                  ) : h ? (
                    <>
                      <Status value="pending" label={t("Held")} /> <span className="muted small-text">{reasonLabel(h.reason)}</span>
                    </>
                  ) : (
                    <Status value="unknown" label={t("No answer")} />
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </Section>
  );
}
