// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Before ticked app versions are approved or rejected: which of them the decision covers, which stay out
// and why (docs/design/app-lifecycle-and-internal-app-store.md, "Approving by app").
import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { t, tn } from "./i18n";
import { Dialog } from "./trackedApps";
import { Note } from "./ui";
import { coveredBy } from "./versionDecision";
import { versionGroups, type VersionGroup } from "./versionGroups";

export interface Decidable {
  source_id: string;
  name: string;
  feed_name: string;
  version: string;
  status: string;
  format?: string;
  group?: VersionGroup;
}

/** The versions of each app, one line per package. */
function List({ rows }: { rows: Decidable[] }) {
  return (
    <ul className="decide-list">
      {versionGroups(rows).map((g) => (
        <li key={g.key}>
          <strong>{g.name}</strong>
          <ul>
            {g.members.map((r) => (
              <li key={`${r.source_id} ${r.version}`} className="small-text">
                {r.feed_name} · <span className="mono">{r.version}</span>
                {r.group?.newer && <span className="muted"> · {newerText(r.group.newer)}</span>}
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ul>
  );
}

export const newerText = (n: NonNullable<VersionGroup["newer"]>) => t("{feed} has the newer {version}", { feed: n.feed_name, version: n.version });

export function DecideDialog<R extends Decidable>({ decision, chosen, onDecide, onClose }: { decision: "approve" | "reject"; chosen: R[]; onDecide: (items: R[], reason: string) => Promise<void>; onClose: () => void }) {
  const { go, early, unconverted, decided } = coveredBy(decision, chosen);
  // Only such versions ticked: approving them early is what was asked for.
  const [withEarly, setWithEarly] = useState(go.length === 0 && early.length > 0);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const items = withEarly ? [...go, ...early] : go;
  const inReview = early.filter((r) => r.status === "needs_review").length;
  const approve = decision === "approve";
  const out = [
    !withEarly && inReview > 0 && tn(inReview, "{n} needs review", "{n} need review"),
    !withEarly && early.length > inReview && tn(early.length - inReview, "{n} is still in quarantine", "{n} are still in quarantine"),
    unconverted.length > 0 && tn(unconverted.length, "{n} has no package yet: staging is still converting it", "{n} have no package yet: staging is still converting them"),
    decided.length > 0 && tn(decided.length, "{n} was decided on or withdrawn already", "{n} were decided on or withdrawn already"),
  ].filter((x): x is string => !!x);
  const label = approve ? tn(items.length, "Approve {n} version", "Approve {n} versions") : tn(items.length, "Reject {n} version", "Reject {n} versions");
  return (
    <Dialog title={approve ? t("Approve versions") : t("Reject versions")} onClose={onClose} wide>
      {items.length > 0 ? <List rows={items} /> : <Note>{t("None of the selected versions can be decided on.")}</Note>}
      {out.length > 0 && (
        <div className="decide-out">
          <strong>{t("Left out")}</strong>
          <ul>
            {out.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </div>
      )}
      {early.length > 0 && (
        <>
          <label className="check">
            <input type="checkbox" checked={withEarly} onChange={(e) => setWithEarly(e.target.checked)} />{" "}
            {tn(early.length, "Also approve the {n} version in quarantine or in need of review", "Also approve the {n} versions in quarantine or in need of review")}
          </label>
          {!withEarly && <List rows={early} />}
        </>
      )}
      {(withEarly || !approve) && items.length > 0 && (
        <label className="field">
          <span className="label">{approve ? t("Why approve them now?") : t("Reason (optional)")}</span>
          <input value={reason} maxLength={500} autoFocus onChange={(e) => setReason(e.target.value)} />
        </label>
      )}
      <div className="row">
        <button
          className="primary"
          disabled={busy || !items.length || (withEarly && !reason.trim())}
          onClick={async () => {
            setBusy(true);
            await onDecide(items, reason.trim());
          }}
        >
          {approve && <ShieldCheck size={16} aria-hidden="true" />} {label}
        </button>
        <button onClick={onClose}>{t("Cancel")}</button>
      </div>
    </Dialog>
  );
}
