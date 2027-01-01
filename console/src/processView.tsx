// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// "How this works": the info icon beside a page's title and the dialog it opens, with the page's process
// as a Mermaid flowchart (processes.ts) and the same steps as a list, which screen readers and phones
// read instead. Mermaid is large, so it loads only when a diagram is first opened.
import { useEffect, useId, useRef, useState } from "react";
import { Bot, Check, Info, Lock, X } from "lucide-react";
import { api } from "./api";
import { t } from "./i18n";
import { access, autoLabel, mermaidSource, missing, processFor, rolesFor, type Caller, type Process, type RoleRights, type Step } from "./processes";
import { nice, Note, InnerLink } from "./ui";

/** A chart wider than its place (a phone) starts at its middle, where the process runs. */
function centre(e: HTMLDivElement | null) {
  if (e) e.scrollLeft = (e.scrollWidth - e.clientWidth) / 2;
}

function Chart({ source, label }: { source: string; label: string }) {
  const id = `process${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
  const [svg, setSvg] = useState("");
  const [failed, setFailed] = useState(false);
  const place = useRef<HTMLParagraphElement>(null);
  const width = useRef(0);
  useEffect(() => {
    let current = true;
    // Inside the frame's border and padding (.process-chart).
    if (place.current) width.current = place.current.clientWidth - 18;
    setFailed(false);
    import("./processDraw")
      .then((d) => d.draw(id, source, width.current))
      .then((r) => current && setSvg(r))
      .catch(() => current && setFailed(true));
    return () => {
      current = false;
    };
  }, [id, source]);
  if (failed) return <Note>{t("The diagram could not be drawn. The steps are listed below.")}</Note>;
  if (!svg) return <p ref={place} className="muted">{t("Loading…")}</p>;
  // Mermaid's own output, sanitised by it (securityLevel strict); every word in it is ours or escaped.
  return <div className="process-chart" ref={centre} role="img" aria-label={label} dangerouslySetInnerHTML={{ __html: svg }} />;
}

function StepRow({ step, me, roles }: { step: Step; me: Caller; roles: RoleRights[] }) {
  const a = access(step.who, me);
  const lacking = missing(step.who, me);
  const limited = a === "cannot" && lacking.length === 0;
  return (
    <li className={`process-step ${a}`}>
      <span className="process-mark" aria-hidden="true">
        {a === "can" ? <Check size={14} /> : a === "cannot" ? <Lock size={14} /> : <Bot size={14} />}
      </span>
      <div>
        <strong>{step.route && a !== "auto" ? <InnerLink href={`#/${step.route}`}>{step.label}</InnerLink> : step.label}</strong>
        <p>{step.detail}</p>
        {a === "auto" ? (
          <p className="hint">{autoLabel(step.who)}</p>
        ) : (
          <p className="hint">
            {a === "can" ? t("You can do this.") : limited ? t("Not for your account: it is limited to some device groups.") : t("Your role lacks: {permissions}.", { permissions: lacking.join(", ") })}{" "}
            {t("Who can: {roles}.", { roles: rolesFor(step.who, roles).join(", ") })}
          </p>
        )}
      </div>
    </li>
  );
}

function ProcessDialog({ process: p, me, onClose }: { process: Process; me: Caller; onClose: () => void }) {
  const [roles, setRoles] = useState<RoleRights[] | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    api
      .get<{ key: string; name?: string | null; permissions: string[] }[]>("/me/roles")
      .then((r) => setRoles(r.map((x) => ({ key: x.key, name: x.name ?? nice(x.key), permissions: x.permissions }))))
      .catch(() => {
        setError(true);
        setRoles([]);
      });
  }, []);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose(); // i18n-ignore
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal process-modal" role="dialog" aria-modal="true" aria-label={p.title} onClick={(e) => e.stopPropagation()}>
        <header className="row">
          <h2>{p.title}</h2>
          <button className="icon-only" aria-label={t("Close")} onClick={onClose} autoFocus>
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <p className="muted">{p.intro}</p>
        <ul className="process-legend">
          <li className="can">✓ {t("You can do this")}</li>
          <li className="cannot">{t("You can't: the box names who can")}</li>
          <li className="auto">{t("Happens without an admin")}</li>
        </ul>
        {error && <Note tone="bad">{t("Who else may do each step could not be loaded.")}</Note>}
        {roles && <Chart source={mermaidSource(p, me, roles)} label={p.title} />}
        {roles &&
          p.stages.map((s, i) => (
            <div key={s.title}>
              <h3>{`${i + 1}. ${s.title}`}</h3>
              <ul className="process-steps" onClick={(e) => (e.target as Element).closest("a") && onClose()}>
                {s.steps.map((x) => (
                  <StepRow key={x.id} step={x} me={me} roles={roles} />
                ))}
              </ul>
            </div>
          ))}
      </div>
    </div>
  );
}

/** The info icon beside a page's title; nothing on a page without a process. */
export function ProcessButton({ route, me }: { route: string; me: Caller | null }) {
  const [open, setOpen] = useState(false);
  const p = processFor(route);
  if (!p || !me) return null;
  return (
    <>
      <button className="icon-only process-button" title={p.title} aria-label={p.title} onClick={() => setOpen(true)}>
        <Info size={18} aria-hidden="true" />
      </button>
      {open && <ProcessDialog process={p} me={me} onClose={() => setOpen(false)} />}
    </>
  );
}
