// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Small shared UI pieces: platform glyphs and badges, status badges, page and section frames, empty
// states and the light/dark theme. Icons come from lucide-react (ISC), bundled at build time, so the
// console needs no network for them (offline first, AGENTS.md §3).

import { Fragment, useEffect, useId, useState, type ReactNode, type SVGProps } from "react";
import { ChevronRight, CircleAlert, CircleCheck, CircleDashed, CircleX, Clock, Info, Languages, Monitor, Moon, Sun, type LucideIcon } from "lucide-react";

import { chooseLanguage, LANGUAGES, savedChoice, t } from "./i18n";
import { mayOpen, objectHref, type Openable } from "./navTree";
// ---- platforms ----

type Glyph = (p: SVGProps<SVGSVGElement>) => ReactNode;

/** Simple single-colour platform glyphs (drawn here; no brand icon package needed). */
const AndroidGlyph: Glyph = (p) => (
  <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...p}>
    <path d="M6.6 7.6 5 5.2M17.4 7.6 19 5.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
    <path
      fillRule="evenodd"
      d="M2.5 18.5a9.5 9.5 0 0 1 19 0zM7.2 14.2a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0-2.5 0zM14.3 14.2a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0-2.5 0z"
    />
  </svg>
);

const WindowsGlyph: Glyph = (p) => (
  <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...p}>
    <path d="M3 5.3 10.6 4.2v7.2H3zM11.8 4 21 2.7v8.7h-9.2zM3 12.6h7.6v7.2L3 18.7zM11.8 12.6H21v8.7L11.8 20z" />
  </svg>
);

const LinuxGlyph: Glyph = (p) => (
  <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...p}>
    <path
      fillRule="evenodd"
      d="M12 2.3c-2.6 0-4 2.2-4 4.9 0 1.6-.6 2.6-1.6 4.2-1.1 1.9-1.9 3.8-1.9 5.6 0 1.5.8 2.4 2 2.9L8 21.7h8l1.5-1.8c1.2-.5 2-1.4 2-2.9 0-1.8-.8-3.7-1.9-5.6-1-1.6-1.6-2.6-1.6-4.2 0-2.7-1.4-4.9-4-4.9zM12 10.6c-1.9 0-3.2 2.6-3.2 5.2 0 2.3 1.3 3.7 3.2 3.7s3.2-1.4 3.2-3.7c0-2.6-1.3-5.2-3.2-5.2zM9.9 6.9a.85.85 0 1 0 1.7 0a.85.85 0 1 0-1.7 0zM12.4 6.9a.85.85 0 1 0 1.7 0a.85.85 0 1 0-1.7 0z"
    />
  </svg>
);

/** A plain shield with a fork for FreeBSD (not the project's logo). */
const FreebsdGlyph: Glyph = (p) => (
  <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...p}>
    <path
      fillRule="evenodd"
      d="M12 2.2 4 5.2v6.1c0 5 3.4 9.1 8 10.5 4.6-1.4 8-5.5 8-10.5V5.2zM8.6 7.4h1.5v3.9c0 .6.4 1 1 1h.2V7.4h1.4v4.9h.2c.6 0 1-.4 1-1V7.4h1.5v3.9c0 1.4-1.1 2.5-2.5 2.5h-.2v3.9h-1.4v-3.9h-.2c-1.4 0-2.5-1.1-2.5-2.5z"
    />
  </svg>
);

const PLATFORM: Record<string, { label: string; glyph: Glyph }> = {
  android: { label: "Android", glyph: AndroidGlyph },
  windows: { label: "Windows", glyph: WindowsGlyph },
  linux: { label: "Linux", glyph: LinuxGlyph },
  freebsd: { label: "FreeBSD", glyph: FreebsdGlyph }, // i18n-ignore (product name)
};

export function platformLabel(p: string): string {
  return PLATFORM[p]?.label ?? p;
}

/** The platform's glyph alone, coloured by platform. */
export function PlatformIcon({ platform, size = 16 }: { platform: string; size?: number }) {
  const G = PLATFORM[platform]?.glyph;
  return (
    <span className={`platform-icon platform-${platform}`} title={platformLabel(platform)}>
      {G ? <G width={size} height={size} /> : <CircleDashed size={size} />}
    </span>
  );
}

/** Platform badges, e.g. for a setting or a policy. */
export function Platforms({ list }: { list?: string[] }) {
  if (!list || list.length === 0) return null;
  return (
    <span className="platforms">
      {list.map((p) => {
        const G = PLATFORM[p]?.glyph;
        return (
          <span key={p} className={`platform platform-${p}`} title={platformLabel(p)}>
            {G ? <G width={13} height={13} /> : null} {platformLabel(p)}
          </span>
        );
      })}
    </span>
  );
}

// ---- status ----

type Tone = "ok" | "bad" | "warn" | "neutral";

const TONES: Record<string, Tone> = {
  compliant: "ok",
  pass: "ok",
  fail: "bad",
  exempt: "neutral",
  not_applicable: "neutral",
  done: "ok",
  applied: "ok",
  active: "ok",
  ready: "ok",
  enrolled: "ok",
  current: "ok",
  approved: "ok",
  withdrawn: "bad",
  needs_review: "warn",
  quarantined: "warn",
  non_compliant: "bad",
  failed: "bad",
  rejected: "bad",
  revoked: "bad",
  disabled: "bad",
  error: "bad",
  pending: "warn",
  queued: "warn",
  sent: "warn",
  unsupported: "warn",
  not_allowed: "warn",
  next: "warn",
  retiring: "warn",
  locked: "warn",
  expired: "warn",
  running: "ok",
  deployed: "ok",
  scheduled: "ok",
  not_ready: "warn",
  cordoned: "warn",
  restarting: "warn",
  stale: "warn",
  stopped: "bad",
  off: "bad",
  not_reported: "neutral",
};

const TONE_ICON: Record<Tone, LucideIcon> = { ok: CircleCheck, bad: CircleX, warn: Clock, neutral: CircleDashed };

/**
 * Why a new password can't be saved yet, or null: shorter than `min`, or the confirmation differs. Every
 * form that sets a password uses it, so a typo can't lock someone out.
 */
export function passwordProblem(password: string, confirm: string, min = 10): string | null {
  if (password.length < min) return t("At least {n} characters.", { n: min });
  if (password !== confirm) return t("The passwords don't match.");
  return null;
}

/**
 * Password and confirmation fields. The mismatch shows once something is typed in the confirmation;
 * callers disable their submit button while passwordProblem() returns a problem.
 */
export function NewPasswordFields({
  label,
  password,
  confirm,
  onChange,
}: {
  label: string;
  password: string;
  confirm: string;
  onChange: (password: string, confirm: string) => void;
}) {
  const mismatch = confirm !== "" && confirm !== password;
  return (
    <>
      <label className="field">
        <span className="label">{label}</span>
        <input type="password" autoComplete="new-password" value={password} onChange={(e) => onChange(e.target.value, confirm)} />
      </label>
      <label className="field">
        <span className="label">
          {t("Confirm password")}
          {mismatch && <small className="error">{t("The passwords don't match.")}</small>}
        </span>
        <input type="password" autoComplete="new-password" aria-invalid={mismatch} value={confirm} onChange={(e) => onChange(password, e.target.value)} />
      </label>
    </>
  );
}

/** "non_compliant" -> "Non compliant". */
export function nice(s: string): string {
  const t = s.replace(/_/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

/** A coloured pill with an icon for a state such as compliant, failed or pending. */
export function Status({ value, label }: { value?: string | null; label?: string }) {
  if (!value) return <span className="muted">—</span>;
  const tone = TONES[value] ?? "neutral";
  const I = TONE_ICON[tone];
  return (
    <span className={`status status-${tone}`}>
      <I size={14} aria-hidden="true" /> {label ?? nice(value)}
    </span>
  );
}

/** A short message with an icon: a result, an error or a hint. */
export function Note({ tone = "info", children }: { tone?: "info" | "bad" | "ok"; children: ReactNode }) {
  const I = tone === "bad" ? CircleAlert : tone === "ok" ? CircleCheck : Info;
  return (
    <p className={`note note-${tone}`}>
      <I size={16} aria-hidden="true" />
      <span>{children}</span>
    </p>
  );
}

// ---- frames ----

/** A card on a page, with an optional icon and actions on the right of its title. */
export function Section({ title, icon: I, actions, children, className, fold }: { title: ReactNode; icon?: LucideIcon; actions?: ReactNode; children: ReactNode; className?: string; fold?: Fold }) {
  const [open, toggle] = useFold(fold);
  const id = useId();
  if (!fold)
    return (
      <section className={className}>
        <div className="section-head">
          <h2>
            {I && <I size={18} aria-hidden="true" />}
            {title}
          </h2>
          {actions && <div className="section-actions">{actions}</div>}
        </div>
        {children}
      </section>
    );
  return (
    <section className={[className, "foldable", !open && "folded"].filter(Boolean).join(" ")}>
      <div className="section-head">
        <h2>
          <button type="button" className="fold-button" aria-expanded={open} aria-controls={id} onClick={toggle}>
            <ChevronRight size={16} aria-hidden="true" className="fold-arrow" />
            {I && <I size={18} aria-hidden="true" />}
            <span>{title}</span>
          </button>
        </h2>
        {!open && fold.summary && <div className={fold.attention ? "fold-summary warn-text" : "fold-summary"}>{fold.summary}</div>}
        {open && actions && <div className="section-actions">{actions}</div>}
      </div>
      {/* Hidden, not taken away: what was typed in it stays. */}
      <div id={id} hidden={!open}>
        {children}
      </div>
    </section>
  );
}

/** A section that opens and closes. */
export interface Fold {
  /** Its name among the sections a person opened or closed; this browser remembers them. */
  id: string;
  /** Closed until opened. */
  closed?: boolean;
  /** Shown beside the title while it is closed. */
  summary?: ReactNode;
  /** Something in it needs a person: open at first, and the summary stands out when closed. */
  attention?: boolean;
}

const FOLDS = "mydm.sections";

function savedFolds(): Record<string, boolean> {
  try {
    return JSON.parse(localStorage.getItem(FOLDS) ?? "{}") as Record<string, boolean>;
  } catch {
    return {};
  }
}

/** Whether a section is open: as the person left it, else open unless `closed` and nothing needs attention. */
export function foldOpen(fold: Pick<Fold, "id" | "closed" | "attention">, saved: Record<string, boolean>): boolean {
  return saved[fold.id] ?? (!fold.closed || !!fold.attention);
}

function useFold(fold?: Fold): [boolean, () => void] {
  const [set, setSet] = useState<boolean | undefined>(() => (fold ? savedFolds()[fold.id] : undefined));
  const open = !fold || foldOpen(fold, set === undefined ? {} : { [fold.id]: set });
  const toggle = () => {
    setSet(!open);
    try {
      localStorage.setItem(FOLDS, JSON.stringify({ ...savedFolds(), [fold!.id]: !open }));
    } catch {
      /* private window: it is only not remembered */
    }
  };
  return [open, toggle];
}

/** Title of the current page. */
export function PageHeader({ icon: I, title, subtitle, trail, help }: { icon: LucideIcon; title: string; subtitle?: string; trail?: string[]; help?: ReactNode }) {
  return (
    <header className="page-head">
      <span className="page-icon">
        <I size={22} aria-hidden="true" />
      </span>
      <div>
        {!!trail?.length && <div className="page-trail">{trail.join(" / ")}</div>}
        <div className="page-title">
          <h1>{title}</h1>
          {help}
        </div>
        {subtitle && <p>{subtitle}</p>}
      </div>
    </header>
  );
}

export function Empty({ icon: I, children }: { icon: LucideIcon; children: ReactNode }) {
  return (
    <div className="empty">
      <I size={32} aria-hidden="true" />
      <div>{children}</div>
    </div>
  );
}

/** A figure for the top of a page, e.g. "12 devices". */
export function Stat({ icon: I, label, value, tone }: { icon: LucideIcon; label: string; value: ReactNode; tone?: Tone }) {
  return (
    <div className={`stat${tone ? ` stat-${tone}` : ""}`}>
      <span className="stat-icon">
        <I size={20} aria-hidden="true" />
      </span>
      <div>
        <div className="stat-value">{value}</div>
        <div className="stat-label">{label}</div>
      </div>
    </div>
  );
}

/** A figure that opens the list of exactly what it counts (0 too). Plain when the caller may not open
 * that page (navTree.ts `mayOpen`). */
export function LinkStat({ href, icon, label, value, tone }: { href: string; icon: LucideIcon; label: string; value: ReactNode; tone?: Tone }) {
  const stat = <Stat icon={icon} label={label} value={value} tone={tone} />;
  if (!mayOpen(href)) return stat;
  return (
    <a className="stat-link" href={href}>
      {stat}
    </a>
  );
}

/** A table row that opens `href` wherever it is clicked: each cell is the same link, and only the
 * first takes keyboard focus, so a screen reader and Tab meet the row once. A plain row when the
 * caller may not open the page. */
export function LinkRow({ href, label, cells }: { href: string; label: string; cells: ReactNode[] }) {
  if (!mayOpen(href))
    return (
      <tr>
        {cells.map((c, i) => (
          <td key={i}>{c}</td>
        ))}
      </tr>
    );
  return (
    <tr className="row-link">
      {cells.map((c, i) => (
        <td key={i}>
          <a href={href} tabIndex={i ? -1 : undefined} aria-hidden={i ? true : undefined} aria-label={i ? undefined : label}>
            {c}
          </a>
        </td>
      ))}
    </tr>
  );
}

/** A link inside a row that is itself clickable: the click opens the link and goes no further. */
export function InnerLink({ href, children, className, title }: { href: string; children: ReactNode; className?: string; title?: string }) {
  if (!mayOpen(href)) return className ? <span className={className} title={title}>{children}</span> : <>{children}</>;
  return (
    <a href={href} className={className} title={title} onClick={(e) => e.stopPropagation()}>
      {children}
    </a>
  );
}

/** The name of a device, group, policy, app, person or script, opening it. Plain text when there is no
 * id, the thing was deleted, or the caller may not open its page. */
export function ObjLink({ kind, id, deleted, children }: { kind: Openable; id?: string | null; deleted?: boolean; children: ReactNode }) {
  if (!id || deleted) return <>{children}</>;
  return <InnerLink href={objectHref(kind, id)}>{children}</InnerLink>;
}

/** Several names, each opening its page, separated by commas. */
export function ObjLinks({ kind, items }: { kind: Openable; items: { id?: string | null; name: string }[] }) {
  return (
    <>
      {items.map((x, i) => (
        <Fragment key={x.id ?? `${i}`}>
          {i > 0 && ", "}
          <ObjLink kind={kind} id={x.id}>
            {x.name}
          </ObjLink>
        </Fragment>
      ))}
    </>
  );
}

/**
 * A QR code from the server. Always dark modules on solid white with a quiet zone, in dark mode too
 * (owner's rule, AGENTS.md §5), so phones scan it from any screen.
 */
export function QrCode({ svg, caption }: { svg: string; caption?: ReactNode }) {
  return (
    <figure className="qr">
      <div className="qr-code" dangerouslySetInnerHTML={{ __html: svg }} />
      {caption && <figcaption>{caption}</figcaption>}
    </figure>
  );
}

// ---- theme ----

export type ThemeChoice = "system" | "light" | "dark";
const THEME_KEY = "mydm.theme";

function saved(): ThemeChoice {
  const v = localStorage.getItem(THEME_KEY);
  return v === "light" || v === "dark" ? v : "system";
}

function resolve(choice: ThemeChoice): "light" | "dark" {
  if (choice !== "system") return choice;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** Apply the saved theme before the first paint (called once from main.tsx). */
export function applySavedTheme() {
  document.documentElement.dataset.theme = resolve(saved());
}

export function useTheme(): [ThemeChoice, (c: ThemeChoice) => void] {
  const [choice, setChoice] = useState<ThemeChoice>(saved);
  useEffect(() => {
    const apply = () => (document.documentElement.dataset.theme = resolve(choice));
    apply();
    if (choice === "system") localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, choice);
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (choice !== "system" || !mq) return;
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [choice]);
  return [choice, setChoice];
}

/** Three-way switch: follow the system, light or dark. */
export function ThemeSwitch() {
  const [choice, setChoice] = useTheme();
  const opts: [ThemeChoice, LucideIcon, string][] = [
    ["system", Monitor, t("Follow the system")],
    ["light", Sun, t("Light")],
    ["dark", Moon, t("Dark")],
  ];
  return (
    <div className="theme-switch" role="radiogroup" aria-label={t("Theme")}>
      {opts.map(([c, I, label]) => (
        <button key={c} role="radio" aria-checked={choice === c} title={label} className={choice === c ? "on" : ""} onClick={() => setChoice(c)}>
          <I size={15} aria-hidden="true" />
        </button>
      ))}
    </div>
  );
}

/**
 * Language picker: follow the system language, or one the console ships. `onSave` stores the choice on
 * the signed-in account ("system" for following the system) before the page reloads in the new language.
 */
export function LanguageSwitch({ onSave }: { onSave?: (choice: string) => Promise<unknown> }) {
  const [choice, setChoice] = useState(savedChoice);
  return (
    <label className="language-switch" title={t("Language")}>
      <Languages size={15} aria-hidden="true" />
      <select
        aria-label={t("Language")}
        value={choice}
        onChange={async (e) => {
          const c = e.target.value;
          setChoice(c);
          await onSave?.(c || "system").catch(() => undefined);
          chooseLanguage(c);
        }}
      >
        <option value="">{t("System language")}</option>
        {LANGUAGES.map((l) => (
          <option key={l.tag} value={l.tag} lang={l.tag}>
            {l.name}
          </option>
        ))}
      </select>
    </label>
  );
}
