// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps from a zip file or a single program (windows.archive_app@1): the value the upload form builds.

/** A program of the uploaded file, by its path in the whole zip. */
export type Row = { path: string; name: string; command: boolean; shortcut: boolean };

/** The path below `root`; null when it lies elsewhere. */
export function below(path: string, root: string): string | null {
  if (!root) return path;
  return path.toLowerCase().startsWith(`${root.toLowerCase()}/`) ? path.slice(root.length + 1) : null;
}

/** The setting value for what the person ticked; programs outside the chosen folder are left out. */
export function archiveValue(base: Record<string, unknown>, root: string, rows: Row[]): Record<string, unknown> {
  const inside = rows.flatMap((r) => {
    const path = below(r.path, root);
    return path && r.name.trim() ? [{ ...r, path, name: r.name.trim() }] : [];
  });
  const list = (rs: typeof inside) => rs.map((r) => ({ path: r.path, name: r.name }));
  const out: Record<string, unknown> = { ...base, commands: list(inside.filter((r) => r.command)) };
  const shortcuts = list(inside.filter((r) => r.shortcut));
  if (shortcuts.length) out.shortcuts = shortcuts;
  if (base.kind === "zip") out.root = root;
  return out;
}

/** Command names used twice (Windows ignores upper and lower case). */
export function twice(rows: Row[], root: string): string[] {
  const seen = new Set<string>();
  const out = new Set<string>();
  for (const r of rows.filter((r) => r.command && below(r.path, root) !== null)) {
    const k = r.name.trim().toLowerCase();
    if (seen.has(k)) out.add(r.name.trim());
    seen.add(k);
  }
  return [...out];
}
