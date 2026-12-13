// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// File paths as a folder tree, for an app's files merged over all devices (appFileTree.tsx).

export interface TreeNode<T> {
  /** One folder or file name, or several folders that hold nothing else (`C:\\Program Files\\App`). */
  name: string;
  path: string;
  folders: TreeNode<T>[];
  files: { name: string; item: T }[];
}

/** Windows paths are told by their backslash or drive, and compared without regard to capitals. */
export function fileTree<T extends { path: string }>(items: T[]): TreeNode<T>[] {
  const root: TreeNode<T> = { name: "", path: "", folders: [], files: [] };
  const known = new Map<string, TreeNode<T>>();
  let sep = "/";
  for (const item of items) {
    const windows = /^[A-Za-z]:|\\/.test(item.path);
    sep = windows ? "\\" : "/";
    const parts = item.path.split(windows ? /[\\/]/ : "/");
    const file = parts.pop() ?? item.path;
    let at = root;
    let path = "";
    parts.forEach((part, i) => {
      path = i === 0 ? part : path + sep + part;
      const key = windows ? path.toLowerCase() : path;
      let next = known.get(key);
      if (!next) {
        next = { name: part, path, folders: [], files: [] };
        known.set(key, next);
        at.folders.push(next);
      }
      at = next;
    });
    at.files.push({ name: file, item });
  }
  const tidy = (n: TreeNode<T>): TreeNode<T> => {
    let x = n;
    while (x.files.length === 0 && x.folders.length === 1) {
      const only = x.folders[0];
      x = { ...only, name: x.name + sep + only.name };
    }
    return {
      ...x,
      folders: x.folders.map(tidy).sort((a, b) => a.name.localeCompare(b.name)),
      files: [...x.files].sort((a, b) => a.name.localeCompare(b.name)),
    };
  };
  return root.folders.map(tidy).sort((a, b) => a.name.localeCompare(b.name));
}
