// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Whether a policy's editor has anything to sign or save. The server decides the same again
// (mdm-api/src/unpublished.rs): a version that says the same as the one before isn't signed.
import type { PolicyStack } from "./api";
import { t } from "./i18n";

/** `GET /policies/{id}/unpublished`. A reason this console doesn't know still counts as a change. */
export interface Unpublished {
  version: number | null;
  reasons: string[];
  draft?: boolean;
}

export interface EditorState {
  /** What the server says; null until it has answered. */
  server: Unpublished | null;
  latest: number;
  /** Changes in the editor that aren't saved yet. */
  dirty: boolean;
  hasDraft: boolean;
  /** Settings that differ from the published version; null while that isn't known. */
  changes: number | null;
  stackChanged: boolean;
  /** The policy has settings or layers at all. */
  filled: boolean;
}

export interface PublishState {
  publish: boolean;
  save: boolean;
  /** Only a new version gets a valid signature: offered as an action of its own. */
  signAgain: boolean;
  /** Changes that nobody made in the editor. */
  others: string[];
}

export function publishState(e: EditorState): PublishState {
  const others = (e.server?.reasons ?? []).filter((r) => r !== "signature");
  const edited = e.stackChanged || (e.changes ?? 0) > 0;
  const differs = e.dirty || !e.hasDraft ? edited : (e.server?.draft ?? edited);
  const publish = e.latest === 0 ? e.filled : differs || others.length > 0;
  return {
    publish,
    // An earlier draft that was changed back is saved as well, or it would keep what was taken back.
    save: e.dirty && (e.hasDraft || edited),
    signAgain: !publish && !e.hasDraft && !!e.server?.reasons.includes("signature"),
    others,
  };
}

/** Layers and exceptions, as they are compared. */
export const stackKey = (s: PolicyStack | null) => (s ? JSON.stringify([s.layers, s.exceptions]) : "");

export function reasonText(reason: string): string {
  switch (reason) {
    case "name":
      return t("the policy's name");
    case "filled_in":
      return t("what MyDM fills in, such as an app's details or an app list");
    case "base":
      return t("a policy or template it is built on");
    default:
      return t("something this console doesn't know yet");
  }
}
