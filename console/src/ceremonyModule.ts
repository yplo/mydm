// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Loads the key ceremony's WebAssembly module (server/crates/mdm-ceremony, served at ceremony/) and
// saves files the browser made.
import type { Ceremony } from "./keySetupSteps";

/** Loads the WebAssembly module once, from the console's own files. */
let loading: Promise<Ceremony> | null = null;
export function ceremony(): Promise<Ceremony> {
  loading ??= (async () => {
    const url = new URL("ceremony/mdm_ceremony.js", document.baseURI).href;
    const m = await import(/* @vite-ignore */ url);
    await m.default();
    return m as unknown as Ceremony;
  })();
  return loading;
}

export function download(bytes: Uint8Array, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([bytes as BlobPart], { type: "application/octet-stream" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
}
