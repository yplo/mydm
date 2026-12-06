// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A file field (`x-editor: "file"`, owner 5 Dec 2026, first for mdm.agent_ui@1
// `store_icon_pack`): uploads the chosen file to the content store (POST /api/v1/content) and
// holds {sha256, size, name}. `x-file` gives the accepted extensions and the largest size.

import { useRef, useState } from "react";
import { Trash2, Upload } from "lucide-react";
import { api, type JsonSchema } from "./api";
import { t } from "./i18n";

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export function FileField({
  name,
  schema,
  value,
  onChange,
  required,
}: {
  name: string;
  schema: JsonSchema;
  value: Json | undefined;
  onChange: (v: Json | undefined) => void;
  required?: boolean;
}) {
  const spec = (schema["x-file"] ?? {}) as { accept?: string; max_bytes?: number };
  const v = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as {
    sha256?: string;
    size?: number;
    name?: string;
  };
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const file = useRef<HTMLInputElement>(null);

  const pick = async (f: File | undefined) => {
    if (!f) return;
    setErr(undefined);
    if (spec.max_bytes && f.size > spec.max_bytes) {
      setErr(`${f.name}: ${Math.round(f.size / 1048576)} MB > ${Math.round(spec.max_bytes / 1048576)} MB`);
      return;
    }
    setBusy(true);
    try {
      const blob = await api.upload<{ sha256: string; size: number }>("/content", f);
      onChange({ sha256: blob.sha256, size: blob.size, name: f.name.slice(0, 200) });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  };

  return (
    <fieldset className="image-field">
      <legend>
        {schema.title ?? name}
        {required ? " *" : ""}
      </legend>
      {schema.description && <p className="hint">{schema.description}</p>}
      {v.sha256 && (
        <p className="small-text">
          {v.name ?? ""} · <span className="mono">{v.sha256.slice(0, 12)}</span>
          {v.size ? ` · ${Math.max(1, Math.round(v.size / 1024))} KB` : ""}
        </p>
      )}
      <div className="row">
        <button type="button" disabled={busy} onClick={() => file.current?.click()}>
          <Upload size={14} /> {busy ? t("Uploading…") : t("Upload a package")}
        </button>
        {v.sha256 && (
          <button type="button" onClick={() => onChange(undefined)}>
            <Trash2 size={14} /> {t("Remove")}
          </button>
        )}
      </div>
      <input ref={file} type="file" accept={spec.accept} hidden onChange={(e) => pick(e.target.files?.[0])} />
      {err && <p className="error">{err}</p>}
    </fieldset>
  );
}
