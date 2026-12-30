// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// API documentation page (#/api-docs, #/api-docs/<operation>): the calls of /api/v1 the signed-in
// person's role may use, with parameters, bodies, answers and an example, read from the server's own
// OpenAPI document (docs/design/rest-api-and-webhooks.md, "Spec"). Read-only: it never sends a call.
import { useMemo, useState, type ReactNode } from "react";
import { Braces, Download, Search } from "lucide-react";
import { areas, curl, fields, jsonSchema, searchAreas, typeName, values, type ApiDoc, type Call, type Field, type Schema } from "./apiDocs";
import { t, tn } from "./i18n";
import { useLoad } from "./pages";
import { CopyButton } from "./copy";
import { Empty, Note, Section } from "./ui";
import { useKeptText } from "./place";

export function ApiDocsPage({ operation }: { operation?: string }) {
  const [doc, err] = useLoad<ApiDoc>("/openapi.json");
  const [q, setQ] = useKeptText("apiDocs");
  const all = useMemo(() => (doc ? areas(doc) : []), [doc]);
  const shown = useMemo(() => {
    if (!operation) return searchAreas(all, q);
    return all.map((a) => ({ ...a, calls: a.calls.filter((c) => c.operationId === operation) })).filter((a) => a.calls.length);
  }, [all, q, operation]);
  if (err) return <Note tone="bad">{err}</Note>;
  if (!doc) return <p className="muted">{t("Loading…")}</p>;
  const count = shown.reduce((n, a) => n + a.calls.length, 0);
  const save = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "mydm-openapi.json"; // i18n-ignore
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <>
      <Section
        title={t("Calls you can use")}
        icon={Braces}
        actions={
          <button onClick={save}>
            <Download size={16} aria-hidden="true" /> {t("Download OpenAPI file")}
          </button>
        }
      >
        <p>{t("Scripts call these with an API token, which has its own role. You see the calls your own role may use.")}</p>
        <p className="small muted">{t("New fields and values can appear in any release. Ignore the ones you don't know.")}</p>
        {operation ? (
          <p>
            <a href="#/api-docs">{t("Show all calls")}</a>
          </p>
        ) : (
          <div className="searchbox">
            <Search size={16} aria-hidden="true" />
            <input className="search" type="search" aria-label={t("Search")} placeholder={t("Search by path, words or permission")} value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
        )}
        <p className="small muted">{tn(count, "{n} call", "{n} calls")}</p>
      </Section>
      {count === 0 && <Empty icon={Search}>{t("No call matches.")}</Empty>}
      {shown.map((a) => (
        <Section key={a.name} title={<span className="mono">{a.name}</span>}>
          {a.calls.map((c) => (
            <CallDetails key={c.operationId} doc={doc} call={c} open={!!operation} />
          ))}
        </Section>
      ))}
    </>
  );
}

/** Text from a code comment, with its `quoted` parts as code. */
function codeText(text: string): ReactNode {
  return text.split("`").map((part, i) => (i % 2 ? <code key={i}>{part}</code> : part));
}

function CallDetails({ doc, call: c, open: initially }: { doc: ApiDoc; call: Call; open: boolean }) {
  const [open, setOpen] = useState(initially);
  return (
    <details className="api-call" open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>
        <span className={`api-method api-${c.method.toLowerCase()}`}>{c.method}</span>
        <span className="mono">{c.path}</span>
        {c.summary && <span className="api-summary">{codeText(c.summary)}</span>}
      </summary>
      {open && <CallBody doc={doc} call={c} />}
    </details>
  );
}

function CallBody({ doc, call: c }: { doc: ApiDoc; call: Call }) {
  const params: Field[] = (c.parameters ?? []).map((p) => ({
    name: p.name,
    type: typeName(doc, p.schema),
    required: p.required ?? false,
    nullable: false,
    description: p.description,
    values: values(doc, p.schema),
    schema: {},
  }));
  const inPath = params.filter((_, i) => c.parameters?.[i].in === "path");
  const inQuery = params.filter((_, i) => c.parameters?.[i].in === "query");
  const command = curl(doc, c, window.location.origin);
  const permission = c["x-mydm-permission"];
  return (
    <div className="api-body">
      <p className="small">
        {permission === "public" ? t("Needs no sign-in.") : permission === "session" ? t("Any signed-in caller may use it.") : <>{t("Permission:")} <code>{permission}</code></>}
        {" · "}
        <a href={`#/api-docs/${c.operationId}`}>{t("Link to this call")}</a>
      </p>
      {inPath.length > 0 && (
        <>
          <h4>{t("In the path")}</h4>
          <Fields doc={doc} rows={inPath} />
        </>
      )}
      {inQuery.length > 0 && (
        <>
          <h4>{t("In the query")}</h4>
          <Fields doc={doc} rows={inQuery} />
        </>
      )}
      {c.requestBody && (
        <>
          <h4>{c.requestBody.required ? t("Body") : t("Body (optional)")}</h4>
          <Shape doc={doc} schema={jsonSchema(c.requestBody.content)} file={!c.requestBody.content["application/json"]} />
        </>
      )}
      {Object.entries(c.responses)
        .filter(([code]) => code !== "default")
        .map(([code, r]) => (
          <div key={code}>
            <h4>{t("Answer {code}", { code })}</h4>
            {r.content ? <Shape doc={doc} schema={jsonSchema(r.content)} answer /> : <p className="small muted">{code === "204" || r.description.includes("no body") ? t("No body.") : t("Not described.")}</p>}
          </div>
        ))}
      <h4>{t("Example")}</h4>
      <pre>{command}</pre>
      <CopyButton text={command} />
    </div>
  );
}

/** What a body or an answer holds: its type, then its fields. */
function Shape({ doc, schema, file, answer }: { doc: ApiDoc; schema?: Schema; file?: boolean; answer?: boolean }) {
  if (file) return <p className="small">{t("The file's bytes.")}</p>;
  const rows = fields(doc, schema);
  if (!schema || (rows.length === 0 && typeName(doc, schema) === "any")) return <p className="small muted">{t("JSON, not described further.")}</p>;
  return (
    <>
      <p className="small mono">{typeName(doc, schema)}</p>
      {rows.length > 0 && <Fields doc={doc} rows={rows} answer={answer} />}
    </>
  );
}

function Fields({ doc, rows, answer }: { doc: ApiDoc; rows: Field[]; answer?: boolean }) {
  return (
    <table className="api-fields">
      <thead>
        <tr>
          <th>{t("Name")}</th>
          <th>{t("Type")}</th>
          <th>{t("Description")}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((f) => (
          <tr key={f.name}>
            <td>
              <span className="mono">{f.name}</span>
              {f.required && <div className="small muted">{answer ? t("always there") : t("required")}</div>}
            </td>
            <td className="mono">
              {f.type}
              {f.nullable && " or null" /* i18n-ignore */}
            </td>
            <td>
              {f.description && codeText(f.description)}
              {f.values.length > 0 && <div className="small mono">{f.values.join(", ")}</div>}
              <Nested doc={doc} schema={f.schema} answer={answer} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** The fields of a nested object, made only when opened (types may refer to themselves). */
function Nested({ doc, schema, answer }: { doc: ApiDoc; schema: Schema; answer?: boolean }) {
  const [open, setOpen] = useState(false);
  const rows = useMemo(() => fields(doc, schema), [doc, schema]);
  if (rows.length === 0) return null;
  return (
    <details open={open} onToggle={(e) => (e.stopPropagation(), setOpen(e.currentTarget.open))}>
      <summary>{tn(rows.length, "{n} field", "{n} fields")}</summary>
      {open && <Fields doc={doc} rows={rows} answer={answer} />}
    </details>
  );
}
