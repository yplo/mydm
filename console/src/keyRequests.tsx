// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Two admins for key operations (setting keys.two_admin; docs/design/key-inventory-and-rotation.md,
// "Build spec: two admins for key operations"): the requests that wait for another Owner, in words,
// with Approve and Deny, on the pages where keys and certificate authorities are managed; and
// `keyApi`, which those pages send through, so that a held operation says so instead of "done".
import { Fragment, type ReactNode, useEffect, useState } from "react";
import { Check, Clock, X } from "lucide-react";
import { api } from "./api";
import { fmtDateTime, t, tj } from "./i18n";
import { nice, Note, Section, Status } from "./ui";

export interface KeyRequest {
  id: string;
  operation: string;
  target: string;
  digest: string;
  summary: { name: string; value: unknown }[];
  requested_by: string;
  requested_at: string;
  expires_at: string;
  status: string;
  decided_by?: string | null;
  decided_at?: string | null;
  result?: string | null;
}

/** The request in a `202` answer of a key operation, if it was held. */
export function heldRequest(answer: unknown): KeyRequest | null {
  const r = (answer as { request?: KeyRequest } | null)?.request;
  return r && typeof r.digest === "string" && r.status === "pending" ? r : null;
}

/** Thrown by `keyApi` when an operation waits: nothing has changed yet, so what would follow stops. */
export class HeldError extends Error {
  constructor(readonly request: KeyRequest) {
    super(t("This waits for a second admin: another Owner must approve it. Nothing has changed yet."));
    this.name = "HeldError"; // i18n-ignore
  }
}

const CHANGED = "mydm-key-requests";

/** `api` for key operations. */
export const keyApi = {
  get: api.get,
  post: async <T,>(path: string, body?: unknown): Promise<T> => {
    const answer = await api.post<T>(path, body);
    const held = heldRequest(answer);
    if (!held) return answer;
    window.dispatchEvent(new Event(CHANGED));
    throw new HeldError(held);
  },
};

/** What a request does; an operation of a newer server shows its own name. */
export function operationLabel(op: string): string {
  switch (op) {
    case "generate_key":
      return t("Make a new signing key");
    case "add_trust_root":
      return t("Register a trust root");
    case "add_release_key":
      return t("Register a release key");
    case "add_publisher_keys":
      return t("Allow the publisher's key");
    case "activate_key":
      return t("Activate a signing key");
    case "retire_key":
      return t("Retire a signing key");
    case "revoke_key":
      return t("Revoke a signing key");
    case "publish_manifest":
      return t("Publish a key manifest");
    case "add_root":
      return t("Register a root CA");
    case "activate_root":
      return t("Switch to another root CA");
    case "retire_root":
      return t("Retire a root CA");
    case "create_intermediate":
      return t("Create an intermediate CA");
    case "add_intermediate_certificate":
      return t("Put an intermediate CA's certificate in use");
    case "withdraw_intermediate":
      return t("Withdraw an intermediate CA");
    case "block_intermediate":
      return t("Block a revoked CA on Windows devices");
    case "unblock_intermediate":
      return t("Allow a blocked CA again on Windows devices");
    case "stop_signatures":
      return t("Stop trusting a kind of code signature");
    case "trust_signatures":
      return t("Trust a kind of code signature again");
  }
  return nice(op);
}

function wordLabel(name: string): string {
  switch (name) {
    case "role":
      return t("Role");
    case "algorithm":
      return t("Algorithm");
    case "kid":
      return t("Key");
    case "key_type":
    case "key_family":
      return t("Key type");
    case "fingerprint":
    case "sha256":
      return t("SHA-256 fingerprint");
    case "lifetime_days":
      return t("Lifetime in days");
    case "status":
      return t("Status");
    case "replaces":
      return t("Replaces");
    case "replacement":
      return t("Replaced by");
    case "reason":
      return t("Reason");
    case "version":
      return t("Version");
    case "signed_by":
      return t("Signed by");
    case "added":
      return t("Added");
    case "changed":
      return t("Changed");
    case "removed":
      return t("Removed");
    case "revoked":
      return t("Revoked");
    case "required_algorithms":
      return t("Required signature algorithms");
    case "subject":
      return t("Name in the certificate");
    case "issuer":
      return t("Issuer");
    case "valid_until":
      return t("Valid until");
    case "cross_signed":
      return t("Signed by the root before");
    case "compromised":
      return t("The key may have leaked");
    case "signatures":
      return t("Kind of signature");
    case "block":
      return t("Also blocked on Windows devices");
    case "files_left_behind":
      return t("Files that keep a refused signature");
    case "devices_left_behind":
      return t("Devices that lose their connection");
  }
  return nice(name);
}

function wordValue(name: string, v: unknown): string {
  if (typeof v === "boolean") return v ? t("Yes") : t("No");
  if (Array.isArray(v)) return v.join(", ");
  if (name === "signatures" && typeof v === "string") return v.toUpperCase();
  if (name === "valid_until" && typeof v === "string") return fmtDateTime(v);
  if ((name === "role" || name === "status") && typeof v === "string") return nice(v);
  return v == null ? "—" : String(v);
}

function statusLabel(s: string): string {
  switch (s) {
    case "pending":
      return t("Waiting for approval");
    case "done":
      return t("Done");
    case "failed":
      return t("Failed");
    case "stale":
      return t("Closed: the keys had changed");
    case "denied":
      return t("Denied");
    case "withdrawn":
      return t("Withdrawn");
    case "expired":
      return t("Expired");
    case "emergency":
      return t("Done at once by one admin");
  }
  return nice(s);
}

function Words({ r }: { r: KeyRequest }) {
  return (
    <table>
      <tbody>
        {r.summary.map((w) => (
          <tr key={w.name}>
            <th scope="row">{wordLabel(w.name)}</th>
            <td style={{ overflowWrap: "anywhere" }}>{wordValue(w.name, w.value)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** The requests themselves; `decide` is left out for people who only look. */
export function KeyRequestList({ items, me, decide }: { items: KeyRequest[]; me: string | null; decide?: (r: KeyRequest, how: "approve" | "deny") => void }) {
  const open = items.filter((r) => r.status === "pending");
  const closed = items.filter((r) => r.status !== "pending");
  return (
    <>
      {open.map((r) => {
        const mine = r.requested_by === me;
        return (
          <div className="pending-change" key={r.id}>
            <p>
              <strong>{operationLabel(r.operation)}</strong>
              <br />
              {tj("{who} asked {when}", { who: <strong>{r.requested_by}</strong>, when: fmtDateTime(r.requested_at) })}
              <span className="small muted"> · {t("expires {when}", { when: fmtDateTime(r.expires_at) })}</span>
            </p>
            <Words r={r} />
            {decide && (
              <div className="row">
                {!mine && (
                  <button className="primary" onClick={() => decide(r, "approve")}>
                    <Check aria-hidden="true" /> {t("Approve")}
                  </button>
                )}
                <button onClick={() => decide(r, "deny")}>
                  <X aria-hidden="true" /> {mine ? t("Withdraw") : t("Deny")}
                </button>
                {mine && <span className="small muted">{t("A different Owner must approve your own request.")}</span>}
              </div>
            )}
          </div>
        );
      })}
      {closed.length > 0 && (
        <details>
          <summary>{t("Earlier requests")}</summary>
          {closed.map((r) => (
            <div className="pending-change" key={r.id}>
              <p>
                <strong>{operationLabel(r.operation)}</strong> <Status value={r.status} label={statusLabel(r.status)} />
                <br />
                {tj("{who} asked {when}", { who: <strong>{r.requested_by}</strong>, when: fmtDateTime(r.requested_at) })}
                {r.decided_by && r.status !== "emergency" && (
                  <>
                    {" "}
                    · {tj("decided by {who} {when}", { who: <strong>{r.decided_by}</strong>, when: fmtDateTime(r.decided_at) })}
                  </>
                )}
                {r.result && <> · {r.result}</>}
              </p>
              <Words r={r} />
            </div>
          ))}
        </details>
      )}
    </>
  );
}

/** A page with keys or certificate authorities, under the requests that wait. What it shows is
 * loaded again once a request was decided. */
export function WithKeyRequests({ canDecide, children }: { canDecide: boolean; children: ReactNode }) {
  const [items, setItems] = useState<KeyRequest[]>([]);
  const [me, setMe] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const [stamp, setStamp] = useState(0);
  const load = () =>
    void api
      .get<{ items: KeyRequest[] }>("/key-requests?limit=20")
      .then((r) => setItems(r.items))
      .catch(() => setItems([]));
  useEffect(() => {
    load();
    api
      .get<{ actor: string }>("/me")
      .then((m) => setMe(m.actor))
      .catch(() => setMe(null));
    window.addEventListener(CHANGED, load);
    return () => window.removeEventListener(CHANGED, load);
  }, []);
  const decide = async (r: KeyRequest, how: "approve" | "deny") => {
    if (how === "approve" && !confirm(t("Approve this now? The server does it at once: {what}", { what: operationLabel(r.operation) }))) return;
    try {
      // The digest names exactly the request shown here.
      await api.post(`/key-requests/${r.id}/${how}`, how === "approve" ? { digest: r.digest } : undefined);
      setMsg({ tone: "ok", text: how === "approve" ? t("Approved and done.") : t("The request is closed; nothing was changed.") });
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
    }
    load();
    setStamp((n) => n + 1);
  };
  return (
    <>
      {(items.length > 0 || msg) && (
        <Section title={t("Key operations and a second admin")} icon={Clock} className="pending-changes">
          <p className="muted">{t("While two-admin approval of key operations is on, one Owner asks and another one approves. Only revoking a key or authority goes through at once.")}</p>
          <KeyRequestList items={items} me={me} decide={canDecide ? decide : undefined} />
          {msg && <Note tone={msg.tone}>{msg.text}</Note>}
        </Section>
      )}
      <Fragment key={stamp}>{children}</Fragment>
    </>
  );
}
