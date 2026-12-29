// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Two admins for roles and accounts (setting roles.two_admin;
// docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles"): the
// requests that wait for another Owner, in words, with Approve and Deny, on the pages for accounts,
// roles, API tokens and single sign-on; and `roleApi`, which those pages send through, so that a
// held change says so instead of "done".
import { Fragment, type ReactNode, useEffect, useState } from "react";
import { Check, Clock, X } from "lucide-react";
import { api } from "./api";
import { fmtDateTime, t, tj } from "./i18n";
import { fail, type Flash } from "./pages";
import { nice, Note, Section, Status } from "./ui";

export interface RoleRequest {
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

/** A `202` answer: the request, and what is shown only now (a token, an import's passwords). */
export interface HeldChange {
  request: RoleRequest;
  token?: string;
  rows?: unknown;
}

/** The answer of a change, if it was held. */
export function heldChange(answer: unknown): HeldChange | null {
  const a = answer as HeldChange | null | undefined;
  const r = a?.request;
  return a && r && typeof r.digest === "string" && r.status === "pending" ? a : null;
}

/** Thrown by `roleApi` when a change waits: nothing has changed yet, so what would follow stops. */
export class RoleHeldError extends Error {
  constructor(readonly held: HeldChange) {
    super(t("This waits for a second admin: another Owner must approve it. Nothing has changed yet."));
    this.name = "RoleHeldError"; // i18n-ignore
  }
}

/** What a page says after a change didn't go through: waiting is no error. */
export function heldOrFail(e: unknown): Flash {
  return e instanceof RoleHeldError ? e.message : fail(e);
}

const CHANGED = "mydm-role-requests";

function orHeld<T>(answer: T): T {
  const held = heldChange(answer);
  if (!held) return answer;
  window.dispatchEvent(new Event(CHANGED));
  throw new RoleHeldError(held);
}

/** `api` for changes of roles, accounts, API tokens and single sign-on. */
export const roleApi = {
  post: async <T,>(path: string, body?: unknown): Promise<T> => orHeld(await api.post<T>(path, body)),
  put: async <T,>(path: string, body: unknown): Promise<T> => orHeld(await api.put<T>(path, body)),
  patch: async <T,>(path: string, body: unknown): Promise<T> => orHeld(await api.patch<T>(path, body)),
  del: async <T,>(path: string): Promise<T> => orHeld(await api.del<T>(path)),
};

/** What a request does; an operation of a newer server shows its own name. */
export function operationLabel(op: string): string {
  switch (op) {
    case "create_role":
      return t("Make a role");
    case "update_role":
      return t("Change a role");
    case "delete_role":
      return t("Delete a role");
    case "create_account":
      return t("Make a console account");
    case "import_accounts":
      return t("Import console accounts");
    case "update_account":
      return t("Give an account more rights");
    case "reset_account":
      return t("Reset or enable an account");
    case "create_token":
      return t("Make an API token");
    case "configure_oidc":
    case "configure_saml":
      return t("Change single sign-on");
  }
  return nice(op);
}

function wordLabel(name: string): string {
  switch (name) {
    case "name":
      return t("Name");
    case "new_name":
      return t("New name");
    case "description":
      return t("Description");
    case "permissions":
      return t("Permissions");
    case "role_permissions":
      return t("The role's permissions");
    case "added":
      return t("Added");
    case "removed":
      return t("Removed");
    case "held_by":
      return t("Held by");
    case "username":
      return t("Username");
    case "display":
      return t("Full name");
    case "role":
      return t("Role");
    case "role_before":
      return t("Role until now");
    case "device_groups":
      return t("Device groups");
    case "device_groups_before":
      return t("Device groups until now");
    case "require_phishing_resistant":
      return t("Require a security key");
    case "accounts":
      return t("Accounts");
    case "new_password":
      return t("New password");
    case "enabled":
      return t("Enabled");
    case "lifetime_days":
      return t("Lifetime in days");
    case "issuer":
      return t("Identity provider");
    case "client_id":
      return t("Client ID");
    case "callback":
      return t("Answers go to");
    case "groups_claim":
      return t("Groups claim");
    case "roles_claim":
      return t("App roles claim");
    case "subject_mode":
      return t("Person is identified by");
    case "groups_from":
      return t("Graph address");
    case "client_auth":
      return t("MyDM proves itself with");
    case "client_key":
      return t("Client certificate");
    case "assertion_encryption":
      return t("Encrypted assertions");
    case "new_client_secret":
      return t("New client secret");
    case "sign_in_address":
      return t("Sign-in address");
    case "metadata_address":
      return t("Metadata URL");
    case "certificates":
      return t("Certificates (SHA-256)");
    case "mappings":
      return t("Group → role");
  }
  return nice(name);
}

function wordValue(name: string, v: unknown): string {
  if (typeof v === "boolean") return v ? t("Yes") : t("No");
  if (name === "client_auth") return v === "private_key_jwt" ? t("Client certificate") : t("Client secret");
  if (name === "assertion_encryption") {
    if (v === "accept") return t("Accept them when they come");
    if (v === "offer") return t("Offer MyDM's certificate in its metadata");
    if (v === "require") return t("Require them, refuse plain ones");
  }
  if (name === "device_groups" || name === "device_groups_before") {
    if (v === null) return t("all devices");
    if (Array.isArray(v) && v.length === 0) return t("none");
  }
  if (Array.isArray(v)) return v.join(", ");
  if ((name === "role" || name === "role_before") && typeof v === "string") return v.includes(":") ? v : nice(v);
  return v == null || v === "" ? "—" : String(v);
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
      return t("Closed: something had changed");
    case "denied":
      return t("Denied");
    case "withdrawn":
      return t("Withdrawn");
    case "expired":
      return t("Expired");
    case "emergency":
      return t("Done at once with the emergency account");
  }
  return nice(s);
}

function Words({ r }: { r: RoleRequest }) {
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
export function RoleRequestList({ items, me, decide }: { items: RoleRequest[]; me: string | null; decide?: (r: RoleRequest, how: "approve" | "deny") => void }) {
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

/** A page for accounts, roles, API tokens or single sign-on, under the requests that wait. What it
 * shows is loaded again once a request was decided. */
export function WithRoleRequests({ canDecide, children }: { canDecide: boolean; children: ReactNode }) {
  const [items, setItems] = useState<RoleRequest[]>([]);
  const [me, setMe] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const [stamp, setStamp] = useState(0);
  useEffect(() => {
    if (!canDecide) return;
    const load = () =>
      void api
        .get<{ items: RoleRequest[] }>("/role-requests?limit=20")
        .then((r) => setItems(r.items))
        .catch(() => setItems([]));
    load();
    api
      .get<{ actor: string }>("/me")
      .then((m) => setMe(m.actor))
      .catch(() => setMe(null));
    window.addEventListener(CHANGED, load);
    return () => window.removeEventListener(CHANGED, load);
  }, [canDecide]);
  const decide = async (r: RoleRequest, how: "approve" | "deny") => {
    if (how === "approve" && !confirm(t("Approve this now? The server does it at once: {what}", { what: operationLabel(r.operation) }))) return;
    try {
      // The digest names exactly the request shown here.
      await api.post(`/role-requests/${r.id}/${how}`, how === "approve" ? { digest: r.digest } : undefined);
      setMsg({ tone: "ok", text: how === "approve" ? t("Approved and done.") : t("The request is closed; nothing was changed.") });
    } catch (x) {
      setMsg({ tone: "bad", text: (x as Error).message });
    }
    window.dispatchEvent(new Event(CHANGED));
    setStamp((n) => n + 1);
  };
  return (
    <>
      {(items.length > 0 || msg) && (
        <Section title={t("Roles and accounts and a second admin")} icon={Clock} className="pending-changes">
          <p className="muted">{t("While two-admin approval of roles and accounts is on, one Owner asks and another one approves whatever gives somebody more rights. Taking rights away goes through at once.")}</p>
          <RoleRequestList items={items} me={me} decide={canDecide ? decide : undefined} />
          {msg && <Note tone={msg.tone}>{msg.text}</Note>}
        </Section>
      )}
      <Fragment key={stamp}>{children}</Fragment>
    </>
  );
}
