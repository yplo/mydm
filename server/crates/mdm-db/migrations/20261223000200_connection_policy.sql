-- The built-in policy "MyDM connection" (docs/design/server-access-policy.md): kept by mdm-api
-- (`server_access::sync`) beside the roots policy, assigned to every group at the highest
-- priority. Expand-only: older servers ignore the column.
ALTER TABLE root_policies ADD COLUMN connection_policy_id uuid UNIQUE REFERENCES policies (id);
