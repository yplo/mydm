-- A signing certificate ends with the CA that issued it (docs/design/code-signing.md, "What the
-- server does"). New revocations do this themselves; this brings earlier ones in line. The groups'
-- Settings policies follow within a minute (mdm_api::windows_update::round).
UPDATE signing_certs c SET status = 'revoked', retired_at = now()
  FROM cert_authorities a
 WHERE a.id = c.ca_id AND a.tenant_id = c.tenant_id
   AND a.status = 'revoked' AND c.status <> 'revoked';
