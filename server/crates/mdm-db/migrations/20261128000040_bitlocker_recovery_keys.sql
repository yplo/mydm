-- BitLocker recovery keys in the credential vault (docs/contracts/v1.md §15; PLAN.md, "Remote
-- unlock and password reset", disk recovery key). Expand only: two nullable columns and an index.
-- A BitLocker volume is a vault account named `bitlocker:<volume guid>`; its versions are the
-- recovery passwords, sealed like every vault secret.

-- Where the volume is mounted (`C:`), as the agent last reported it; NULL for password accounts.
ALTER TABLE device_credentials ADD COLUMN label text;

-- The recovery key ID (BitLocker protector GUID, `{...}` upper case) Windows shows on the recovery
-- screen; not secret. NULL for password accounts and for a key not yet added.
ALTER TABLE credential_versions ADD COLUMN key_id text;

CREATE INDEX credential_versions_by_key_id ON credential_versions (tenant_id, key_id)
    WHERE key_id IS NOT NULL;
