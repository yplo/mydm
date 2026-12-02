-- Staging's copy of secret settings it needs (the outbound proxy password), sealed to the
-- feed-credential key (vault_seal@1) because staging never holds the KEK. Written by mdm-api in
-- the same transaction as the KEK-sealed setting. Expand-only.

CREATE TABLE staging_secrets (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    key         text NOT NULL CHECK (length(key) BETWEEN 1 AND 100),
    sealed      text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key)
);
