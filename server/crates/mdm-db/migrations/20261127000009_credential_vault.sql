-- Credential vault (PLAN.md, "Credential vault: rotating device admin accounts").
-- Expand only: a new key role and new tables; nothing existing changes meaning.

-- The vault key (X25519) lives beside the signing keys: same kid, statuses, manifest and KEK-wrapped
-- material, role 'vault', algorithm 'x25519'. It never signs.
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_role_check;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_role_check
    CHECK (role IN ('trust_root', 'policy', 'command', 'release', 'vault'));

-- One row per managed account on a device: what the vault believes is set, and what the device
-- last reported.
CREATE TABLE device_credentials (
    tenant_id              uuid NOT NULL REFERENCES tenants (id),
    device_id              uuid NOT NULL REFERENCES devices (id),
    account                text NOT NULL,
    -- Version the vault believes is set on the account (latest applied).
    current_counter        bigint,
    -- ok | rollback (device restored from an earlier state) | unknown (device holds a version the
    -- vault doesn't know) | never (nothing escrowed yet)
    state                  text NOT NULL DEFAULT 'never'
                             CHECK (state IN ('never', 'ok', 'rollback', 'unknown')),
    reported_counter       bigint,
    reported_epoch         text,
    reported_at            timestamptz,
    grace_hours            integer NOT NULL DEFAULT 8,
    rollback_detected_at   timestamptz,
    rollback_counter       bigint,          -- the version the restored device holds
    rotate_requested_at    timestamptz,     -- console/API "rotate now", cleared by the next rotation
    rotate_requested_by    text,
    rotate_after           timestamptz,     -- set by a view: rotate once the grace period passes
    last_viewed_at         timestamptz,
    last_viewed_by         text,
    rotated_at             timestamptz,
    created_at             timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_id, account)
);

-- Every escrowed version, never deleted except by audited pruning. `sealed` is the device's
-- vault_seal@1 item as stored (re-sealed to a newer vault key when that key rolls).
CREATE TABLE credential_versions (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    device_id      uuid NOT NULL REFERENCES devices (id),
    account        text NOT NULL,
    counter        bigint NOT NULL CHECK (counter > 0),
    epoch          text NOT NULL,
    vault_kid      text NOT NULL,
    sealed         jsonb NOT NULL,
    -- pending (escrowed, not yet confirmed set) | applied | failed (never set) |
    -- uncertain (interrupted: may or may not have been set; kept viewable)
    status         text NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'applied', 'failed', 'uncertain')),
    reason         text NOT NULL,
    boot_id        text,
    detail         text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    applied_at     timestamptz,
    UNIQUE (tenant_id, device_id, account, counter),
    FOREIGN KEY (tenant_id, device_id, account)
        REFERENCES device_credentials (tenant_id, device_id, account)
);

CREATE INDEX credential_versions_by_kid ON credential_versions (tenant_id, vault_kid);
