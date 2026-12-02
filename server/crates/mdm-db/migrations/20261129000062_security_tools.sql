-- Security tools inventory (PLAN.md, Device inventory and change history: security tools).
-- Current products per device, filled from the `security_tools` inventory section like
-- device_apps; the change history stays in inventory_changes. Expand only.
CREATE TABLE device_security_tools (
    device_id       uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    product_key     text NOT NULL,
    name            text NOT NULL,
    vendor          text,
    categories      text[] NOT NULL DEFAULT '{}',
    version         text,
    running         boolean,
    enabled         boolean,
    sig_version     text,
    sig_updated_at  timestamptz,
    sig_up_to_date  boolean,
    first_seen      timestamptz NOT NULL,
    last_seen       timestamptz NOT NULL,
    PRIMARY KEY (device_id, product_key)
);

CREATE INDEX device_security_tools_key_idx ON device_security_tools (product_key);
