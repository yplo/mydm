-- Device identity details (serial already exists): asset tag (admin-set or read from the device)
-- and IMEIs of every SIM slot.
ALTER TABLE devices
    ADD COLUMN asset_tag text,
    ADD COLUMN asset_tag_source text CHECK (asset_tag_source IN ('admin', 'device')),
    ADD COLUMN imeis text[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS devices_tenant_serial_idx ON devices (tenant_id, serial);
CREATE INDEX devices_asset_tag_idx ON devices (tenant_id, asset_tag);
CREATE INDEX devices_imeis_idx ON devices USING gin (imeis);
