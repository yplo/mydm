-- Network certificates of phones (docs/contracts/v1.md §54): company Wi-Fi with EAP-TLS. They name
-- their device in a column of their own, because a certificate with `device_id` signs the device in
-- to MyDM, and these must never do that. Expand-only: older releases ignore both columns.
ALTER TABLE issued_certs ADD COLUMN network_device_id uuid REFERENCES devices (id);
-- A newer certificate took its place; revoked a few days later.
ALTER TABLE issued_certs ADD COLUMN replaced_at timestamptz;
CREATE INDEX issued_certs_network_idx ON issued_certs (network_device_id, created_at DESC)
    WHERE network_device_id IS NOT NULL;
ALTER TABLE issued_certs ADD CONSTRAINT issued_certs_one_purpose
    CHECK (network_device_id IS NULL OR (device_id IS NULL AND edge_id IS NULL AND staging_id IS NULL));
