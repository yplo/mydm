-- Edge certificates (docs/design/network-edge-and-staging-sites.md, "Joining"; owner's decision
-- 5 Dec 2026: a separate `edge` intermediate). The CA role `edge` is allowed, and an issued
-- certificate can belong to an edge instead of a device. Expand-only: the role list only grows.
ALTER TABLE cert_authorities DROP CONSTRAINT cert_authorities_role_check;
ALTER TABLE cert_authorities ADD CONSTRAINT cert_authorities_role_check
    CHECK (role = ANY (ARRAY['root', 'device_identity', 'server_tls', 'network', 'edge']));
ALTER TABLE issued_certs ADD COLUMN edge_id uuid REFERENCES edges (id);
CREATE INDEX issued_certs_edge_idx ON issued_certs (edge_id, not_after DESC) WHERE edge_id IS NOT NULL;
