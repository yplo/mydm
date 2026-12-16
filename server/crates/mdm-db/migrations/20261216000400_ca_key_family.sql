-- RSA and ECDSA chains side by side (owner, 16 Dec 2026): each CA belongs to a key family, and
-- each family has its own root rotation and one active intermediate per role. Every CA made
-- before is ECDSA (P-256).
ALTER TABLE cert_authorities
    ADD COLUMN key_family text NOT NULL DEFAULT 'ecdsa' CHECK (key_family IN ('ecdsa', 'rsa'));

DROP INDEX IF EXISTS cert_authorities_one_active;
CREATE UNIQUE INDEX cert_authorities_one_active ON cert_authorities (tenant_id, role, key_family)
    WHERE status = 'active' AND role <> 'root';
