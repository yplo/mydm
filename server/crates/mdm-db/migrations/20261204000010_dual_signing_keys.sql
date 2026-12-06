-- Dual signing with ML-DSA-65 (docs/contracts/v1.md §29): a role has one active key per
-- algorithm (Ed25519, or X25519 for the vault, and ML-DSA-65 beside it). Expand only: the old
-- index allowed fewer rows than this one.
CREATE UNIQUE INDEX signing_keys_one_active_per_alg ON signing_keys (tenant_id, role, algorithm) WHERE status = 'active';
DROP INDEX signing_keys_one_active;

-- Signatures added later to envelopes already stored (dual signing, §29): when an ML-DSA-65 key
-- becomes active, the server signs the stored policy versions, group manifests and open commands
-- of its role again, so devices that check both keys accept them. The stored envelopes stay as
-- they were (insert-only); the device API attaches these when it serves them.
CREATE TABLE envelope_signatures (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    payload_type    text NOT NULL,
    payload_sha256  text NOT NULL,
    kid             text NOT NULL,
    alg             text NOT NULL,
    sig             text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, payload_type, payload_sha256, kid)
);
