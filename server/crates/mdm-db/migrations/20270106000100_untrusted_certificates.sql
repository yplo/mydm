-- Windows refuses what a revoked intermediate CA signed or issued
-- (docs/design/untrusted-certificates.md; owner, 29 Dec 2026).
-- Expand-only: the release before this one ignores these columns and stops sending the block.
ALTER TABLE cert_authorities
    ADD COLUMN blocked_at timestamptz,
    ADD COLUMN blocked_by text,
    -- When an admin, or the server for a CA nothing in use depends on, chose to block it or not.
    -- NULL on a revoked CA: revoked by a release that couldn't block, so nobody has chosen yet.
    ADD COLUMN block_decided_at timestamptz;
