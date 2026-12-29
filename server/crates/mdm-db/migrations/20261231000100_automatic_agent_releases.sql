-- Agent versions taken from the publisher's index without a release signed by the tenant
-- (docs/design/automatic-agent-releases.md). Additive: the previous release ignores the columns
-- and its devices never see a row with source 'publisher' verify.

-- The publisher's key, listed in the key manifest like any other.
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_role_check;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_role_check
    CHECK (role IN ('trust_root', 'policy', 'command', 'release', 'vault', 'publisher'));

-- The index exactly as published: devices check its signature over these bytes. `index_pq_sig` is
-- the text of agent-index.json.pq.sig, when it was read: the server checks it again at every use.
ALTER TABLE agent_source_state
    ADD COLUMN index_text text,
    ADD COLUMN index_sig jsonb,
    ADD COLUMN index_pq_sig text;

-- 'signed': an agent_release@1 envelope of the tenant's release key. 'publisher': a version of
-- the publisher's index; `envelope` then holds the same payload without a signature, for the
-- server's own use, and devices get `publisher_index` with `publisher_sig`.
ALTER TABLE signed_agent_releases
    ADD COLUMN source text NOT NULL DEFAULT 'signed' CHECK (source IN ('signed', 'publisher')),
    ADD COLUMN publisher_index text,
    ADD COLUMN publisher_sig jsonb,
    ADD COLUMN publisher_pq_sig text,
    ADD CONSTRAINT signed_agent_releases_publisher_index
        CHECK (source <> 'publisher' OR (publisher_index IS NOT NULL AND publisher_sig IS NOT NULL));
