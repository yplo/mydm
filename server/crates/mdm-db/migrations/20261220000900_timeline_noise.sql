-- Takes rows out of the inventory change log that record no change (docs/contracts/v1.md §44.4):
-- free disk space, the same addresses in another order, the agent's own storage figures. Same
-- rules as mdm_core::inventory::diff_section, which no longer writes such rows. Nothing is lost:
-- every reported section is still whole in inventory_section_versions (the as-of view).
--
-- Only rows that say 'changed' with nothing comparable changed go; everything else stays.

CREATE FUNCTION mdm_noise_address(a text) RETURNS text
    LANGUAGE plpgsql IMMUTABLE
    AS $$
DECLARE
    i inet;
BEGIN
    IF NOT pg_input_is_valid(split_part(a, '/', 1), 'inet') THEN
        RETURN a;
    END IF;
    i := split_part(a, '/', 1)::inet;
    IF family(i) = 4 THEN
        RETURN CASE WHEN i <<= '127.0.0.0/8' OR i <<= '169.254.0.0/16' THEN NULL ELSE host(i) END;
    END IF;
    RETURN CASE WHEN i = '::1' OR i <<= 'fe80::/10' THEN NULL
                ELSE host(network(set_masklen(i, 64))) END;
END;
$$;

CREATE FUNCTION mdm_noise_comparable(item text, v jsonb) RETURNS jsonb
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE
        WHEN item = 'disks' AND jsonb_typeof(v) = 'array' THEN (
            SELECT coalesce(jsonb_agg(x.d ORDER BY x.d), '[]')
              FROM (SELECT CASE WHEN jsonb_typeof(e) <> 'object' THEN e
                                WHEN e->>'fs' = 'zfs' THEN e - 'free_bytes' - 'total_bytes'
                                ELSE e - 'free_bytes' END AS d
                      FROM jsonb_array_elements(v) e
                     WHERE e->>'fs' IS DISTINCT FROM 'overlay') x)
        WHEN item = 'interfaces' AND jsonb_typeof(v) = 'array' THEN (
            SELECT coalesce(jsonb_agg(x.i ORDER BY x.i), '[]')
              FROM (SELECT jsonb_build_object('name', e->>'name', 'mac', m.mac, 'addresses', a.list) AS i
                      FROM jsonb_array_elements(v) e
                     CROSS JOIN LATERAL (SELECT nullif(nullif(e->>'mac', ''), '00:00:00:00:00:00') AS mac) m
                     CROSS JOIN LATERAL (
                            SELECT coalesce(jsonb_agg(DISTINCT mdm_noise_address(t)), '[]') AS list
                              FROM jsonb_array_elements_text(
                                   CASE WHEN jsonb_typeof(e->'addresses') = 'array'
                                        THEN e->'addresses' ELSE '[]' END) t
                             WHERE mdm_noise_address(t) IS NOT NULL) a
                     WHERE coalesce(e->>'name', '') !~ '^(veth|cali|rmnet|r_rmnet|v4-rmnet|ccmni)'
                       AND (m.mac IS NOT NULL OR a.list <> '[]')) x)
        WHEN item = 'storage' AND jsonb_typeof(v) = 'object' THEN
            jsonb_build_object('low_space', v->'low_space', 'still_over', v->'still_over')
        ELSE v
    END
$$;

-- The log is append-only; this is the flag its guard asks for, for this transaction only.
SET LOCAL mdm.history_prune = 'partitioned';
DELETE FROM inventory_changes
 WHERE change = 'changed'
   AND (section, item) IN (('hardware', 'disks'), ('network', 'interfaces'), ('mdm', 'storage'))
   AND mdm_noise_comparable(item, old_value) = mdm_noise_comparable(item, new_value);
SET LOCAL mdm.history_prune = '';

DROP FUNCTION mdm_noise_comparable(text, jsonb);
DROP FUNCTION mdm_noise_address(text);
