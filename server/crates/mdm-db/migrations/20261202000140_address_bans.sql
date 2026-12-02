-- Banned client addresses (PLAN.md, "Quiet answers to unrecognised traffic"): fail2ban-style
-- bans for addresses that keep failing sign-in or enrollment or keep probing unknown routes.
-- Server-wide, not tenant-owned: a ban is decided before any tenant is known. Changes are
-- audited in the default tenant.
CREATE TABLE address_bans (
    -- Client address; IPv6 addresses are kept as their /64 network.
    address        text PRIMARY KEY,
    -- Strikes since the address was last forgiven; each one doubles the next ban.
    strikes        integer     NOT NULL DEFAULT 0,
    -- Why the last strike was given: login, enroll or probe.
    reason         text        NOT NULL,
    -- Banned until then; NULL or past = not banned (strikes are still remembered).
    banned_until   timestamptz,
    first_seen     timestamptz NOT NULL DEFAULT now(),
    last_strike_at timestamptz NOT NULL DEFAULT now(),
    lifted_at      timestamptz,
    lifted_by      text
);

CREATE INDEX address_bans_active ON address_bans (banned_until) WHERE banned_until IS NOT NULL;
