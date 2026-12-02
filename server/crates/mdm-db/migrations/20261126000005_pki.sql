-- Built-in certificate authority (PLAN.md, "Built-in certificate authority"). The root's private key
-- never reaches the server: roots are stored certificate-only. Intermediate keys are wrapped under
-- the KEK (key_kek_kid + key_wrapped). Expand-only.
CREATE TABLE cert_authorities (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    role          text NOT NULL CHECK (role IN ('root', 'device_identity', 'server_tls', 'network')),
    status        text NOT NULL CHECK (status IN ('pending', 'active', 'retired')),
    csr_pem       text,
    cert_pem      text,
    cert_sha256   text,
    key_kek_kid   text,
    key_wrapped   text,
    not_after     timestamptz,
    created_by    text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    activated_at  timestamptz
);

CREATE UNIQUE INDEX cert_authorities_one_active ON cert_authorities (tenant_id, role)
    WHERE status = 'active' AND role <> 'root';

-- Every certificate the CA issues (insert-only except revocation).
CREATE TABLE issued_certs (
    sha256       text PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    ca_id        uuid NOT NULL REFERENCES cert_authorities (id),
    device_id    uuid REFERENCES devices (id),
    serial_hex   text NOT NULL,
    subject      text NOT NULL,
    not_before   timestamptz NOT NULL,
    not_after    timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    revocation_reason text
);

CREATE INDEX issued_certs_device_idx ON issued_certs (device_id, not_after DESC);
