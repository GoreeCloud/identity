CREATE TABLE IF NOT EXISTS identity_schema (
 version integer PRIMARY KEY CHECK (version = 1)
);
CREATE TABLE IF NOT EXISTS accounts (
 id uuid PRIMARY KEY,
 login text NOT NULL UNIQUE CHECK (login ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
 active boolean NOT NULL DEFAULT true,
 scheme text NOT NULL CHECK(scheme = 'argon2id-v1'),
 salt bytea NOT NULL CHECK(octet_length(salt)=16),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS grants (
 subject uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 resource text NOT NULL CHECK (resource ~ '^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$'),
 action text NOT NULL CHECK (action ~ '^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$'),
 effect text NOT NULL CHECK (effect IN ('allow','deny')),
 PRIMARY KEY(subject,resource,action,effect)
);
CREATE TABLE IF NOT EXISTS oauth_clients (
 id text PRIMARY KEY CHECK(id ~ '^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$'),
 redirect_uri text NOT NULL,
 active boolean NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS authorization_codes (
 digest bytea PRIMARY KEY CHECK(octet_length(digest)=32),
 subject uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 client_id text NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
 redirect_uri text NOT NULL,
 challenge text NOT NULL CHECK (challenge ~ '^[A-Za-z0-9_-]{43}$'),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK(expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS authorization_codes_expiry ON authorization_codes(expires_at);
CREATE TABLE IF NOT EXISTS observation_sessions (
 id uuid PRIMARY KEY,
 subject uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 client_id text NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
 issuer text NOT NULL CHECK(length(issuer) BETWEEN 1 AND 512),
 audience text NOT NULL CHECK(length(audience) BETWEEN 1 AND 128),
 not_before timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 CHECK(expires_at > not_before),
 CHECK(expires_at <= not_before + interval '5 minutes')
);
CREATE INDEX IF NOT EXISTS observation_sessions_subject ON observation_sessions(subject);
CREATE INDEX IF NOT EXISTS observation_sessions_expiry ON observation_sessions(expires_at);
CREATE INDEX IF NOT EXISTS observation_sessions_client ON observation_sessions(client_id);
CREATE INDEX IF NOT EXISTS observation_sessions_retention ON observation_sessions(client_id,issuer,audience,expires_at,id);
CREATE INDEX IF NOT EXISTS authorization_codes_client ON authorization_codes(client_id);
CREATE TABLE IF NOT EXISTS observation_approvals (
 id uuid PRIMARY KEY,
 subject uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 client_id text NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
 issuer text NOT NULL CHECK(length(issuer) BETWEEN 1 AND 512),
 audience text NOT NULL CHECK(length(audience) BETWEEN 1 AND 128),
 purpose text NOT NULL CHECK(purpose='containers.read'),
 redirect_uri text NOT NULL,
 challenge text NOT NULL CHECK(challenge ~ '^[A-Za-z0-9_-]{43}$'),
 approved_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 used_at timestamptz,
 withdrawn_at timestamptz,
 CHECK(expires_at > approved_at AND expires_at <= approved_at + interval '2 minutes')
);
CREATE TABLE IF NOT EXISTS observation_code_approvals (
 digest bytea PRIMARY KEY REFERENCES authorization_codes(digest) ON DELETE CASCADE,
 approval_id uuid NOT NULL UNIQUE REFERENCES observation_approvals(id)
);
CREATE TABLE IF NOT EXISTS observation_session_approvals (
 session_id uuid PRIMARY KEY REFERENCES observation_sessions(id) ON DELETE CASCADE,
 approval_id uuid NOT NULL UNIQUE REFERENCES observation_approvals(id)
);
CREATE INDEX IF NOT EXISTS observation_approvals_subject ON observation_approvals(subject);
CREATE INDEX IF NOT EXISTS observation_approvals_client ON observation_approvals(client_id);
CREATE INDEX IF NOT EXISTS observation_approvals_retention ON observation_approvals(client_id,issuer,audience,purpose,expires_at,id);
INSERT INTO identity_schema(version) VALUES (1) ON CONFLICT DO NOTHING;
