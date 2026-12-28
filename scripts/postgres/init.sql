\getenv revocation_app_password REVOCATION_DB_PASSWORD
CREATE ROLE revocation_app LOGIN PASSWORD :'revocation_app_password';

CREATE TABLE issued_sessions (
    jti TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    certificate_fingerprint_sha256 CHAR(64) NOT NULL,
    certificate_serial_number TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT
);

CREATE TABLE revoked_jwts (
    jti TEXT PRIMARY KEY,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reason TEXT NOT NULL
);

CREATE TABLE certificate_denylist (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fingerprint_sha256 CHAR(64),
    serial_number TEXT,
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (fingerprint_sha256 IS NOT NULL OR serial_number IS NOT NULL),
    CHECK (fingerprint_sha256 IS NULL OR fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK (serial_number IS NULL OR serial_number ~ '^[0-9a-f]+$')
);

CREATE UNIQUE INDEX certificate_denylist_fingerprint_unique
    ON certificate_denylist (fingerprint_sha256)
    WHERE fingerprint_sha256 IS NOT NULL;
CREATE UNIQUE INDEX certificate_denylist_serial_unique
    ON certificate_denylist (serial_number)
    WHERE serial_number IS NOT NULL;

CREATE INDEX issued_sessions_certificate_fingerprint_idx
    ON issued_sessions (certificate_fingerprint_sha256);
CREATE INDEX issued_sessions_certificate_serial_idx
    ON issued_sessions (certificate_serial_number);

CREATE FUNCTION revoke_certificate_sessions() RETURNS trigger AS $$
BEGIN
    WITH affected_sessions AS (
        UPDATE issued_sessions
        SET revoked_at = CURRENT_TIMESTAMP,
            revoke_reason = NEW.reason
        WHERE revoked_at IS NULL
          AND (
              (NEW.fingerprint_sha256 IS NOT NULL
                  AND certificate_fingerprint_sha256 = NEW.fingerprint_sha256)
              OR
              (NEW.serial_number IS NOT NULL
                  AND certificate_serial_number = NEW.serial_number)
          )
        RETURNING jti
    )
    INSERT INTO revoked_jwts (jti, reason)
    SELECT jti, NEW.reason FROM affected_sessions
    ON CONFLICT (jti) DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER certificate_denylist_revoke_sessions
    AFTER INSERT ON certificate_denylist
    FOR EACH ROW EXECUTE FUNCTION revoke_certificate_sessions();

GRANT USAGE ON SCHEMA public TO revocation_app;
GRANT SELECT ON certificate_denylist, revoked_jwts TO revocation_app;
GRANT SELECT, INSERT ON issued_sessions TO revocation_app;
