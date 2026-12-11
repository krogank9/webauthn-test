-- Everything here is temporary. Each row carries the time it expires (milliseconds since 1970),
-- every query ignores expired rows, and a scheduled job deletes them.

-- A credential (passkey or security key) that somebody registered.
CREATE TABLE credentials (
  id           TEXT PRIMARY KEY,   -- credential ID, base64url
  rp_id        TEXT NOT NULL,      -- hostname it was registered on
  username     TEXT NOT NULL,
  public_key   TEXT NOT NULL,      -- COSE public key, base64url
  key_type     INTEGER NOT NULL,   -- COSE key type (kty) of that key
  algorithm    INTEGER NOT NULL,   -- COSE algorithm (alg) of that key
  sign_count   INTEGER NOT NULL,
  transports   TEXT,               -- JSON array as reported by the browser, or NULL
  discoverable INTEGER,            -- 1 yes, 0 no, NULL unknown
  device_type  TEXT NOT NULL,      -- 'singleDevice' or 'multiDevice'
  backed_up    INTEGER NOT NULL,   -- 1 or 0
  aaguid       TEXT NOT NULL,
  format       TEXT NOT NULL,      -- attestation statement format, e.g. 'none' or 'packed'
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL
);

CREATE INDEX credentials_by_user ON credentials (rp_id, username);
CREATE INDEX credentials_by_expiry ON credentials (expires_at);

-- One row per browser, found through the session cookie. It remembers who is signed in and the
-- challenge of any ceremony that has been started but not finished.
CREATE TABLE sessions (
  id              TEXT PRIMARY KEY,  -- SHA-256 of the cookie value, hex
  username        TEXT,              -- signed-in user, or NULL
  reg_pending     TEXT,              -- JSON describing a registration in progress, or NULL
  reg_expires_at  INTEGER,
  auth_pending    TEXT,              -- JSON describing a sign-in in progress, or NULL
  auth_expires_at INTEGER,
  expires_at      INTEGER NOT NULL
);

CREATE INDEX sessions_by_expiry ON sessions (expires_at);
