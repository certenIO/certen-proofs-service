-- Which identities a signed-in user has proven to be theirs (C10). Tables of the proof service alone, in a schema or a database of their own
-- (IDENTITY_DATABASE_URL), and not in the shared catalog. The service's login needs SELECT, INSERT, UPDATE and DELETE on both tables and nothing else.
BEGIN;

-- One open question for each user and identity. A new one takes the place of the old, and an answer uses it up.
CREATE TABLE user_identity_challenges (
    uid        text NOT NULL,
    identity   text NOT NULL,
    key_page   text NOT NULL,
    nonce      text NOT NULL CHECK (nonce ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (uid, identity)
);

-- A proof is never deleted: it ends, with the reason. message and signature let anybody check it again.
CREATE TABLE user_identity_proofs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    uid          text NOT NULL,
    identity     text NOT NULL,
    key_page     text NOT NULL,
    page_version bigint NOT NULL CHECK (page_version > 0),
    public_key   text NOT NULL CHECK (public_key ~ '^[0-9a-f]{64}$'),
    message      text NOT NULL,
    signature    text NOT NULL CHECK (signature ~ '^[0-9a-f]{128}$'),
    proven_at    timestamptz NOT NULL,
    checked_at   timestamptz NOT NULL,
    ended_at     timestamptz,
    ended_reason text,
    CHECK ((ended_at IS NULL) = (ended_reason IS NULL))
);
CREATE UNIQUE INDEX ON user_identity_proofs (uid, identity) WHERE ended_at IS NULL;

COMMIT;
