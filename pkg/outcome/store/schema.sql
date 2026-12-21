-- The outcome worker's own database (C07 DESIGN.md 3.0 and 3.1). Run by the migration job as the owner of the tables; the worker's login owns
-- nothing. Nothing here decides an outcome: every value is read again from the chains and from Accumulate.
BEGIN;

-- Cores, segments and whole zkev-file/1 bundles, by the SHA-256 of their bytes. A leg names its core and its bundle. A CONTROL receipt, a state or a
-- records addition stands in the bundle only, so a row of this table can be wrong for nobody: no leg names a file that was not judged with it.
CREATE TABLE kernel_evidence (
    sha256     text PRIMARY KEY CHECK (sha256 ~ '^0x[0-9a-f]{64}$'),
    bytes      bytea NOT NULL,
    size       bigint NOT NULL CHECK (size = length(bytes)),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (sha256 = '0x' || encode(sha256(bytes), 'hex'))
);

CREATE TABLE kernel_leg_outcomes (
    chain_id            numeric(20,0) NOT NULL CHECK (chain_id > 0),
    kernel              text NOT NULL CHECK (kernel ~ '^0x[0-9a-f]{40}$'),
    kind                smallint NOT NULL CHECK (kind IN (1, 2)),
    tx_hash             text NOT NULL CHECK (tx_hash ~ '^0x[0-9a-f]{64}$'),
    leg_index           integer NOT NULL CHECK (leg_index >= 0),
    -- What Accumulate says of the transaction. WP2's kernel_intent_legs takes this over.
    accumulate_record   jsonb NOT NULL,
    accumulate_operators integer NOT NULL CHECK (accumulate_operators > 0),
    phase               text CHECK (phase IN ('seen', 'observed', 'evidence_built', 'verified', 'writing', 'written', 'held')),
    hold_reason         text,
    hold_detail         text,
    status              text CHECK (status IN ('executed', 'not_executed')),
    reason              text CHECK (reason IN ('epoch_moved', 'after_tx_unused', 'window_passed')),
    authorization_status text,
    effects             text,
    deciding_block      numeric(20,0),
    deciding_block_hash text,
    deciding_block_time numeric(20,0),
    evm_tx              text,
    leaf                text,
    evidence_sha256     text,
    evidence_size       bigint,
    file_sha256         text REFERENCES kernel_evidence (sha256),
    refused_by          text,
    -- true: the deciding block is certain. retry_at: when the gate may be asked again about a file that it could not judge.
    final               boolean NOT NULL DEFAULT false,
    retry_at            numeric(20,0),
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, kernel, kind, tx_hash),
    CHECK ((phase IS NOT DISTINCT FROM 'held') = (hold_reason IS NOT NULL)),
    CHECK (phase IS NULL OR phase IN ('seen', 'held') OR status IS NOT NULL),
    CHECK (phase IS NULL OR phase NOT IN ('evidence_built', 'verified', 'writing', 'written') OR evidence_sha256 IS NOT NULL AND file_sha256 IS NOT NULL)
);

-- The direct proofs behind header steps that came through another contract, as they were found. A hop is checked again before a bundle takes it,
-- and a better one takes its place.
CREATE TABLE kernel_step_hops (
    chain_id     numeric(20,0) NOT NULL,
    light_client text NOT NULL,
    from_height  numeric(20,0) NOT NULL,
    to_height    numeric(20,0) NOT NULL,
    bytes        bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, light_client, from_height, to_height)
);

-- Since when a leg, a chain or a message has had a trouble, and when the last alarm of it was raised.
CREATE TABLE kernel_troubles (
    subject    text NOT NULL,
    kind       text NOT NULL,
    since      timestamptz NOT NULL,
    alarmed_at timestamptz,
    PRIMARY KEY (subject, kind)
);

-- What the gateway is to hear of a leg, in the order of id. A row waits until end_state is set.
CREATE TABLE kernel_status_pushes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_id   numeric(20,0) NOT NULL,
    kernel     text NOT NULL,
    kind       smallint NOT NULL,
    tx_hash    text NOT NULL,
    body       bytea NOT NULL,
    end_state  text CHECK (end_state IN ('taken', 'refused')),
    created_at timestamptz NOT NULL DEFAULT now(),
    ended_at   timestamptz,
    FOREIGN KEY (chain_id, kernel, kind, tx_hash) REFERENCES kernel_leg_outcomes
);
CREATE INDEX ON kernel_status_pushes (chain_id, kernel, kind, tx_hash, id);
CREATE INDEX ON kernel_status_pushes (id) WHERE end_state IS NULL;

-- How far the logs of an address are read, the logs, and the transactions that moved a light client. These are a copy of the chain: when the
-- chain's state shows that a log is missing, the copy is dropped and read again.
CREATE TABLE kernel_log_cursors (
    chain_id     numeric(20,0) NOT NULL,
    address      text NOT NULL,
    block_number numeric(20,0) NOT NULL,
    block_hash   text NOT NULL,
    PRIMARY KEY (chain_id, address)
);

CREATE TABLE kernel_logs (
    chain_id     numeric(20,0) NOT NULL,
    address      text NOT NULL,
    block_number numeric(20,0) NOT NULL,
    log_index    bigint NOT NULL,
    log          jsonb NOT NULL,
    PRIMARY KEY (chain_id, address, block_number, log_index),
    FOREIGN KEY (chain_id, address) REFERENCES kernel_log_cursors ON DELETE CASCADE
);

CREATE TABLE kernel_transactions (
    tx_hash text PRIMARY KEY,
    bytes   bytea NOT NULL
);

CREATE FUNCTION kernel_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON kernel_evidence FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON kernel_evidence FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

COMMIT;
