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

-- What the writer of the permanent entries keeps (C07 DESIGN.md 3.1 and 4). Everything from here on is run alone on a database that has the tables
-- above already: Migrate does that, and changes no row.
BEGIN;

ALTER TABLE kernel_leg_outcomes
    ADD COLUMN entry_hash     text CHECK (entry_hash ~ '^0x[0-9a-f]{64}$'),
    ADD COLUMN entry_tx       text CHECK (entry_tx ~ '^0x[0-9a-f]{64}$'),
    ADD COLUMN entry_position numeric(20,0) CHECK (entry_position >= 0),
    ADD CONSTRAINT written_has_its_entry CHECK ((phase IS NOT DISTINCT FROM 'written') = (entry_tx IS NOT NULL)
        AND (entry_tx IS NULL) = (entry_hash IS NULL) AND (entry_tx IS NULL) = (entry_position IS NULL));

-- A row is made, with the signed envelope in it, before anything is sent, and only its bytes are ever sent. `written`: the entry was read back from the
-- account. `not_sent`: a block of the account's partition later than expire exists, and the whole account does not have the transaction, so it never will.
CREATE TABLE kernel_write_backs (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_id        numeric(20,0) NOT NULL,
    kernel          text NOT NULL,
    kind            smallint NOT NULL,
    tx_hash         text NOT NULL,
    state           text NOT NULL CHECK (state IN ('claimed', 'written', 'not_sent')),
    account         text NOT NULL,
    worker          text NOT NULL,
    entry           bytea NOT NULL,
    entry_hash      text NOT NULL CHECK (entry_hash = '0x' || encode(sha256(sha256(entry)), 'hex')),
    -- NULL: the entry stood on the account before it was claimed
    envelope        bytea CHECK (envelope <> ''),
    envelope_tx     text UNIQUE CHECK (envelope_tx ~ '^0x[0-9a-f]{64}$'),
    expire          numeric(20,0),
    -- where the entry was read back
    accumulate_tx   text CHECK (accumulate_tx ~ '^0x[0-9a-f]{64}$'),
    position        numeric(20,0) CHECK (position >= 0),
    receipt         jsonb,
    -- the time of the partition when the claim was given up
    given_up_at     numeric(20,0),
    created_at      timestamptz NOT NULL DEFAULT now(),
    ended_at        timestamptz,
    FOREIGN KEY (chain_id, kernel, kind, tx_hash) REFERENCES kernel_leg_outcomes,
    CHECK ((envelope IS NULL) = (envelope_tx IS NULL) AND (envelope IS NULL) = (expire IS NULL)),
    CHECK (state = 'written' OR envelope IS NOT NULL),
    CHECK ((state = 'written') = (accumulate_tx IS NOT NULL) AND (state = 'written') = (position IS NOT NULL) AND (state = 'written') = (receipt IS NOT NULL)),
    CHECK ((state = 'not_sent') = (given_up_at IS NOT NULL) AND (given_up_at IS NULL OR given_up_at > expire))
);
-- One claim for each leg, for ever, but for those that can come to nothing any more.
CREATE UNIQUE INDEX one_claim ON kernel_write_backs (chain_id, kernel, kind, tx_hash) WHERE state <> 'not_sent';
CREATE INDEX ON kernel_write_backs (state, id);

CREATE FUNCTION kernel_claim_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state <> 'claimed' THEN
        RAISE EXCEPTION 'a claim that has ended does not change';
    END IF;
    IF (NEW.id, NEW.chain_id, NEW.kernel, NEW.kind, NEW.tx_hash, NEW.account, NEW.worker, NEW.entry, NEW.entry_hash, NEW.envelope, NEW.envelope_tx, NEW.expire, NEW.created_at)
        IS DISTINCT FROM
       (OLD.id, OLD.chain_id, OLD.kernel, OLD.kind, OLD.tx_hash, OLD.account, OLD.worker, OLD.entry, OLD.entry_hash, OLD.envelope, OLD.envelope_tx, OLD.expire, OLD.created_at) THEN
        RAISE EXCEPTION 'what was claimed does not change';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER claim_rules BEFORE UPDATE ON kernel_write_backs FOR EACH ROW EXECUTE FUNCTION kernel_claim_rules();
CREATE TRIGGER no_delete BEFORE DELETE ON kernel_write_backs FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON kernel_write_backs FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

-- What an operator has said of an entry on the account that is not the one this worker would write (DESIGN 4).
CREATE TABLE kernel_outcome_rulings (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_id       numeric(20,0) NOT NULL,
    kernel         text NOT NULL,
    kind           smallint NOT NULL,
    tx_hash        text NOT NULL,
    entry_tx       text NOT NULL CHECK (entry_tx ~ '^0x[0-9a-f]{64}$'),
    entry_position numeric(20,0) NOT NULL CHECK (entry_position >= 0),
    ruling         text NOT NULL CHECK (ruling IN ('same_outcome', 'entry_wrong')),
    operator       text NOT NULL CHECK (operator <> ''),
    reason         text NOT NULL CHECK (reason <> ''),
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (chain_id, kernel, kind, tx_hash, entry_tx)
);
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON kernel_outcome_rulings FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON kernel_outcome_rulings FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

-- Alarms that a person has ended, and why. lasting: this subject never has a trouble again. That is for a hash that is no payment, and for nothing else.
CREATE TABLE kernel_alarm_closings (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subject    text NOT NULL CHECK (subject <> ''),
    lasting    boolean NOT NULL CHECK (NOT lasting OR subject ~ '^payment [0-9a-f]{64}$'),
    operator   text NOT NULL CHECK (operator <> ''),
    reason     text NOT NULL CHECK (reason <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON kernel_alarm_closings (subject) WHERE lasting;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON kernel_alarm_closings FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON kernel_alarm_closings FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

-- The evidence server looks for a leg by the hash of its evidence.
CREATE INDEX IF NOT EXISTS leg_by_evidence ON kernel_leg_outcomes (evidence_sha256) WHERE evidence_sha256 IS NOT NULL;

-- Who may write the worker's rows may write these: the login that has it for the messages gets it here, without a hand step.
DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON kernel_write_backs TO %I', who);
        EXECUTE format('GRANT SELECT, INSERT ON kernel_outcome_rulings, kernel_alarm_closings TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- What the finality of finished legs needs (C07-FIN). Everything from here on is run alone on a database that has the tables above already: Migrate does that,
-- and changes no row.
BEGIN;

-- The proofs that a block is final, each by its block and level. Nobody trusts a row: its bytes are hashed and judged when they are read, and a wrong one is
-- made again. That is why it may be replaced.
CREATE TABLE kernel_finality_additions (
    chain_id   numeric(20,0) NOT NULL,
    block_hash text NOT NULL CHECK (block_hash ~ '^0x[0-9a-f]{64}$'),
    level      smallint NOT NULL CHECK (level IN (2, 3)),
    number     numeric(20,0) NOT NULL,
    evidence   bytea NOT NULL,
    sha256     text NOT NULL CHECK (sha256 = '0x' || encode(sha256(evidence), 'hex')),
    made_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, block_hash, level)
);

-- For each core: the blocks that it rests on, as the separate verifier named them; and the newest file that holds the core with its finality, the level
-- that the separate verifier gave that file, and which build of the worker asked. Level 1: there is no such file, and the leg's own is the newest.
CREATE TABLE kernel_leg_finality (
    evidence_sha256 text PRIMARY KEY CHECK (evidence_sha256 ~ '^0x[0-9a-f]{64}$'),
    blocks          jsonb NOT NULL CHECK (jsonb_typeof(blocks) = 'array'),
    level           smallint NOT NULL DEFAULT 1 CHECK (level IN (1, 2, 3)),
    file_sha256     text REFERENCES kernel_evidence (sha256),
    checked_by      text,
    waits           text,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((level > 1) = (file_sha256 IS NOT NULL) AND (level > 1) = (checked_by IS NOT NULL))
);

-- What was seen on Ethereum Sepolia while it could be seen: blobs, headers, proofs. The table and its two rules are those of the finality library
-- (lift/db/migrations 00028 and 00030), which reads and writes it by this name.
CREATE TABLE proof_finality_capture (
    chain      bigint NOT NULL CHECK (chain > 0),
    l1_block   bigint NOT NULL CHECK (l1_block >= 0),
    l1_hash    bytea NOT NULL CHECK (length(l1_hash) = 32),
    item       character varying(160) NOT NULL CHECK (item ~ '^[a-z0-9_-]+(/[a-z0-9_-]+)*$'),
    bytes      bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain, l1_block, l1_hash, item)
);
CREATE INDEX proof_finality_capture_item_idx ON proof_finality_capture (chain, item text_pattern_ops, l1_block);
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON proof_finality_capture FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON proof_finality_capture FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON kernel_finality_additions, kernel_leg_finality TO %I', who);
        EXECUTE format('GRANT SELECT, INSERT ON proof_finality_capture TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- What is said of finished legs afterwards (C07 WP9). Everything from here on is run alone on a database that has the tables above already: Migrate does that,
-- and changes no row.
BEGIN;

-- A line under a leg whose evidence is finished, when the chain has replaced a block that the evidence rests on, has it again, or gives another outcome now, or when
-- a person has ruled which one of two outcomes holds that contradict each other: then the found hash is that of the block itself, for no block was replaced.
-- The leg's own row, its evidence and its entry stay what they are.
CREATE TABLE kernel_outcome_corrections (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_id        numeric(20,0) NOT NULL,
    kernel          text NOT NULL,
    kind            smallint NOT NULL,
    tx_hash         text NOT NULL,
    about           text NOT NULL CHECK (about IN ('block_replaced', 'block_restored', 'outcome')),
    block_number    numeric(20,0) NOT NULL,
    block_hash      text NOT NULL CHECK (block_hash ~ '^0x[0-9a-f]{64}$'),
    found_hash      text CHECK (found_hash ~ '^0x[0-9a-f]{64}$'),
    outcome         jsonb,
    blocks          jsonb NOT NULL CHECK (jsonb_typeof(blocks) = 'array'),
    evidence_sha256 text CHECK (evidence_sha256 ~ '^0x[0-9a-f]{64}$'),
    file_sha256     text REFERENCES kernel_evidence (sha256),
    -- of a ruling
    operator        text CHECK (operator <> ''),
    reason          text CHECK (reason <> ''),
    created_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (chain_id, kernel, kind, tx_hash) REFERENCES kernel_leg_outcomes,
    CHECK ((about = 'block_replaced') = (found_hash IS DISTINCT FROM block_hash AND found_hash IS NOT NULL)),
    CHECK (about <> 'block_restored' OR found_hash IS NULL),
    CHECK ((about = 'outcome' AND found_hash IS NOT NULL) = (operator IS NOT NULL) AND (operator IS NULL) = (reason IS NULL)),
    CHECK ((about = 'outcome') = (outcome IS NOT NULL) AND (outcome IS NULL) = (evidence_sha256 IS NULL) AND (outcome IS NULL) = (file_sha256 IS NULL))
);
CREATE INDEX ON kernel_outcome_corrections (tx_hash, id);
CREATE INDEX ON kernel_outcome_corrections (file_sha256) WHERE file_sha256 IS NOT NULL;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON kernel_outcome_corrections FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON kernel_outcome_corrections FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

-- The entries on the account that correct the entry of a leg: claimed, sent and read back by the rules of kernel_write_backs, with rows of their own.
CREATE TABLE kernel_correction_entries (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_id        numeric(20,0) NOT NULL,
    kernel          text NOT NULL,
    kind            smallint NOT NULL,
    tx_hash         text NOT NULL,
    -- of the outcome that it tells
    evidence_sha256 text NOT NULL CHECK (evidence_sha256 ~ '^0x[0-9a-f]{64}$'),
    -- the hash of the entry before it. NULL: this is the first entry of the leg, which says an outcome that came in the place of the leg's own
    corrects        text CHECK (corrects ~ '^0x[0-9a-f]{64}$'),
    state           text NOT NULL CHECK (state IN ('claimed', 'written', 'not_sent')),
    account         text NOT NULL,
    worker          text NOT NULL,
    entry           bytea NOT NULL,
    entry_hash      text NOT NULL CHECK (entry_hash = '0x' || encode(sha256(sha256(entry)), 'hex') AND entry_hash <> corrects),
    -- NULL: it stood on the account before it was claimed
    envelope        bytea CHECK (envelope <> ''),
    envelope_tx     text UNIQUE CHECK (envelope_tx ~ '^0x[0-9a-f]{64}$'),
    expire          numeric(20,0),
    accumulate_tx   text CHECK (accumulate_tx ~ '^0x[0-9a-f]{64}$'),
    position        numeric(20,0) CHECK (position >= 0),
    receipt         jsonb,
    given_up_at     numeric(20,0),
    created_at      timestamptz NOT NULL DEFAULT now(),
    ended_at        timestamptz,
    FOREIGN KEY (chain_id, kernel, kind, tx_hash) REFERENCES kernel_leg_outcomes,
    CHECK ((envelope IS NULL) = (envelope_tx IS NULL) AND (envelope IS NULL) = (expire IS NULL)),
    CHECK (state = 'written' OR envelope IS NOT NULL),
    CHECK ((state = 'written') = (accumulate_tx IS NOT NULL) AND (state = 'written') = (position IS NOT NULL) AND (state = 'written') = (receipt IS NOT NULL)),
    CHECK ((state = 'not_sent') = (given_up_at IS NOT NULL) AND (given_up_at IS NULL OR given_up_at > expire))
);
-- This worker corrects an entry once, for ever, and has one open claim of a leg at a time. A row without an envelope is what another worker has written, and that may
-- correct the same entry: the one that stands first on the account counts.
CREATE UNIQUE INDEX one_correction ON kernel_correction_entries (chain_id, kernel, kind, tx_hash, corrects) WHERE state <> 'not_sent' AND envelope IS NOT NULL;
CREATE UNIQUE INDEX one_row_of_an_entry ON kernel_correction_entries (chain_id, kernel, kind, tx_hash, entry_hash) WHERE state <> 'not_sent';
CREATE UNIQUE INDEX one_open_correction ON kernel_correction_entries (chain_id, kernel, kind, tx_hash) WHERE state = 'claimed';
CREATE FUNCTION kernel_correction_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.evidence_sha256, NEW.corrects) IS DISTINCT FROM (OLD.evidence_sha256, OLD.corrects) THEN
        RAISE EXCEPTION 'what was claimed does not change';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER claim_rules BEFORE UPDATE ON kernel_correction_entries FOR EACH ROW EXECUTE FUNCTION kernel_claim_rules();
CREATE TRIGGER correction_rules BEFORE UPDATE ON kernel_correction_entries FOR EACH ROW EXECUTE FUNCTION kernel_correction_rules();
CREATE TRIGGER no_delete BEFORE DELETE ON kernel_correction_entries FOR EACH ROW EXECUTE FUNCTION kernel_append_only();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON kernel_correction_entries FOR EACH STATEMENT EXECUTE FUNCTION kernel_append_only();

-- The evidence server looks for a leg by the hash of its file.
CREATE INDEX IF NOT EXISTS leg_by_file ON kernel_leg_outcomes (file_sha256) WHERE file_sha256 IS NOT NULL;
CREATE INDEX IF NOT EXISTS finality_by_file ON kernel_leg_finality (file_sha256) WHERE file_sha256 IS NOT NULL;

-- The worker's login adds lines, and whoever reads the legs reads these too: an outcome is not to be told without its correction.
DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_leg_outcomes') AND a.privilege_type = 'SELECT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT ON kernel_outcome_corrections, kernel_correction_entries TO %I', who);
    END LOOP;
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT ON kernel_outcome_corrections TO %I', who);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON kernel_correction_entries TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- Which files with finality are given to whoever asks. Everything from here on is run alone on a database that has the tables above already: Migrate does that,
-- and changes no row.
BEGIN;

-- Every file with finality that the separate verifier has accepted, by the core that it holds. The row of a core names the newest one only, and somebody may have kept
-- the hash of an older one. The worker takes a file out only when the separate verifier refuses it afterwards.
CREATE TABLE kernel_accepted_files (
    file_sha256     text PRIMARY KEY REFERENCES kernel_evidence (sha256),
    evidence_sha256 text NOT NULL CHECK (evidence_sha256 ~ '^0x[0-9a-f]{64}$'),
    accepted_at     timestamptz NOT NULL DEFAULT now()
);
INSERT INTO kernel_accepted_files (file_sha256, evidence_sha256) SELECT file_sha256, evidence_sha256 FROM kernel_leg_finality WHERE file_sha256 IS NOT NULL ON CONFLICT DO NOTHING;

DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, DELETE ON kernel_accepted_files TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- Who approved a payment, by what the separate verifier says of one file (C08 WP1). Everything from here on is run alone on a database that has the tables above
-- already: Migrate does that, and changes no row.
BEGIN;

-- The verifier's answer about these very bytes. The question is noted before it is asked, and counted: only the answer to the newest question is kept, and a question without
-- its answer can be seen here after a crash. The question comes before the file is kept, so no file need be there. approvers is null while nothing was said.
CREATE TABLE kernel_file_approvers (
    file_sha256 text PRIMARY KEY CHECK (file_sha256 ~ '^0x[0-9a-f]{64}$'),
    asked       bigint NOT NULL CHECK (asked > 0),
    asked_at    timestamptz NOT NULL,
    answered    bigint NOT NULL DEFAULT 0 CHECK (answered BETWEEN 0 AND asked),
    -- the versions of worker and verifier that gave the answer
    answered_by text,
    -- JSON as it was written: the object with the names, or "not_shown"
    approvers   text CHECK (octet_length(approvers) <= 65536 AND (approvers = '"not_shown"' OR approvers LIKE '{%')),
    checked     boolean NOT NULL DEFAULT false,
    reason      text CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((answered > 0) = (answered_by IS NOT NULL)),
    CHECK (approvers IS NOT NULL OR NOT checked AND reason IS NULL),
    CHECK (NOT checked OR reason IS NULL),
    CHECK (approvers <> '"not_shown"' OR NOT checked AND reason IS NOT NULL)
);

DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON kernel_file_approvers TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- What storage slots held after the block in which a leg ran, for the file of its evidence (T-213). Everything from here on is run alone on a database that has the tables above
-- already: Migrate does that, and changes no row.
BEGIN;

-- The addition `slots` of a core (ZKEV1 9.8) with every slot that was asked about. It names no value, and nobody's expectation. A question about further slots writes it anew.
CREATE TABLE kernel_slot_proofs (
    evidence_sha256 text PRIMARY KEY CHECK (evidence_sha256 ~ '^0x[0-9a-f]{64}$'),
    sha256          text NOT NULL CHECK (sha256 = '0x' || encode(sha256(addition), 'hex')),
    addition        bytea NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON kernel_slot_proofs TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- What storage slots a customer has named, and their proof from before the block of the leg was final (T-278): nodes give none any more once it is. Everything from here on is run
-- alone on a database that has the tables above already: Migrate does that, and changes no row. So it is on one that has only some of these, from before the last of them were made.
BEGIN;

-- slots is {account: [slot]}, as the gateway's list of payments has named them. What value is expected stands nowhere here. not_after is the end of the leg's window.
CREATE TABLE IF NOT EXISTS kernel_named_slots (
    chain_id  numeric(20,0) NOT NULL CHECK (chain_id > 0),
    kernel    text NOT NULL CHECK (kernel ~ '^0x[0-9a-f]{40}$'),
    kind      smallint NOT NULL CHECK (kind = 1),
    tx_hash   text NOT NULL CHECK (tx_hash ~ '^0x[0-9a-f]{64}$'),
    not_after numeric(20,0) NOT NULL,
    slots     jsonb NOT NULL CHECK (jsonb_typeof(slots) = 'object'),
    named_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, kernel, kind, tx_hash)
);

-- The proof at each block in which the run of the leg was seen. It is no evidence: it counts only when that block, by hash and state root, is the final one that decided the leg,
-- and the nodes are walked again then. operator is the one whose node showed the run there. A row goes only when there is no room for another one of his, and the operators say that the
-- block is not on the chain: a chain may come back to a block that it has left.
CREATE TABLE IF NOT EXISTS kernel_early_slots (
    chain_id     numeric(20,0) NOT NULL,
    kernel       text NOT NULL,
    kind         smallint NOT NULL,
    tx_hash      text NOT NULL,
    block_number numeric(20,0) NOT NULL,
    block_hash   text NOT NULL CHECK (block_hash ~ '^0x[0-9a-f]{64}$'),
    state_root   text NOT NULL CHECK (state_root ~ '^0x[0-9a-f]{64}$'),
    nodes        text NOT NULL,
    operator     text NOT NULL CHECK (operator <> ''),
    taken_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, kernel, kind, tx_hash, block_hash),
    FOREIGN KEY (chain_id, kernel, kind, tx_hash) REFERENCES kernel_named_slots
);

-- Of a proof that was kept before the column was there nobody knows whose node showed the run.
ALTER TABLE kernel_early_slots ADD COLUMN IF NOT EXISTS operator text NOT NULL DEFAULT 'not known' CHECK (operator <> '');
ALTER TABLE kernel_early_slots ALTER COLUMN operator DROP DEFAULT;

-- Why the last try to prove the named slots of a leg while its block was new came to nothing; not_named: the list named none in time, and no node gave the state when they were asked for.
-- It counts only as long as the leg has no early proof of its deciding block.
CREATE TABLE IF NOT EXISTS kernel_unproven_slots (
    chain_id numeric(20,0) NOT NULL,
    kernel   text NOT NULL,
    kind     smallint NOT NULL,
    tx_hash  text NOT NULL,
    reason   text NOT NULL CHECK (reason IN ('state_gone', 'no_answer', 'too_many_blocks', 'not_named')),
    said_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, kernel, kind, tx_hash),
    FOREIGN KEY (chain_id, kernel, kind, tx_hash) REFERENCES kernel_leg_outcomes ON DELETE CASCADE
);

DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT ON kernel_named_slots TO %I', who);
        EXECUTE format('GRANT SELECT, INSERT, DELETE ON kernel_early_slots TO %I', who);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON kernel_unproven_slots TO %I', who);
    END LOOP;
END $$;

COMMIT;

-- Who approved a transaction, read right after it ran: an ordinary node keeps the state of the accounts only for a short while (T-446). Everything from here on is run alone on a
-- database that has the tables above already: Migrate does that, and changes no row.
BEGIN;

-- The addition `authority` of a core (ZKEV1 9.6) without the core's name, which is not known yet. Written once.
CREATE TABLE kernel_approvals (
    tx_hash  text PRIMARY KEY CHECK (tx_hash ~ '^0x[0-9a-f]{64}$'),
    addition bytea NOT NULL,
    taken_at timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE who text;
BEGIN
    FOR who IN SELECT DISTINCT r.rolname FROM pg_class c, aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = to_regclass('kernel_status_pushes') AND a.privilege_type = 'INSERT' AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('GRANT SELECT, INSERT ON kernel_approvals TO %I', who);
    END LOOP;
END $$;

COMMIT;
