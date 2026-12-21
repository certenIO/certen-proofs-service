-- A kernel intent, recognized by discovery, waits for its legs to be certified and stored; until 00034 it waited only
-- in memory. Discovery resumes after a restart from its persisted block watermark, so an intent whose certification
-- failed for a passing reason (a node refusing reads, a database check) and was still waiting when the validator
-- restarted was never seen again (Preview 2026-12-06: two refused Midnight payloads, retried until the restart, then
-- gone). One row per recognized intent, written before discovery moves past its block; certified_at is set once its
-- legs are stored. Resume queues every row without it.
-- Expand-only: one new table.

CREATE TABLE public.kernel_intent_candidates (
    tx_hash       bytea NOT NULL
        CONSTRAINT kernel_intent_candidates_tx_hash_is_32_bytes CHECK (octet_length(tx_hash) = 32),
    principal     character varying(255) NOT NULL,
    discovered_at timestamp with time zone DEFAULT now() NOT NULL,
    certified_at  timestamp with time zone,
    CONSTRAINT kernel_intent_candidates_pkey PRIMARY KEY (tx_hash)
);

CREATE INDEX kernel_intent_candidates_waiting ON public.kernel_intent_candidates USING btree (discovered_at)
    WHERE certified_at IS NULL;
