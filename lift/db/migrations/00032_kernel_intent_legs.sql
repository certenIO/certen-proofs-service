-- Kernel intents, V1-only launch (certen-contracts kernel-spec/launch/INTENT_WIRE.md section 4).
-- NUMBERED 00032 because 00031 is the latest on main; it must be RENUMBERED if another migration lands first.
--
-- One row per leg of a kernel intent (an Accumulate WriteData on a kernel data account; its legs are the index's
-- (chain, kernel) batches), keyed by the Accumulate transaction hash and the leg's position in the index. The
-- intent's summary stays in intent_lifecycle (one row per transaction hash, intent_id 'kernel:<txHash hex>').
--
--   certifying  the transaction executed and yields a leaf; signatures being collected        (open)
--   settling    an execute/control transaction was sent; not yet final                         (open)
--   settled     Executed/ControlApplied with topic1 = txHash and the local leaf, finalized       (terminal)
--   expired     cannot run any more; reason window_passed | epoch_moved | after_tx_unused |
--               executed_after_window, each read from the chain                                (terminal)
--   refused     the transaction yields no leaf for this leg; reason kernel_rule:<D-n>: <why>  (terminal)
--
-- A reverted attempt is not a leg state: kernel_leg_attempts records every attempt (sent, mined, attempt_reverted,
-- estimate_reverted, send_failed) with the EVM transaction hash and the error, and the leg stays certifying/settling.
--
-- intent_lifecycle.status gains 'expired' and 'complete_partial'. It has no CHECK constraint on status (by design,
-- see 00021); failure_class keeps its constraints (a kernel intent is failed/refused only when every leg is refused).
-- Expand-only: two new tables and comments.

CREATE TABLE public.kernel_intent_legs (
    tx_hash        bytea NOT NULL
        CONSTRAINT kernel_intent_legs_tx_hash_is_32_bytes CHECK (octet_length(tx_hash) = 32),
    leg_index      integer NOT NULL
        CONSTRAINT kernel_intent_legs_leg_index_in_range CHECK (leg_index >= 0 AND leg_index < 16),
    principal      character varying(255) NOT NULL,
    chain_id       numeric(78,0)
        CONSTRAINT kernel_intent_legs_chain_is_positive CHECK (chain_id IS NULL OR chain_id > 0),
    kernel         bytea
        CONSTRAINT kernel_intent_legs_kernel_is_20_bytes CHECK (kernel IS NULL OR octet_length(kernel) = 20),
    kind           smallint
        CONSTRAINT kernel_intent_legs_kind_known CHECK (kind IS NULL OR kind IN (1, 2)),
    leaf           bytea
        CONSTRAINT kernel_intent_legs_leaf_is_32_bytes CHECK (leaf IS NULL OR octet_length(leaf) = 32),
    epoch          bytea
        CONSTRAINT kernel_intent_legs_epoch_is_32_bytes CHECK (epoch IS NULL OR octet_length(epoch) = 32),
    not_before     bigint,
    not_after      bigint,
    after_tx       bytea
        CONSTRAINT kernel_intent_legs_after_tx_is_32_bytes CHECK (after_tx IS NULL OR octet_length(after_tx) = 32),
    state          character varying(16) NOT NULL
        CONSTRAINT kernel_intent_legs_state_known CHECK (state IN ('certifying', 'settling', 'settled', 'expired', 'refused')),
    reason         text,
    settled_evm_tx bytea
        CONSTRAINT kernel_intent_legs_settled_tx_is_32_bytes CHECK (settled_evm_tx IS NULL OR octet_length(settled_evm_tx) = 32),
    settled_block  bigint,
    created_at     timestamp with time zone DEFAULT now() NOT NULL,
    updated_at     timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT kernel_intent_legs_pkey PRIMARY KEY (tx_hash, leg_index),
    CONSTRAINT kernel_intent_legs_reason_when_terminal_unsettled CHECK (
        (state IN ('expired', 'refused')) = (reason IS NOT NULL)
    ),
    CONSTRAINT kernel_intent_legs_expired_reason_known CHECK (
        state <> 'expired' OR reason IN ('window_passed', 'epoch_moved', 'after_tx_unused', 'executed_after_window')
    ),
    CONSTRAINT kernel_intent_legs_refused_reason_is_rule CHECK (
        state <> 'refused' OR reason LIKE 'kernel\_rule:D-%'
    ),
    CONSTRAINT kernel_intent_legs_settled_has_tx CHECK (
        (state = 'settled') = (settled_evm_tx IS NOT NULL AND settled_block IS NOT NULL)
    )
);

CREATE INDEX kernel_intent_legs_open ON public.kernel_intent_legs USING btree (updated_at)
    WHERE state IN ('certifying', 'settling');

CREATE TABLE public.kernel_leg_attempts (
    id             bigserial NOT NULL,
    tx_hash        bytea NOT NULL,
    leg_index      integer NOT NULL,
    chain_id       numeric(78,0) NOT NULL
        CONSTRAINT kernel_leg_attempts_chain_is_positive CHECK (chain_id > 0),
    outcome        character varying(24) NOT NULL
        CONSTRAINT kernel_leg_attempts_outcome_known CHECK (outcome IN ('sent', 'mined', 'attempt_reverted', 'estimate_reverted', 'send_failed')),
    evm_tx_hash    bytea
        CONSTRAINT kernel_leg_attempts_evm_tx_is_32_bytes CHECK (evm_tx_hash IS NULL OR octet_length(evm_tx_hash) = 32),
    gas_limit      bigint,
    error          text,
    relayer        character varying(256),
    created_at     timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT kernel_leg_attempts_pkey PRIMARY KEY (id),
    CONSTRAINT kernel_leg_attempts_leg_fkey FOREIGN KEY (tx_hash, leg_index)
        REFERENCES public.kernel_intent_legs (tx_hash, leg_index),
    CONSTRAINT kernel_leg_attempts_sent_has_tx CHECK (
        outcome IN ('estimate_reverted', 'send_failed') OR evm_tx_hash IS NOT NULL
    ),
    CONSTRAINT kernel_leg_attempts_revert_has_error CHECK (
        outcome NOT IN ('attempt_reverted', 'estimate_reverted', 'send_failed') OR error IS NOT NULL
    )
);

CREATE INDEX kernel_leg_attempts_leg ON public.kernel_leg_attempts USING btree (tx_hash, leg_index);

COMMENT ON TABLE public.kernel_intent_legs IS
  'Per-leg state of kernel intents (INTENT_WIRE section 4): certifying | settling | settled | expired | refused. Summary in intent_lifecycle (intent_id kernel:<txHash>).';
COMMENT ON TABLE public.kernel_leg_attempts IS
  'Every relay attempt of a kernel leg: sent | mined | attempt_reverted | estimate_reverted | send_failed. A revert is provisional (REPLIES 2): the leg stays open until settled or expired.';

COMMENT ON COLUMN public.intent_lifecycle.status IS 'submitted | pending_signatures | authorized | in_process | settling | refused_pending_attestation | executed_proof_pending | complete | executed_proof_unavailable | failed | expired | complete_partial. settling = consensus committed and the target-chain write is IN FLIGHT. refused_pending_attestation = refused by name before any chain transaction; its non-settlement attestation is pending. executed_proof_pending = every member resolved, at least one EXECUTED with its proof bundle not produced yet: NOT a failure, NOT terminal. executed_proof_unavailable = executed, its proof can never be produced (terminal; not a failure of the action). expired (kernel intents, 00032) = no leg open, at least one expired, none settled (terminal). complete_partial (kernel intents, 00032) = no leg open, some settled, some expired or refused (terminal). Deliberately no CHECK constraint.';
