-- A refused kernel leg names the rule that refused it. 00032 admitted only the derivation rules (kernel_rule:D-n); a leg on
-- Midnight is refused under the Midnight kernel's own rules (MIDNIGHT-KERNEL.md: MN-2.2 a payload the kernel cannot run,
-- MN-5 a contract that is not the genuine kernel), so every Midnight refusal failed this check and was retried, never recorded
-- (Preview 2026-12-06: a payload paying a contract, and one naming the draft 1 kernel).
-- Expand-only: the check admits kernel_rule:MN-n beside kernel_rule:D-n; every row it admitted before it still admits.
-- schema: destructive-approved   (the kernel_intent_legs refused-reason CHECK is replaced by a wider one)

ALTER TABLE public.kernel_intent_legs DROP CONSTRAINT kernel_intent_legs_refused_reason_is_rule;
ALTER TABLE public.kernel_intent_legs ADD CONSTRAINT kernel_intent_legs_refused_reason_is_rule CHECK (
    state <> 'refused' OR reason LIKE 'kernel\_rule:D-%' OR reason LIKE 'kernel\_rule:MN-%'
);
