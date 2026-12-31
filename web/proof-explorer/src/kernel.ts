// What the page of a kernel payment says, apart from how it looks. Everything here that the service sent is somebody else's text: it is shown as text, and
// it never becomes a link, a file name or a part of a request before it has the form that it must have.

export interface KernelEffects {
  verdict: string;
  declaration?: string;
  unmet?: number[];
  why?: string;
}

export interface KernelLeg {
  leg_index: number;
  chain_id: string;
  kernel?: string;
  phase: string;
  hold_reason?: string;
  status?: string;
  reason?: string;
  evm_tx?: string;
  write_back_tx?: string;
  core_sha256?: string;
  file_sha256?: string;
  effects?: KernelEffects;
  corrections?: unknown[];
  unsettled?: boolean;
  state?: string;
  proven: boolean;
}

export interface KernelPayment {
  intent_id: string;
  accum_tx_hash: string;
  status: string;
  kernel_legs?: KernelLeg[];
}

/** The newest evidence file of a leg. */
export interface KernelLevel {
  finality_level: number;
  file_sha256: string;
}

/** The bare transaction hash that an intent id (`kernel:<hash>`) or a hash names, or null. */
export function paymentHash(text: string): string | null {
  const bare = text.trim().toLowerCase().replace(/^kernel:/, '').replace(/^0x/, '');
  return /^[0-9a-f]{64}$/.test(bare) ? bare : null;
}

const chains: Record<string, string> = {
  '11155111': 'Ethereum Sepolia',
  '84532': 'Base Sepolia',
  '421614': 'Arbitrum Sepolia',
  '2017': 'Telcoin Adiri',
};

const own = (table: Record<string, string>, key: string) => (Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined);

export const chainName = (id: string) => own(chains, id) ?? `Chain ${id}`;

const phases: Record<string, string> = {
  waiting: 'The service knows this leg. The chain has given no outcome yet.',
  seen: 'The chain shows an outcome that can still change.',
  observed: 'The outcome is certain. Its evidence is not made yet.',
  evidence_built: 'The evidence is made. The separate verifier has not accepted it yet.',
  verified: 'The separate verifier has accepted the evidence. No entry on Accumulate is known.',
  writing: 'The separate verifier has accepted the evidence. The entry on Accumulate is on its way.',
  written: 'The separate verifier has accepted the evidence, and the outcome is written on Accumulate.',
  held: 'The service has stopped here and gives no outcome.',
};

/** How far a leg is. */
export function stateOf(leg: KernelLeg): string {
  if (!leg.phase) return 'This service does not follow this leg, so nothing is known here.';
  const says = own(phases, leg.phase) ?? `The service says "${leg.phase}".`;
  return leg.phase === 'held' && leg.hold_reason ? `${says} Its reason: ${leg.hold_reason}.` : says;
}

/** What the chain did, as the service reads it. */
export function outcomeOf(leg: KernelLeg): string {
  if (leg.unsettled) return 'Not settled: the chain has replaced a block that the last known outcome rests on.';
  const sure = leg.proven || leg.state === 'settled' || leg.state === 'expired' ? '' : ' This can still change.';
  if (leg.status === 'executed') return `Executed.${sure}`;
  if (leg.status === 'not_executed') return `Not executed${leg.reason ? `, reason: ${leg.reason}` : ''}.${sure}`;
  return leg.status ? `The service says "${leg.status}".` : 'Not known yet.';
}

const levels = [
  '',
  'Level 1 of 3: the block is on the chain. The file does not show that it is final.',
  'Level 2 of 3: the block is posted on the chain above, or confirmed in part. It is not final.',
  'Level 3 of 3: final by the rules of this chain.',
];

/** The finality of the newest evidence file. `undefined`: it was not told. */
export function levelOf(leg: KernelLeg, level?: KernelLevel): string {
  if (!leg.proven) return 'There is no accepted evidence yet.';
  const n = level?.finality_level;
  return (typeof n === 'number' && Number.isInteger(n) && n > 0 && levels[n]) || 'The service did not tell the level. The file itself shows it.';
}

const verdicts: Record<string, string> = {
  met: 'Every declared effect that can be judged happened.',
  no_effect_declared: 'The payment declared no effects.',
  not_executed: 'Nothing to judge: the payment did not execute.',
  only_slots_declared: 'Only storage values were declared, and those are not judged.',
};

/** The result of the declared effects. */
export function effectsOf(leg: KernelLeg): string {
  if (!leg.proven) return 'Not judged yet.';
  const e = leg.effects;
  if (!e?.verdict) return 'The service did not tell. The file itself shows it.';
  if (e.verdict === 'unmet') {
    const which = Array.isArray(e.unmet) ? e.unmet.map((n) => Number(n) + 1).join(', ') : '';
    return `Not all declared effects happened${which ? `. Missing: number ${which} of the declaration` : ''}.`;
  }
  if (e.verdict === 'unprovable') return `It cannot be said whether the declared effects happened${e.why ? `. Reason: ${e.why}` : ''}.`;
  return own(verdicts, e.verdict) ?? `The service says "${e.verdict}".`;
}

/** The name under which the evidence is saved. It is also in the command, so it is made of the hash that was asked for and a number, and of nothing that was sent. */
export function fileName(hash: string, leg: number): string {
  if (!/^[0-9a-f]{64}$/.test(hash) || !Number.isInteger(leg) || leg < 0) throw new Error('This names no leg');
  return `certen-evidence-${hash.slice(0, 16)}-leg${leg}.json`;
}

/** The first version of @certen.io/proof-verify that checks every payment: one before 0.9.1 does not have the release that begins on 1 January 2027 at 18:00 UTC, and refuses what was decided from then on; 0.9.2 reads the newest Midnight entries too. */
export const verifierVersion = '0.9.2';

export const checkCommand = (hash: string, leg: number) => `npx --package @certen.io/proof-verify@${verifierVersion} certen-verify ${fileName(hash, leg)}`;

/** Reads an answer of the service, or says plainly why there is none. */
export async function answered(response: Response): Promise<unknown> {
  let body: any;
  try {
    body = await response.json();
  } catch {
    throw new Error(`The service did not answer as expected (${response.status}). Is this page connected to the proofs service?`);
  }
  if (response.ok) return body;
  if (response.status === 401) throw new Error('The service wants to know who is asking. Give an access token.');
  const e = body?.error;
  const why = typeof e === 'object' && e !== null ? e.message : body?.message ?? e;
  throw new Error(typeof why === 'string' ? why : `The service refused (${response.status}).`);
}
