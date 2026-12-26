// Sends the messages of the outcome worker, byte for byte, to the gateway's own route and database code on PostgreSQL. run.sh puts this file into a copy of the
// gateway. Only the token check, the log and the sending of webhooks are replaced. Every message must be taken, also when all of them come a second time.
// The exception are those that the worker expects to be refused, because an older version of it has told another outcome for good.
import Fastify, { type FastifyInstance } from 'fastify';
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { enqueueEvent } from '../../src/webhooks/webhook.service.js';
import { createScratchDb, type ScratchDb } from '../helpers/scratch-db.js';

vi.mock('../../src/utils/logger.js', () => ({ logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() } }));
vi.mock('../../src/webhooks/webhook.service.js', () => ({ enqueueEvent: vi.fn() }));
vi.mock('../../src/auth/service-token.middleware.js', () => ({ serviceTokenAuth: () => async () => {} }));

interface Leg { name: string; messages: Record<string, unknown>[]; outcome: string; reason: string; core: string; phase: string; correction: number; refused?: number[] }
const legs = JSON.parse(readFileSync(process.env.OUTCOME_MESSAGES!, 'utf8')) as Leg[];
let db: ScratchDb, app: FastifyInstance, org: string;

beforeAll(async () => {
  db = await createScratchDb('replay');
  await db.migrate();
  process.env.GATEWAY_DATABASE_URL = db.url; // the gateway's own client reads it when it is loaded, which is after this
  org = (await db.client.query("INSERT INTO organizations (name) VALUES ('one') RETURNING id")).rows[0].id;
  const { internalKernelRoutes } = await import('../../src/routes/internal-kernel.routes.js');
  app = Fastify();
  app.setErrorHandler((err: Error & { statusCode?: number; code?: string }, _q, r) => r.code(err.statusCode ?? 500).send({ code: err.code, message: err.message }));
  await app.register(internalKernelRoutes);
});
afterAll(async () => {
  await app?.close();
  await (await import('../../src/database/client.js')).pool?.end?.();
  await db?.drop();
});

const say = async (body: unknown) => {
  const r = await app.inject({ method: 'POST', url: '/internal/v1/kernel/status', headers: { 'content-type': 'application/json' }, payload: JSON.stringify(body) });
  return { code: r.statusCode, body: r.json() as Record<string, unknown> };
};
const row = async () => (await db.client.query('SELECT phase, outcome, reason, execute_tx, evidence_sha256, entry_tx, correction, jsonb_array_length(corrections) AS n FROM kernel_leg_status')).rows[0];

/** The webhooks of the leg since its start. */
const heard = () => vi.mocked(enqueueEvent).mock.calls.map(([, , event, body]) => {
  const from = (body as { corrected_from?: string }).corrected_from;
  return `${event as string}${from ? ` (corrected_from ${from})` : ''}`;
});

describe('the messages of the outcome worker', () => {
  it.each(legs)('$name', async (leg) => {
    vi.mocked(enqueueEvent).mockClear();
    await db.client.query('DELETE FROM kernel_leg_status');
    await db.client.query('DELETE FROM gateway_intents');
    await db.client.query("INSERT INTO gateway_intents (org_id, intent_type, status, request_payload, accum_tx_hash, execution_mode) VALUES ($1, 'transaction', 'submitted', '{}', $2, 'kernel')",
      [org, leg.messages[0]!.txHash]);
    for (const [i, m] of leg.messages.entries()) {
      const { code, body } = await say(m);
      expect(code, `message ${i} (${m.phase}): ${JSON.stringify(body)}`).toBe(leg.refused?.includes(i) ? 409 : 200);
      const now = await row();
      if (m.phase === 'seen') { // the customer hears that it ran, and no outcome
        expect({ phase: now.phase, outcome: now.outcome, tx: now.execute_tx }, `message ${i}`).toEqual({ phase: 'seen', outcome: m.final ? m.outcome : null, tx: m.executeTx });
      }
    }
    const last = leg.messages[leg.messages.length - 1]!;
    const end = { phase: leg.phase, outcome: leg.outcome, reason: leg.reason || null, evidence_sha256: leg.core, entry_tx: last.entryTx ?? null, correction: leg.correction, n: leg.correction };
    expect(await row()).toMatchObject(end);
    // A leg to which its first evidence was given back has no entry of the correction when corrections are not written. Its first entry holds then, so the two messages
    // about that entry are news once more, and true. The worker never sends them so late: a correction waits until all that came before it has an answer.
    const late = (m: Record<string, unknown>) => leg.phase === 'verified' && m.evidenceSha256 === leg.core && (m.phase === 'writing' || m.phase === 'written');
    const entry = leg.messages.find((m) => m.phase === 'written' && late(m))?.entryTx;
    for (const [i, m] of leg.messages.entries()) {
      const { code, body } = await say(m);
      expect([code, body.applied], `message ${i} (${m.phase}) for the second time: ${JSON.stringify(body)}`).toEqual([200, late(m)]);
    }
    expect(await row()).toMatchObject(entry ? { ...end, phase: 'written', entry_tx: entry } : end);
    const told = heard();
    if (leg.refused?.length) expect(told, 'the customer hears of the correction').toContainEqual(expect.stringContaining('corrected_from'));
    console.log(`${leg.name}: ${leg.messages.length - (leg.refused?.length ?? 0)} messages taken, twice, and ${leg.refused?.length ?? 0} refused; webhooks: ${told.join(', ') || 'none'}`);
  });
});
