// The page of a kernel payment, by its words and by the HTML that it makes. vite loads the sources, so nothing else has to be installed.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createServer } from 'vite';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

let vite, k, page, api;
before(async () => {
  vite = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, appType: 'custom', logLevel: 'error', optimizeDeps: { noDiscovery: true } });
  k = await vite.ssrLoadModule('/src/kernel.ts');
  page = await vite.ssrLoadModule('/src/pages/KernelPayment.tsx');
  api = (await vite.ssrLoadModule('/src/api/proofApi.ts')).default;
});
after(() => vite.close());

const hash = 'ab'.repeat(32);
const leg = (more) => ({ leg_index: 0, chain_id: '84532', phase: 'written', status: 'executed', state: 'settled', proven: true, effects: { verdict: 'met' }, ...more });
const show = (legs, levels = {}) => renderToStaticMarkup(createElement(page.KernelPaymentView, { hash, payment: { intent_id: `kernel:${hash}`, accum_tx_hash: hash, status: 'complete', kernel_legs: legs }, levels, onDownload() {} }));

test('a payment is named by its intent id or its transaction hash, and by nothing else', () => {
  for (const x of [hash, `0x${hash}`, `kernel:${hash}`, ` KERNEL:${hash.toUpperCase()} `]) assert.equal(k.paymentHash(x), hash);
  for (const x of ['', 'kernel:', hash.slice(1), `${hash}a`, `${hash}/../..`, `${hash.slice(1)}?`, 'acc://a.acme']) assert.equal(k.paymentHash(x), null);
});

test('every state has its words, and what is not known is not made up', () => {
  const words = new Set(['waiting', 'seen', 'observed', 'evidence_built', 'verified', 'writing', 'written', 'held', ''].map((phase) => k.stateOf(leg({ phase }))));
  assert.equal(words.size, 9);
  assert.match(k.stateOf(leg({ phase: 'held', hold_reason: 'open' })), /reason: open/);
  assert.match(k.stateOf(leg({ phase: 'constructor' })), /The service says "constructor"/);
  assert.equal(k.outcomeOf(leg({})), 'Executed.');
  assert.match(k.outcomeOf(leg({ phase: 'seen', state: 'settling', proven: false })), /Executed\. This can still change/);
  assert.match(k.outcomeOf(leg({ status: 'not_executed', reason: 'window_passed' })), /Not executed, reason: window_passed/);
  assert.match(k.outcomeOf(leg({ unsettled: true })), /^Not settled/);
  assert.equal(k.outcomeOf(leg({ status: undefined })), 'Not known yet.');
});

test('the level is that of the file, and only level 3 is called final', () => {
  const says = (n) => k.levelOf(leg({}), n === undefined ? undefined : { finality_level: n, file_sha256: '0x' });
  assert.match(says(1), /Level 1 .* does not show that it is final/);
  assert.match(says(2), /Level 2 .* not final/);
  assert.match(says(3), /Level 3 of 3: final by/);
  for (const n of [undefined, 0, 4, -1, 1.5, '3', null]) assert.match(says(n), /did not tell/);
  assert.match(k.levelOf(leg({ proven: false }), { finality_level: 3 }), /no accepted evidence/);
});

test('the result of the declared effects', () => {
  const says = (effects, more) => k.effectsOf(leg({ effects, ...more }));
  assert.match(says({ verdict: 'met' }), /^Every declared effect/);
  assert.match(says({ verdict: 'unmet', unmet: [0, 3] }), /^Not all .* number 1, 4 /);
  assert.match(says({ verdict: 'unprovable', why: 'x' }), /cannot be said.*Reason: x/);
  assert.match(says({ verdict: 'no_effect_declared' }), /declared no effects/);
  assert.match(says({ verdict: 'only_slots_declared' }), /not judged/);
  assert.match(says({ verdict: 'not_executed' }), /did not execute/);
  assert.match(says({ verdict: 'toString' }), /The service says "toString"/);
  assert.match(says(undefined), /did not tell/);
  assert.match(says({ verdict: 'met' }, { proven: false }), /Not judged yet/);
});

test('the page gives each leg, the way to check it, and says that it proves nothing', () => {
  const html = show([leg({}), leg({ leg_index: 1, chain_id: '421614', phase: 'evidence_built', proven: false, effects: undefined })], { 0: { finality_level: 3, file_sha256: `0x${'cd'.repeat(32)}` } });
  assert.match(html, /This page proves nothing\./);
  assert.match(html, /Leg 0: Base Sepolia/);
  assert.match(html, /Leg 1: Arbitrum Sepolia/);
  assert.match(html, /Level 3 of 3/);
  assert.ok(html.includes('cd'.repeat(32)));
  assert.equal(html.split('Download the evidence file').length, 2, 'only a leg with accepted evidence has a file');
  assert.ok(html.includes(`npx --package @certen.io/proof-verify@0.9.2 certen-verify certen-evidence-${hash.slice(0, 16)}-leg0.json`));
  assert.match(html, /needs version 0\.9\.2 or newer of @certen\.io\/proof-verify\. One before 0\.9\.1 refuses every payment whose outcome was decided on 1 January 2027 at\s+18:00 UTC or later, with the reason release_unknown/);
  assert.match(html, /no version 0\.9\.2, it is not published yet/);
  assert.match(show([]), /names no legs/);
});

test('what comes from the chain or an intent is text', () => {
  const bad = '<img src=x onerror=alert(1)>"\'javascript:alert(1)';
  const all = { chain_id: bad, kernel: bad, phase: bad, hold_reason: bad, status: bad, reason: bad, evm_tx: bad, write_back_tx: bad, state: bad, effects: { verdict: bad, why: bad, unmet: [bad] }, corrections: [bad] };
  for (const more of [all, { ...all, phase: 'held' }, { ...all, status: 'not_executed' }, { ...all, effects: { verdict: 'unmet', unmet: [bad] } }, { ...all, effects: { verdict: 'unprovable', why: bad } }]) {
    const html = show([leg(more)], { 0: { finality_level: bad, file_sha256: bad } });
    assert.ok(html.includes('&lt;img src=x'), 'it is shown');
    assert.ok(!html.includes('<img'), 'it is an element');
    assert.ok(!/href=|srcdoc=/.test(html), 'it is a link');
  }
  assert.throws(() => k.fileName(hash, bad));
  assert.throws(() => k.checkCommand(`${hash};rm`, 0));
});

test('the service is asked by hash and number, with the token in the header only, and its refusal is told', async (t) => {
  const asked = [];
  let answer;
  t.mock.method(globalThis, 'fetch', async (url, init) => { asked.push([url, init.headers]); return answer(); });
  const json = (status, body) => () => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  answer = json(200, { kernel_legs: [] });
  await api.getKernelPayment(hash);
  api.setAccessToken('t0ken');
  await api.getKernelLevel(hash, 1);
  answer = () => new Response('{"zkev":1}', { headers: { 'Content-Type': 'application/octet-stream' } });
  assert.equal(await (await api.downloadKernelEvidence(hash, 1)).text(), '{"zkev":1}');
  assert.deepEqual(asked, [[`/api/v1/intent/kernel:${hash}/lifecycle`, {}], [`/api/v1/kernel/evidence/${hash}/1/level`, { Authorization: 'Bearer t0ken' }], [`/api/v1/kernel/evidence/${hash}/1/newest`, { Authorization: 'Bearer t0ken' }]]);
  const page = () => new Response('<!doctype html>', { headers: { 'Content-Type': 'text/html' } });
  for (const [say, want] of [[json(404, { error: { code: 'NOT_FOUND', message: 'No such thing' } }), /^No such thing$/], [json(401, { error: 'x' }), /access token/], [json(500, { error: { message: 5 } }), /refused \(500\)/], [page, /connected to the proofs service/]]) {
    answer = say;
    await assert.rejects(api.getKernelPayment(hash), { message: want });
    await assert.rejects(api.downloadKernelEvidence(hash, 0), { message: want });
  }
  answer = json(200, {});
  await assert.rejects(api.downloadKernelEvidence(hash, 0), /did not answer with a file/);
});
