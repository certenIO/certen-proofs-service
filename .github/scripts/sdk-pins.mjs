// The finality pins of certen-sdk (the customers' verifier) against the published ones of certen-contracts: node .github/scripts/sdk-pins.mjs <certen-sdk> <certen-contracts>
// It is the comparison of lift/pr/finality-pins-sync.mjs without its third part, the copy in the repository of the retired validator, which nothing uses any more.
// This service's own pins are compared by finality-pins.yml.
import { compare } from '../../lift/pr/finality-pins-sync.mjs';

const [sdk, contracts] = process.argv.slice(2);
if (!sdk || !contracts) { console.error('usage: sdk-pins.mjs <certen-sdk> <certen-contracts>'); process.exit(2); }
const results = compare({ sdk, contracts, validator: '/nowhere' }).filter((x) => x.repo !== 'validator');
const links = results.filter((x) => /^links\.\d+\.sdk$/.test(x.id)).length;
const missing = ['contracts.format', 'contracts.sha256-file', 'sdk.file', 'sdk.constant', 'sdk.embedded'].filter((id) => !results.some((x) => x.id === id));
const failed = results.filter((x) => !x.ok);
for (const x of failed) console.log(`FAIL ${x.id}: ${x.what}; expected ${x.expected}, is ${x.actual} ${x.note}`);
if (missing.length || links === 0) console.log(`not compared: ${missing.join(', ') || 'no link'}`);
console.log(`${results.length} compared, ${links} of them links, ${failed.length} failed`);
process.exitCode = failed.length || missing.length || links === 0 ? 1 : 0;
