import { parseCOSM } from './cosm2-parser.js';
import { sha256, canonical } from './sha256.js';
import { prRun, prChallenge, prOptions } from './lane-pr.js';
import { fleetRun, fleetChallenge, fleetOptions } from './lane-fleet.js';
import { ENGINE_SHA256, PARSER_SHA256, FIRSTLIGHT } from './attestation.js';

export const SCHEMA = 'prove.receipt.v1';
const KEYS = ['lane', 'seed', 'claim', 'target', 'baseResult', 'headResult', 'blindedControls', 'tested', 'limitations'];
const digestOf = (r) => sha256(canonical({ schema: SCHEMA, ...Object.fromEntries(KEYS.map((k) => [k, r[k]])) }));

export const statusOf = (r) => {
  const ran = r.headResult.verdict === 'PASS' && r.baseResult.verdict === (r.lane === 'pr' ? 'FAIL' : 'PASS') && r.blindedControls.length > 0 && r.blindedControls.every((c) => c.caught);
  return !ran ? 'FAIL' : r.challenges.some((c) => c.upheld) ? 'CHALLENGED' : 'PASS';
};

// The receipt's own screen: at most 220 bytes of COSM/2, with no HTML, CSS or script in it.
export function cardFor(r) {
  const caught = r.blindedControls.filter((c) => c.caught).length, title = r.target.name.replace(/[^\x20-\x7e]|["\\]/g, '').slice(0, 34);
  const pair = r.lane === 'pr' ? `m Before ${r.baseResult.verdict};m After ${r.headResult.verdict}` : `m Right ${r.headResult.correct}/${r.headResult.healthy};m Looping ${r.headResult.spinners}`;
  const wire = `c[r[h "${title}";m Status ${statusOf(r)}];r[${pair}];r[m Controls ${caught}/${r.blindedControls.length};m Challenges ${r.challenges.length}];b #challenge "Challenge this result" s]`;
  parseCOSM(wire);
  if (wire.length > 220) throw new Error('card is over 220 bytes');
  return wire;
}

const finish = (r) => { r.status = statusOf(r); r.cosm2Wire = cardFor(r); return r; };

export function makeReceipt(body, prefix) {
  const digest = digestOf(body);
  const { lane, target, baseResult, headResult, blindedControls, ...rest } = body;
  return finish({
    schema: SCHEMA, id: prefix + '-' + digest.slice(0, 10), lane, status: '', target, baseResult, headResult, blindedControls, cosm2Wire: '', ...rest,
    digest, engine: { name: 'prove', sha256: ENGINE_SHA256 }, firstlight: { ...FIRSTLIGHT }, challenges: [],
  });
}

export const prefixFor = (lane, o) => (lane === 'pr' ? `pr-cookie-${o.seed}` : `fleet-${o.lang}-${o.vms}-${o.spinners}-${o.seed}`);

export function runPr(o = {}) { return makeReceipt(prRun(o).body, prefixFor('pr', prOptions(o))); }

export function* runFleetSteps(o = {}) {
  const { body, live } = yield* fleetRun(o);
  return { receipt: makeReceipt(body, prefixFor('fleet', fleetOptions(o))), live };
}
export function runFleet(o = {}) {
  const it = runFleetSteps(o);
  for (;;) { const s = it.next(); if (s.done) return s.value.receipt; }
}

export const optionsOf = (r) => (r.lane === 'pr' ? { seed: r.seed } : { lang: r.target.lang, vms: r.target.vms, spinners: r.target.spinnersPercent, seed: r.seed });
export const isRepo = (r) => r.lane === 'pr' && r.target.kind === 'repo';

// Runs the challenge for real and returns a new receipt. The original evidence never changes.
export function challenge(r, input, onFleet) {
  if (isRepo(r)) throw new Error('challenge a repo receipt by adding your case to its check and running prove pr again');
  const result = r.lane === 'pr' ? prChallenge(optionsOf(r), input) : fleetChallenge(optionsOf(r), input, onFleet);
  return finish({ ...r, challenges: [...r.challenges, result] });
}
const inputOf = ({ upheld, contained, finding, ...input }) => input;

// A receipt link holds only the settings and the challenges. Opening it runs everything again.
export function linkFor(r) {
  const x = r.challenges.length ? '?x=' + encodeURIComponent(JSON.stringify(r.challenges.map(inputOf))) : '';
  return r.id + x;
}
export function parseLink(link) {
  const [id, query = ''] = link.split('?');
  const p = /^pr-cookie-(\d{1,5})-([0-9a-f]{10})$/.exec(id), f = /^fleet-(blood|c)-(\d{2,4})-(\d{1,2})-(\d{1,5})-([0-9a-f]{10})$/.exec(id);
  if (!p && !f) throw new Error('that is not a receipt this page can run again');
  const challenges = JSON.parse(new URLSearchParams(query).get('x') || '[]');
  if (!Array.isArray(challenges) || challenges.length > 8) throw new Error('a link can carry up to 8 challenges');
  return { id, lane: p ? 'pr' : 'fleet', options: p ? { seed: +p[1] } : { lang: f[1], vms: +f[2], spinners: +f[3], seed: +f[4] }, challenges };
}
export function openLink(link) {
  const l = parseLink(link);
  let r = l.lane === 'pr' ? runPr(l.options) : runFleet(l.options);
  if (r.id !== l.id) throw new Error(`this link does not match what the engine finds now (${r.id})`);
  for (const c of l.challenges) r = challenge(r, c);
  return r;
}

// Checks a receipt without trusting it. `replay` runs the work again and compares.
export function verify(r, { replay = true } = {}) {
  const checks = [], add = (name, ok, note = '') => { checks.push({ name, ok: !!ok, note }); return ok; };
  try {
    const shape = r && r.schema === SCHEMA && typeof r.id === 'string' && ['pr', 'fleet'].includes(r.lane) && ['blindedControls', 'limitations', 'tested', 'challenges'].every((k) => Array.isArray(r[k])) && r.target && r.baseResult && r.headResult && r.firstlight && typeof r.cosm2Wire === 'string';
    if (!add('schema is ' + SCHEMA, shape)) return { ok: false, checks };
    add('evidence matches its digest and id', digestOf(r) === r.digest && r.id.endsWith('-' + r.digest.slice(0, 10)));
    add('base and head results are as claimed', r.headResult.verdict === 'PASS' && r.baseResult.verdict === (r.lane === 'pr' ? 'FAIL' : 'PASS'));
    const caught = r.blindedControls.filter((c) => c.caught === true).length;
    add('every broken copy was caught', caught > 0 && caught === r.blindedControls.length, `${caught}/${r.blindedControls.length}`);
    add('it says what was not tested', r.limitations.length > 0);
    add('COSM/2 parser is the pinned 2,471 bytes', sha256('export ' + parseCOSM.toString()) === PARSER_SHA256);
    let parsed = false; try { parsed = !!parseCOSM(r.cosm2Wire).root; } catch {}
    add('card parses and is 220 bytes or less', parsed && r.cosm2Wire.length <= 220, r.cosm2Wire.length + ' bytes');
    add('card and status match the evidence', r.cosm2Wire === cardFor(r) && r.status === statusOf(r));
    let challenges = r.challenges;
    if (replay && !isRepo(r)) {
      const again = r.lane === 'pr' ? runPr(optionsOf(r)) : runFleet(optionsOf(r));
      add('running it again gives the same evidence', again.digest === r.digest);
      challenges = r.challenges.map((c) => challenge(again, inputOf(c)).challenges[0]);
      add('running the challenges again gives the same findings', canonical(challenges) === canonical(r.challenges));
    }
    const open = challenges.filter((c) => c.upheld).length;
    add('no challenge stands against it', open === 0, open ? `${open} unresolved` : `${challenges.length} tried`);
  } catch (e) { add('receipt could be read', false, e.message); }
  return { ok: checks.every((c) => c.ok), checks };
}
