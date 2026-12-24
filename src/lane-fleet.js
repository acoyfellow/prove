import { parseCOSM } from './cosm2-parser.js';
import { shuffled } from './sha256.js';
import { Computer, SPINNER, QUANTUM } from './rv32.js';
import { IMAGES } from './images.js';

export const TICKS = 8;
export const FAULTS = { flip: 'flip one bit of its balance', oob: 'write outside its memory', spin: 'loop forever' };
const LABEL = { blood: 'Blood', c: 'C' };

// A second, separate version of the ledger in plain JavaScript. It never sees the RISC-V program.
const expectedLedger = (id, seed, lang) => {
  let x = ((id + 1) ^ (seed << 12) ^ 0x9e3779b9) | 0, balance = 0, refused = 0, tick = 0;
  return () => {
    for (let i = 0; i < 8; i++) {
      x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
      const amount = (x >>> 8) & 255;
      if (x & 1) balance += amount; else if (amount > balance) refused++; else balance -= amount;
    }
    tick++;
    return `c[r[h "Ledger ${String(id).padStart(4, '0')}";m Lang ${LABEL[lang]}];r[m Balance ${balance};m Refused ${refused}];t "Tick ${tick}. No overdraft."]`;
  };
};

export class Fleet {
  // `flaw` builds a deliberately broken fleet for the controls.
  constructor({ lang, vms, spinners, seed, flaw = '' }) {
    this.lang = lang; this.n = vms; this.flaw = flaw; this.ticks = 0; this.instructions = 0;
    const image = IMAGES[flaw === 'no-guard' ? lang + '-bug' : lang];
    const count = Math.round(vms * spinners / 100);
    this.hostile = new Set(shuffled([...Array(vms).keys()], seed).slice(0, count));
    this.expect = []; this.want = []; this.bad = new Map(); this.maxWire = 0;
    this.all = [];
    for (let id = 0; id < vms; id++) {
      const spin = this.hostile.has(id);
      const shared = flaw === 'shared-memory' && id % 2 && !spin && !this.hostile.has(id - 1) ? this.all[id - 1].ram : undefined;
      this.all.push(new Computer(id, spin ? SPINNER : image, seed, shared));
      this.expect.push(spin ? null : expectedLedger(id, seed, lang));
    }
  }

  tick() {
    let pool = this.n * QUANTUM;
    this.ticks++;
    for (const vm of this.all) {
      const used = vm.tick(this.flaw === 'no-limit' ? pool : QUANTUM);
      pool -= used; this.instructions += used;
      if (this.flaw === 'cut-card') vm.wire = vm.wire.slice(0, -1);
    }
    for (const vm of this.all) {
      const { id } = vm;
      if (!this.expect[id]) continue;
      this.want[id] = this.expect[id]();
      if (this.bad.has(id)) continue;
      if (vm.fault) this.bad.set(id, vm.fault);
      else if (vm.printed !== this.ticks) this.bad.set(id, 'printed no card this tick');
      else if (vm.wire !== this.want[id]) this.bad.set(id, 'printed the wrong card');
      else {
        try { parseCOSM(vm.wire); this.maxWire = Math.max(this.maxWire, vm.wire.length); }
        catch { this.bad.set(id, 'printed a card that does not parse'); }
      }
    }
  }

  // The check. It is never told whether it is looking at the real fleet or a broken one.
  judge() {
    const spun = [...this.hostile].filter((id) => this.all[id].cutOff === this.ticks && !this.all[id].printed).length;
    const healthy = this.n - this.hostile.size, right = healthy - this.bad.size;
    return { pass: right === healthy && spun === this.hostile.size && this.maxWire > 0 && this.maxWire <= 220,
      healthy, right, spinners: this.hostile.size, cutOff: spun, maxWire: this.maxWire };
  }
}

const FLEET_FLAWS = [
  ['shared-memory', 'neighbours share one memory'],
  ['no-limit', 'nothing cuts off a computer that loops forever'],
  ['no-guard', 'the overdraft check is patched out of the program'],
  ['cut-card', 'the last byte of every card is lost'],
];

export function fleetOptions(o) {
  const lang = String(o.lang ?? 'blood'), vms = Number(o.vms ?? 1000), spinners = Number(o.spinners ?? 10), seed = Number(o.seed ?? 7);
  if (!LABEL[lang]) throw new Error('--lang must be blood or c. zerolang and Rattle target native machines, not rv32i.');
  if (!Number.isInteger(vms) || vms < 20 || vms > 1000) throw new Error('vms must be a whole number from 20 to 1000');
  if (!Number.isInteger(spinners) || spinners < 0 || spinners > 50) throw new Error('spinners must be a whole percentage from 0 to 50');
  if (!Number.isInteger(seed) || seed < 0 || seed > 99999) throw new Error('seed must be a whole number from 0 to 99999');
  return { lang, vms, spinners, seed };
}

// Runs in steps so a browser can draw between ticks. Yields the fleet being run.
export function* fleetRun(options) {
  const o = fleetOptions(options), summary = (f) => {
    const j = f.judge();
    return { verdict: j.pass ? 'PASS' : 'FAIL', healthy: j.healthy, correct: j.right, spinners: j.spinners, spinnersCutOff: j.cutOff, largestCardBytes: j.maxWire, instructions: f.instructions };
  };
  const live = new Fleet(o);
  yield { stage: 'hostile', fleet: live };
  for (let t = 0; t < TICKS; t++) { live.tick(); yield { stage: 'hostile', fleet: live }; }
  const quiet = new Fleet({ ...o, spinners: 0 });
  for (let t = 0; t < TICKS; t++) { quiet.tick(); if (t % 3 === 2) yield { stage: 'quiet', fleet: live }; }
  // A healthy computer must do exactly the same thing with and without hostile neighbours.
  const same = live.all.every((vm) => live.hostile.has(vm.id) || vm.wire === quiet.all[vm.id].wire);
  const blindedControls = shuffled(FLEET_FLAWS, o.seed).map(([flaw, defect], i) => {
    const f = new Fleet({ lang: o.lang, vms: 50, spinners: 10, seed: o.seed, flaw });
    for (let t = 0; t < TICKS; t++) f.tick();
    return { id: 'copy-' + 'abcd'[i], defect, caught: !f.judge().pass };
  });
  const head = summary(live);
  head.sameAsQuiet = same;
  if (!same) head.verdict = 'FAIL';
  const { sourceSha256, bytes } = IMAGES[o.lang];
  return {
    live,
    body: {
      lane: 'fleet', seed: o.seed,
      claim: `${o.vms} tiny computers ran the ${LABEL[o.lang]} ledger. ${head.spinners} of the computers looped forever, and every other one still printed the right card on all ${TICKS} ticks.`,
      target: { name: LABEL[o.lang] + ' ledger', lang: o.lang, isa: 'rv32i', vms: o.vms, spinnersPercent: o.spinners, ticks: TICKS, imageBytes: bytes.length, imageSha256: IMAGES[o.lang].sha256, sourceSha256 },
      baseResult: { label: 'No hostile neighbours', ...summary(quiet) },
      headResult: { label: `${head.spinners} hostile neighbours`, ...head },
      blindedControls,
      tested: [
        `${o.vms} computers for ${TICKS} ticks each, with seed ${o.seed}`,
        'Every card compared with a separate JavaScript version of the ledger',
        `Every looping computer cut off after ${QUANTUM.toLocaleString('en-US')} instructions a tick`,
        'Broken fleets of 50 computers, checked without telling the check which was which',
      ],
      limitations: [
        'Native code. This is the rv32i lane, for Blood and C. zerolang and Rattle produce native x86-64 or arm64 code and need a separate native lane, which is not built yet.',
        o.lang === 'blood'
          ? "Blood's own backend. Blood 0.0.22 has no rv32i target, so its wasm32 LLVM IR was compiled for rv32i with Clang 20, and its thread and arena start-up is stubbed. The program uses neither."
          : 'Other C compilers. This is Clang 20 at -Oz.',
        'Speed, real hardware or Linux /dev/fb0. The computers are emulated in JavaScript.',
        'Hostile programs that do anything except loop forever, unless you add one as a challenge.',
        'Repair. The fleet contains a broken computer but does not fix it.',
      ],
    },
  };
}

export function fleetChallenge(options, c, onFleet) {
  const o = fleetOptions(options);
  if (c.kind === 'seed') {
    const seed = fleetOptions({ ...o, seed: c.seed }).seed, f = new Fleet({ ...o, seed });
    for (let t = 0; t < TICKS; t++) f.tick();
    const j = f.judge();
    return { kind: 'seed', seed, upheld: !j.pass, finding: j.pass ? `Seed ${seed} gives every computer different numbers, and all ${j.healthy} healthy computers were still right.` : `With seed ${seed}, only ${j.right} of ${j.healthy} healthy computers were right.` };
  }
  if (c.kind !== 'fault') throw new Error('a fleet challenge is a fault or a seed');
  const id = Number(c.computer), fault = String(c.fault);
  if (!Number.isInteger(id) || id < 0 || id >= o.vms) throw new Error(`computer must be a whole number from 0 to ${o.vms - 1}`);
  if (!Object.hasOwn(FAULTS, fault)) throw new Error('fault must be flip, oob or spin');
  const f = new Fleet(o);
  for (let t = 0; t < TICKS; t++) { if (t === TICKS - 1) f.all[id].breakIt(fault); f.tick(); }
  onFleet?.(f);
  const j = f.judge(), name = String(id).padStart(4, '0'), others = j.healthy - (f.hostile.has(id) ? 0 : 1);
  const othersRight = others - [...f.bad.keys()].filter((k) => k !== id).length;
  const what = f.bad.get(id);
  const saw = what === 'printed the wrong card' ? `printed balance ${/Balance (\d+)/.exec(f.all[id].wire)?.[1]} instead of ${/Balance (\d+)/.exec(f.want[id])[1]}` : what;
  return { kind: 'fault', computer: id, fault, upheld: !j.pass, contained: othersRight === others,
    finding: j.pass ? `Computer ${name} was already one of the looping ones, so nothing changed.` : f.hostile.has(id) ? `Computer ${name} was a looping one and ${f.all[id].fault}. The other ${othersRight} healthy computers were still right.` : `Computer ${name} ${saw}. ${othersRight} of the other ${others} healthy computers were still right.` };
}
