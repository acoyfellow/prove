export async function page(E) {
const { runPr, runFleet, runFleetSteps, challenge, linkFor, parseLink, openLink, verify, parseCOSM, FAULTS, TICKS } = E;
// Draws a COSM/2 card on a canvas. The card is only data: it cannot bring HTML, CSS or script.
const INK = { fg: '#faf9f7', mut: '#a29d97', line: '#2c2a27', brand: '#f38020', good: '#4ade80', warn: '#e8b959', bad: '#f87171', card: '#1b1a18', bg: '#141312' };
const TONE = { PASS: INK.good, CHALLENGED: INK.bad, FAIL: INK.bad };
const SANS = '"Google Sans Flex",system-ui,sans-serif';

// Sizes the canvas so one canvas pixel is exactly one screen pixel.
function fit(canvas, w, h) {
  const dpr = window.devicePixelRatio || 1;
  canvas.style.width = w + 'px'; canvas.style.height = h + 'px';
  canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
  const g = canvas.getContext('2d');
  g.setTransform(canvas.width / w, 0, 0, canvas.height / h, 0, 0);
  g.clearRect(0, 0, w, h);
  return g;
}

function drawCard(canvas, wire) {
  const box = canvas.parentElement, w = Math.floor(box.clientWidth), g = canvas.getContext('2d'), hits = [];
  if (!w) return hits;
  const font = (size, weight = 400) => { g.font = `${weight} ${size}px ${SANS}`; };
  const wrap = (text, width) => {
    const lines = [''];
    for (const word of text.split(' ')) {
      const last = lines[lines.length - 1], next = last ? last + ' ' + word : word;
      if (last && g.measureText(next).width > width) lines.push(word); else lines[lines.length - 1] = next;
    }
    return lines;
  };
  const words = (text, width, size, weight, colour) => {
    font(size, weight);
    const lines = wrap(text, width), step = Math.round(size * 1.4);
    return { h: lines.length * step, fits: lines.every((l) => g.measureText(l).width <= width), paint: (x, y) => { font(size, weight); g.fillStyle = colour; g.textBaseline = 'middle'; lines.forEach((l, i) => g.fillText(l, x, y + step * (i + 0.5))); } };
  };
  const lay = (n, width) => {
    if (n.type === 'h') return words(n.text, width, 21, 600, INK.fg);
    if (n.type === 't') return words(n.text, width, 17, 400, INK.mut);
    if (n.type === 'm') {
      const a = words(n.label, width, 16, 400, INK.mut), b = words(n.value, width, 19, 600, TONE[n.value] || INK.fg);
      return { h: a.h + b.h, fits: a.fits && b.fits, paint: (x, y) => { a.paint(x, y); b.paint(x, y + a.h); } };
    }
    if (n.type === 'btn' || n.type === 'tgl') return { h: 48, fits: true, paint: (x, y) => {
      g.strokeStyle = INK.mut; g.lineWidth = 1; g.strokeRect(x + 0.5, y + 0.5, width - 1, 47);
      font(17, 600); g.fillStyle = INK.fg; g.textBaseline = 'middle'; g.textAlign = 'center'; g.fillText(n.label, x + width / 2, y + 25); g.textAlign = 'left';
      hits.push({ id: n.id, x, y, w: width, h: 48 });
    } };
    const kids = n.children, gap = 20;
    if (n.type === 'row') {
      const share = kids.map((k) => (k.type === 'h' ? 2 : 1)), all = share.reduce((a, b) => a + b, 0), room = width - gap * (kids.length - 1);
      const parts = kids.map((k, i) => ({ w: room * share[i] / all, ...lay(k, room * share[i] / all) }));
      if (parts.every((p) => p.fits)) return { h: Math.max(...parts.map((p) => p.h)), fits: true, paint: (x, y) => { for (const p of parts) { p.paint(x, y); x += p.w + gap; } } };
    }
    // A column, or a row too narrow for its words.
    const parts = kids.map((k) => lay(k, width));
    return { h: parts.reduce((a, p) => a + p.h, 0) + gap * (parts.length - 1), fits: parts.every((p) => p.fits), paint: (x, y) => { for (const p of parts) { p.paint(x, y); y += p.h + gap; } } };
  };
  const pad = 24, all = lay(parseCOSM(wire).root, w - pad * 2);
  fit(canvas, w, all.h + pad * 2);
  all.paint(pad, pad);
  canvas.setAttribute('role', 'img');
  canvas.setAttribute('aria-label', 'Card: ' + (wire.match(/"[^"]*"|\bm [^;\]]+/g) || []).join(', ').replace(/"|\bm /g, ''));
  return hits;
}

// ---- page ----
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const frame = () => new Promise((r) => { const t = setTimeout(r, 120); requestAnimationFrame(() => { clearTimeout(t); setTimeout(r, 0); }); });
const root = location.pathname.replace(/r\/[^/]*$/, '');
const state = { lane: 'pr', pr: null, fleet: null, live: null, busy: false, chosen: 417, persisted: { pr: null, fleet: null } };
$('home').href = root;

const copies = (list, box) => box.replaceChildren(...list.map((c) => { const li = el('li'); li.append(el('span', '', c.defect), el('span', c.caught ? 'good' : 'bad', c.caught ? 'caught' : 'got past')); return li; }));

async function loadRecent() {
  const sec = $('recent'), list = $('recent-list');
  if (!sec || !list) return;
  try {
    const res = await fetch(root + 'api/receipts');
    if (!res.ok) return;
    const data = await res.json();
    const rows = Array.isArray(data.receipts) ? data.receipts : [];
    if (!rows.length) { sec.hidden = true; return; }
    list.replaceChildren(...rows.slice(0, 8).map((r) => {
      const li = el('li');
      const a = el('a', 'recent-id', r.id);
      a.href = root + 'r/' + encodeURIComponent(r.id);
      const meta = el('span', 'recent-meta', `${r.lane} · ${r.target}`);
      const st = el('span', r.status === 'PASS' ? 'good' : 'bad', r.status);
      li.append(a, meta, st);
      return li;
    }));
    sec.hidden = false;
  } catch {}
}

// ---- receipt, shared by both lanes ----
const FORMS = {
  pr: {
    input: { label: 'Try an input', fields: [['name', 'Cookie name', 'toString'], ['value', 'Value', 'hello']], hint: 'The result falls if version 0.7.0 accepts this name but the cookie does not come back unchanged. Use \\n for a line break.' },
    fix: { label: 'Slip a broken fix past the check', fields: [['allow', 'Extra characters your fix wrongly allows in a name', '\\n', 1]], hint: 'The result falls if your broken fix passes the check. That would mean the check is too weak.' },
  },
  fleet: {
    fault: { label: 'Break a computer', fields: [['computer', 'Computer', '417'], ['fault', 'What goes wrong', FAULTS]], hint: 'It breaks at the start of the last tick. The result falls if that computer no longer prints the right card.' },
    seed: { label: 'Try other numbers', fields: [['seed', 'Seed', '99']], hint: 'Every computer gets different deposits and withdrawals. The result falls if any healthy one is wrong.' },
  },
};

function showReceipt(lane) {
  const r = state[lane], host = $('receipt-' + lane);
  if (!host.firstChild) { host.append($('receipt').content.cloneNode(true)); wire(lane, host); }
  const x = (k) => host.querySelector(`[data-x=${k}]`);
  x('verdict').textContent = r.status;
  x('verdict').className = 'verdict ' + (r.status === 'PASS' ? 'good' : 'bad');
  x('claim').textContent = r.claim;
  x('bytes').textContent = `The whole card is ${r.cosm2Wire.length} bytes of COSM/2:`;
  x('wire').textContent = r.cosm2Wire;
  const caught = r.blindedControls.filter((c) => c.caught).length, fl = r.firstlight;
  const facts = [['Receipt', state.persisted[lane] || r.id], [r.lane === 'pr' ? 'Before' : 'Quiet', r.baseResult.verdict], [r.lane === 'pr' ? 'After' : 'Hostile', r.headResult.verdict], ['Broken copies', `${caught}/${r.blindedControls.length} caught`],
    ['Firstlight', fl.claimId ? `${fl.status} ${fl.claimId}. Covers ${fl.scope}.` : 'Not attested yet'], ['Engine', r.engine.sha256.slice(0, 16)]];
  if (r.lane === 'fleet') facts.push(['Program', `${r.target.imageBytes.toLocaleString('en-US')} bytes of ${r.target.isa}`]);
  x('facts').replaceChildren(...facts.flatMap(([k, v]) => [el('dt', '', k), el('dd', '', v)]));
  x('tested').replaceChildren(...r.tested.map((t) => el('li', '', t)));
  x('limits').replaceChildren(...r.limitations.map((t) => el('li', '', t)));
  x('triedbox').hidden = !r.challenges.length;
  x('tried').replaceChildren(...r.challenges.map((c) => { const li = el('li'); li.append(el('span', c.upheld ? 'bad' : 'good', c.upheld ? 'It broke. ' : 'It held. '), c.finding); return li; }));
  paint(lane);
}
function paint(lane) {
  const host = $('receipt-' + lane), canvas = host.querySelector('[data-x=card]');
  if (!canvas || !state[lane]) return;
  const hits = drawCard(canvas, state[lane].cosm2Wire);
  canvas.onclick = (e) => { if (hits.some((h) => h.id === 'challenge' && e.offsetX >= h.x && e.offsetX <= h.x + h.w && e.offsetY >= h.y && e.offsetY <= h.y + h.h)) openForm(lane, true); };
}
function openForm(lane, on) {
  const host = $('receipt-' + lane), form = host.querySelector('[data-x=form]');
  form.hidden = !on; host.querySelector('[data-x=open]').setAttribute('aria-expanded', String(on));
  if (on) { const f = form.querySelector('.fields input'); f.focus({ preventScroll: true }); form.scrollIntoView({ block: 'center' }); }
}
function wire(lane, host) {
  const x = (k) => host.querySelector(`[data-x=${k}]`), said = (t) => { x('said').textContent = t; }, form = x('form');
  const copy = async (text, done) => {
    try { await navigator.clipboard.writeText(text); said(done); }
    catch { said('Copying is blocked here. Select this instead: ' + text); }
  };
  const url = () => state.persisted[lane]
    ? location.origin + root + 'r/' + encodeURIComponent(state.persisted[lane])
    : location.origin + root + 'r/' + linkFor(state[lane]);
  x('open').onclick = () => openForm(lane, form.hidden);
  x('publish').onclick = async () => {
    said('Publishing permanent receipt to D1…');
    try {
      const res = await fetch(root + 'api/receipts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(state[lane]),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Publish failed');
      state.persisted[lane] = data.id;
      showReceipt(lane);
      const a = el('a', '', data.url); a.href = data.url;
      x('said').replaceChildren('Published permanently: ', a);
      loadRecent();
    } catch (e) { said('Could not publish: ' + e.message); }
  };
  x('copy').onclick = () => copy(url(), 'Link copied. Opening it runs everything again.');
  x('osc').onclick = () => copy(`printf '\\033]9999;%s\\007' '${state[lane].cosm2Wire}'`, 'Command copied. Run it in cloudterm to see the card there.');
  x('save').onclick = () => {
    const a = el('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(state[lane], null, 2) + '\n'], { type: 'application/json' }));
    a.download = 'receipt.json'; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    said('Saved. Check it with: node prove.mjs verify receipt.json');
  };
  x('server').onclick = async () => {
    said('Running on the server…');
    try {
      const res = await fetch(root + 'api/receipt/' + linkFor(state[lane])), s = await res.json();
      if (!res.ok) throw new Error(s.error);
      said(s.digest === state[lane].digest && s.status === state[lane].status ? 'The server ran it too and got the same evidence.' : `The server got something different: ${s.status}, ${s.id}.`);
    } catch (e) { said('The server could not run it: ' + e.message); }
  };

  const kinds = el('div', 'kinds'), fields = el('div', 'fields'), hint = el('p', 'hint'), row = el('div', 'run'), go = el('button', 'go', 'Try to break it'), out = el('p', 'said');
  go.type = 'button'; out.setAttribute('role', 'status'); row.append(go, out); form.append(kinds, fields, hint, row);
  let kind;
  const choose = (k) => {
    kind = k; const f = FORMS[lane][k]; hint.textContent = f.hint;
    fields.replaceChildren(...f.fields.map(([name, label, start, wide]) => {
      const l = el('label', 'field' + (wide ? ' wide' : ''), label), i = el(typeof start === 'object' ? 'select' : 'input'); i.name = name; i.autocomplete = 'off';
      if (typeof start === 'object') for (const [v, t] of Object.entries(start)) { const o = el('option', '', t); o.value = v; i.append(o); }
      else { i.value = name === 'computer' ? state.chosen : start; i.spellcheck = false; i.setAttribute('autocapitalize', 'off'); }
      l.append(i); return l;
    }));
  };
  Object.entries(FORMS[lane]).forEach(([k, f], n) => {
    const l = el('label'), i = el('input'); i.type = 'radio'; i.name = 'kind-' + lane; i.checked = !n; i.onchange = () => choose(k); l.append(i, f.label); kinds.append(l);
  });
  choose(Object.keys(FORMS[lane])[0]);
  // Not a form submit: a sandboxed frame can block those.
  form.onkeydown = (e) => { if (e.key === 'Enter' && e.target.matches('input')) { e.preventDefault(); go.click(); } };
  go.onclick = async () => {
    if (state.busy) return;
    const input = { kind }; fields.querySelectorAll('[name]').forEach((i) => { input[i.name] = ['computer', 'seed'].includes(i.name) ? Number(i.value) : i.value; });
    state.busy = go.disabled = true; out.textContent = 'Running it for real…'; await frame(); await frame();
    try {
      const n = state[lane].challenges.length;
      if (n >= 8) throw new Error('A receipt holds up to 8 challenges. Run it again to start fresh.');
      state[lane] = challenge(state[lane], input, (f) => { state.live = f; });
      const c = state[lane].challenges[n];
      if (c.kind === 'fault') state.chosen = c.computer;
      showReceipt(lane); if (lane === 'fleet') { drawGrid(); inspect(); }
      let suffix = '';
      if (state.persisted[lane]) {
        try {
          const r = await fetch(root + 'api/receipts/' + encodeURIComponent(state.persisted[lane]) + '/challenge', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ author: 'web-challenger', summary: c.finding, repro: JSON.stringify(input) }),
          });
          if (r.ok) { suffix = ' Persisted to D1.'; loadRecent(); }
        } catch {}
      }
      out.textContent = (c.upheld ? 'It broke. ' : 'It held. ') + c.finding + suffix;
    } catch (err) { out.textContent = err.message; }
    state.busy = go.disabled = false;
  };
}

// ---- lane 1 ----
async function doPr(seed = 7, challenges = []) {
  $('go-pr').disabled = true; $('say-pr').textContent = 'Running…'; await frame();
  const t = performance.now(); let r = runPr({ seed }); const ms = performance.now() - t;
  for (const c of challenges) r = challenge(r, c);
  state.pr = r; state.persisted.pr = null;
  $('rows').replaceChildren(...r.baseResult.evidence.map((b, i) => {
    const a = r.headResult.evidence[i], tr = el('tr'), th = el('th', '', b.why[0].toUpperCase() + b.why.slice(1)); th.scope = 'row'; th.append(el('code', '', b.input));
    const td = (v, of) => { const d = el('td', v.ok ? '' : 'bad', v.saw); d.dataset.of = of; return d; };
    tr.append(th, td(b, 'Before'), td(a, 'After')); return tr;
  }));
  copies(r.blindedControls, $('copies-pr'));
  $('say-pr').textContent = `Ran ${r.headResult.total} inputs on 5 copies in ${Math.max(1, Math.round(ms))} ms. Before passed ${r.baseResult.passed}, after passed ${r.headResult.passed}.`;
  showReceipt('pr'); $('go-pr').disabled = false;
}

// ---- lane 2 ----
const grid = { cols: 50, cell: 18 };
function drawGrid() {
  const f = state.live, w = Math.floor($('gridbox').clientWidth);
  if (!w || !f) return;
  grid.cols = w < 560 ? 25 : 50; grid.cell = Math.floor(w / grid.cols);
  const { cols, cell } = grid, g = fit($('grid'), cols * cell, Math.ceil(f.n / cols) * cell);
  for (const vm of f.all) {
    const x = (vm.id % cols) * cell, y = Math.floor(vm.id / cols) * cell, bad = f.bad.has(vm.id) || !!vm.fault;
    g.globalAlpha = bad || f.hostile.has(vm.id) || !vm.printed ? 1 : Math.min(1, 0.25 + vm.dv.getUint32(vm.image.state + 12, true) / 2200);
    g.fillStyle = bad ? INK.bad : !f.ticks ? INK.line : f.hostile.has(vm.id) ? INK.warn : INK.good;
    g.fillRect(x + 1, y + 1, cell - 2, cell - 2);
  }
  g.globalAlpha = 1; g.strokeStyle = INK.fg; g.lineWidth = 2;
  g.strokeRect((state.chosen % cols) * cell, Math.floor(state.chosen / cols) * cell, cell, cell);
}
function inspect() {
  const f = state.live, vm = f?.all[state.chosen];
  if (!vm) return;
  $('pick').value = state.chosen;
  const hostile = f.hostile.has(vm.id), why = f.bad.get(vm.id);
  $('about-one').textContent = vm.fault && hostile ? `It was looping, then ${vm.fault}.` : hostile ? `It loops forever and prints nothing. It was cut off on all ${vm.cutOff} ticks.` : why ? `It ${why}.${why === 'printed the wrong card' ? ` The right balance was ${/Balance (\d+)/.exec(f.want[vm.id])[1]}.` : ''}` : `It printed the right card on ${vm.printed} of ${f.ticks} ticks, using ${vm.steps.toLocaleString('en-US')} instructions.`;
  const shown = vm.wire || `c[h "Computer ${String(vm.id).padStart(4, '0')}";t "Nothing printed."]`;
  drawCard($('one'), shown);
  $('one-wire').textContent = vm.wire ? `${vm.wire.length} bytes from the program: ` : 'This placeholder was drawn by the page.';
  if (vm.wire) $('one-wire').append(el('code', '', vm.wire));
}
const pick = (id) => { if (Number.isInteger(id) && id >= 0 && id < 1000) { state.chosen = id; drawGrid(); inspect(); const i = document.querySelector('#receipt-fleet [name=computer]'); if (i) i.value = id; } };

async function doFleet(o = {}, challenges = []) {
  if (state.busy) return;
  state.busy = $('go-fleet').disabled = true;
  try {
    const lang = o.lang || document.querySelector('[name=lang]:checked').value, it = runFleetSteps({ vms: 1000, spinners: 10, seed: 7, ...o, lang });
    let s, instructions = 0;
    while (!(s = it.next()).done) {
      state.live = s.value.fleet; instructions = state.live.instructions;
      $('say-fleet').textContent = s.value.stage === 'quiet' ? 'Now without the bad neighbours, to compare…' : `Tick ${state.live.ticks} of ${TICKS}`;
      drawGrid(); inspect(); await frame();
    }
    state.live = s.value.live; state.fleet = s.value.receipt; state.persisted.fleet = null;
    for (const c of challenges) { await frame(); state.fleet = challenge(state.fleet, c, (f) => { state.live = f; }); if (c.kind === 'fault') state.chosen = c.computer; }
    const h = state.fleet.headResult;
    copies(state.fleet.blindedControls, $('copies-fleet'));
    $('say-fleet').textContent = `${h.correct} of ${h.healthy} healthy computers were right after ${(instructions / 1e6).toFixed(0)} million instructions.`;
    drawGrid(); inspect(); showReceipt('fleet');
  } finally { state.busy = $('go-fleet').disabled = false; }
}

// ---- wiring ----
function tab(lane, run = true) {
  state.lane = lane;
  for (const l of ['pr', 'fleet']) { $('t-' + l).setAttribute('aria-selected', String(l === lane)); $('t-' + l).tabIndex = l === lane ? 0 : -1; $('l-' + l).hidden = l !== lane; }
  if (run && !state[lane]) (lane === 'pr' ? doPr() : doFleet()); else redraw();
}
function redraw() { paint('pr'); if (state.live) { drawGrid(); inspect(); } paint('fleet'); }
for (const l of ['pr', 'fleet']) {
  $('t-' + l).onclick = () => tab(l);
  $('t-' + l).onkeydown = (e) => { if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { const o = l === 'pr' ? 'fleet' : 'pr'; tab(o); $('t-' + o).focus(); } };
}
$('go-pr').onclick = () => doPr(Math.floor(Math.random() * 99999));
$('go-fleet').onclick = () => doFleet();
document.querySelectorAll('[name=lang]').forEach((i) => { i.onchange = () => doFleet(); });
$('pick').oninput = (e) => pick(e.target.value === '' ? NaN : Number(e.target.value));
$('grid').onclick = (e) => pick(Math.floor(e.offsetY / grid.cell) * grid.cols + Math.floor(e.offsetX / grid.cell));
addEventListener('resize', redraw);

// A shared receipt: run the same settings and challenges again, then compare with the id in the link.
async function openShared(link) {
  document.querySelector('.tabs').hidden = $('cli').hidden = true;
  $('title').textContent = 'A receipt, run again.'; $('lead').textContent = 'Your browser is running this result again now.';
  try {
    const l = parseLink(link);
    tab(l.lane, false);
    if (l.lane === 'pr') await doPr(l.options.seed, l.challenges);
    else { const box = document.querySelector(`[name=lang][value=${l.options.lang}]`); box.checked = true; await doFleet(l.options, l.challenges); }
    const same = state[l.lane].id === l.id;
    $('lead').textContent = same ? 'Your browser just ran this again and got the same evidence. You don’t need an account to check it or challenge it.' : 'Your browser ran this again and got different evidence, so do not rely on the link. The receipt below is what it found.';
    $('lead').className = same ? 'lead' : 'lead bad';
  } catch (e) { $('title').textContent = 'This receipt can’t be opened.'; $('lead').textContent = e.message; $('l-pr').hidden = $('l-fleet').hidden = true; }
}
const byPath = /\/r\/([^/]+)$/.exec(location.pathname), byHash = /^#r\/(.+)$/.exec(location.hash);
addEventListener('hashchange', () => { if (/^#r\//.test(location.hash)) location.reload(); });
await (document.fonts?.load ? Promise.all([document.fonts.load('400 17px "Google Sans Flex"'), document.fonts.load('600 17px "Google Sans Flex"')]).catch(() => {}) : 0);
if (byPath) await openShared(byPath[1] + location.search);
else if (byHash) await openShared(byHash[1]);
else { tab('pr'); loadRecent(); }
document.documentElement.dataset.ready = '1';
}
