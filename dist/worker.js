import { engine } from './engine.js';
import images from './images.js';
import { page } from './page.js';
import drawSrc from './draw.js';
import css from './style.js';
import shell from './shell.js';
import specMd from './spec.js';
import { requireProveReceipt } from './cloudflare-gate.js';
import { sha256, importPrivateKey, importPublicKey, signReceipt, encodeReceiptHeader, decodeReceiptHeader } from './ed25519-verify.js';
import { loadSigner, signStoredReceipt } from './signing.js';

const { openLink, parseLink, parseCOSM } = engine(images);
const script = `(${page})((${engine})(${JSON.stringify(images)}));`.replace(/<\/script/gi, '<\\/script');
const html = shell.replace('/*CSS*/', () => css).replace('/*JS*/', () => script);

// The SHA-256 of the page that was tested. If these files differ from it, every request fails.
const BUILD = 'fe3307ee0840ead5c31d3a1f64c3d7b34c477f2e8d2f12ae9e5beec07eba35fb';
const hex = async (t) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)))].map((b) => b.toString(16).padStart(2, '0')).join('');
let running;

const CSP = "default-src 'none'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'";
const HSTS = 'max-age=31536000; includeSubDomains; preload';
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, HEAD, OPTIONS',
  'access-control-allow-headers': 'content-type, authorization, x-prove-publish-token, x-prove-receipt, x-prove-public-key',
};
const json = (body, status = 200, extraHeaders = {}) => new Response(JSON.stringify(body, null, 2), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', ...CORS, 'x-content-type-options': 'nosniff', 'strict-transport-security': HSTS, ...extraHeaders },
});
const htmlRes = (body, status = 200) => new Response(body, {
  status,
  headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': CSP, 'strict-transport-security': HSTS, 'x-build': BUILD, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' },
});
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeJson = (v) => JSON.stringify(v).replace(/</g, '\\u003c');
const randHex = (n = 4) => [...crypto.getRandomValues(new Uint8Array(Math.ceil(n / 2)))].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, n);

function validateReceipt(body) {
  if (!body || typeof body !== 'object') return 'receipt body must be a JSON object';
  if (body.schema !== 'prove.receipt.v1') return 'schema must be prove.receipt.v1';
  if (!['pr', 'fleet'].includes(body.lane)) return 'lane must be pr or fleet';
  if (!['PASS', 'FAIL', 'CHALLENGED'].includes(body.status)) return 'status must be PASS, FAIL, or CHALLENGED';
  if (!body.target || typeof body.target !== 'object') return 'target is required';
  if (!body.baseResult || !body.headResult) return 'baseResult and headResult are required';
  if (!Array.isArray(body.blindedControls)) return 'blindedControls must be an array';
  if (!Array.isArray(body.limitations) || body.limitations.length === 0) return 'limitations must list what was not tested';
  if (typeof body.cosm2Wire !== 'string' || !body.cosm2Wire.length || body.cosm2Wire.length > 220) return 'cosm2Wire must be a string <= 220 bytes';
  try {
    const parsed = parseCOSM(body.cosm2Wire);
    if (!parsed || !parsed.root) return 'cosm2Wire failed to parse';
  } catch (e) {
    return 'invalid cosm2Wire: ' + e.message;
  }
  const caught = body.blindedControls.filter((c) => c && c.caught === true).length;
  if (body.status === 'PASS' && (body.blindedControls.length === 0 || caught !== body.blindedControls.length)) {
    return `PASS requires all blindedControls to be caught (${caught}/${body.blindedControls.length})`;
  }
  return null;
}

function updateWireChallenged(wire, challengeCount) {
  const next = wire
    .replace(/\bm Status (PASS|FAIL|CHALLENGED)\b/, 'm Status CHALLENGED')
    .replace(/\bm Challenges \d+\b/, `m Challenges ${challengeCount}`);
  if (next.length <= 220) {
    try { parseCOSM(next); return next; } catch {}
  }
  return wire;
}

function renderReceiptPage(row, payload, challenges) {
  const status = row.status;
  const statusCls = status === 'PASS' ? 'good' : 'bad';
  const targetName = typeof payload.target === 'object' ? (payload.target.name || row.target) : row.target;
  const controls = Array.isArray(payload.blindedControls) ? payload.blindedControls : [];
  const caught = controls.filter((c) => c && c.caught).length;
  const tested = Array.isArray(payload.tested) ? payload.tested : [];
  const limitations = Array.isArray(payload.limitations) ? payload.limitations : [];
  const fl = payload.firstlight || {};
  const facts = [
    ['Receipt', row.id],
    ['Lane', row.lane],
    ['Target', targetName],
    ['Published', row.created_at],
    [row.lane === 'pr' ? 'Before' : 'Quiet', payload.baseResult?.verdict || '—'],
    [row.lane === 'pr' ? 'After' : 'Hostile', payload.headResult?.verdict || '—'],
    ['Broken copies', `${caught}/${controls.length} caught`],
    ['Firstlight', fl.claimId ? `${fl.status} ${fl.claimId}. Covers ${fl.scope || 'the engine'}.` : 'Not attested'],
    ['Engine', payload.engine?.sha256 ? payload.engine.sha256.slice(0, 16) : '—'],
  ];
  facts.push(['Signature', payload.signature ? `${payload.signature.alg} ${payload.signature.keyId}. Recorded by prove, not run again.` : 'Unsigned']);
  if (payload.digest) facts.push(['Digest', payload.digest.slice(0, 16)]);
  if (row.lane === 'fleet' && payload.target?.imageBytes) {
    facts.push(['Program', `${Number(payload.target.imageBytes).toLocaleString('en-US')} bytes of ${payload.target.isa || 'rv32i'}`]);
  }

  const controlsHtml = controls.map((c) => `<li><span>${esc(c.defect || c.id)}</span><span class="${c.caught ? 'good' : 'bad'}">${c.caught ? 'caught' : 'got past'}</span></li>`).join('');
  const testedHtml = tested.map((t) => `<li>${esc(t)}</li>`).join('');
  const limitsHtml = limitations.map((t) => `<li>${esc(t)}</li>`).join('');
  const factsHtml = facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
  const challengesHtml = challenges.map((c) =>
    `<li><div class="chg-head"><span class="bad">CHALLENGED</span> <strong>${esc(c.author)}</strong> <span class="mut">${esc(c.created_at)}</span></div><p class="chg-sum">${esc(c.summary)}</p><pre class="chg-repro">${esc(c.repro)}</pre></li>`
  ).join('');

  const pageScript = `
${parseCOSM.toString()}
${drawSrc}
const RECEIPT_ID = ${safeJson(row.id)};
let WIRE = ${safeJson(row.cosm2_wire)};
const $ = (id) => document.getElementById(id);
const paintCard = () => {
  const canvas = $('r-card');
  if (!canvas) return;
  const hits = drawCard(canvas, WIRE);
  canvas.onclick = (e) => {
    if (hits.some((h) => h.id === 'challenge' && e.offsetX >= h.x && e.offsetX <= h.x + h.w && e.offsetY >= h.y && e.offsetY <= h.y + h.h)) {
      openChallenge(true);
    }
  };
};
function openChallenge(on) {
  const form = $('chg-form');
  form.hidden = !on;
  $('chg-open').setAttribute('aria-expanded', String(on));
  if (on) { $('chg-author').focus({ preventScroll: true }); form.scrollIntoView({ block: 'center' }); }
}
$('chg-open').onclick = () => openChallenge($('chg-form').hidden);
$('copy-cli').onclick = async () => {
  const cmd = 'node prove.mjs verify ' + location.href;
  try { await navigator.clipboard.writeText(cmd); $('r-said').textContent = 'Copied: ' + cmd; }
  catch { $('r-said').textContent = cmd; }
};
$('chg-submit').onclick = async () => {
  const author = $('chg-author').value.trim();
  const summary = $('chg-summary').value.trim();
  const repro = $('chg-repro').value.trim();
  const out = $('chg-out');
  if (!author || !summary || !repro) { out.textContent = 'Please fill in author, summary, and repro.'; return; }
  $('chg-submit').disabled = true;
  out.textContent = 'Recording challenge in D1…';
  try {
    const res = await fetch('/api/receipts/' + encodeURIComponent(RECEIPT_ID) + '/challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ author, summary, repro }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Challenge failed');
    $('r-verdict').textContent = 'CHALLENGED';
    $('r-verdict').className = 'verdict bad';
    const list = $('chg-list');
    const li = document.createElement('li');
    const head = document.createElement('div'); head.className = 'chg-head';
    const b = document.createElement('span'); b.className = 'bad'; b.textContent = 'CHALLENGED';
    const st = document.createElement('strong'); st.textContent = ' ' + author + ' ';
    const tm = document.createElement('span'); tm.className = 'mut'; tm.textContent = new Date().toISOString();
    head.append(b, st, tm);
    const p = document.createElement('p'); p.className = 'chg-sum'; p.textContent = summary;
    const pre = document.createElement('pre'); pre.className = 'chg-repro'; pre.textContent = repro;
    li.append(head, p, pre);
    list.prepend(li);
    $('chg-box').hidden = false;
    const count = list.children.length;
    WIRE = WIRE.replace(/\\bm Status (PASS|FAIL|CHALLENGED)\\b/, 'm Status CHALLENGED').replace(/\\bm Challenges \\d+\\b/, 'm Challenges ' + count);
    $('r-wire').textContent = WIRE;
    $('r-bytes').textContent = 'The whole card is ' + WIRE.length + ' bytes of COSM/2:';
    paintCard();
    $('chg-summary').value = '';
    $('chg-repro').value = '';
    out.textContent = 'Challenge recorded (' + data.challengeId + '). Receipt status is now CHALLENGED.';
  } catch (e) {
    out.textContent = e.message;
  } finally {
    $('chg-submit').disabled = false;
  }
};
addEventListener('resize', paintCard);
await (document.fonts?.load ? Promise.all([document.fonts.load('400 17px "Google Sans Flex"'), document.fonts.load('600 17px "Google Sans Flex"')]).catch(() => {}) : 0);
paintCard();
document.documentElement.dataset.ready = '1';
`.replace(/<\/script/gi, '<\\/script');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(row.id)} · prove receipt (${esc(status)})</title>
<meta name="description" content="Permanent verifiable receipt ${esc(row.id)} on prove.customer0.dev">
<meta name="theme-color" content="#141312">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cpath d='M12 34 27 49 54 17' fill='none' stroke='%23f38020' stroke-width='10'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Google+Sans+Code&amp;family=Google+Sans+Flex:wght@400;600&amp;display=swap">
<style>${css}
.chg-head{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:baseline}
.mut{color:var(--mut);font-size:15px}
.chg-sum{margin-top:8px}
.chg-repro{margin-top:10px;padding:14px 16px;border:1px solid var(--line);background:var(--bg);font:400 14px/1.6 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere}
.field textarea{display:block;width:100%;min-height:92px;margin-top:8px;padding:12px 14px;border:1px solid var(--line);background:var(--bg);color:var(--fg);font:400 15px/1.5 var(--mono);resize:vertical}
.field textarea:hover{border-color:var(--mut)}
</style>
</head>
<body>
<div class="page">
<header class="top"><a class="name" href="/"><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M12 34 27 49 54 17" fill="none" stroke="#f38020" stroke-width="10"/></svg>prove</a><span class="mut">Permanent D1 receipt · zero login</span></header>
<main>
<section class="receipt" style="margin-top:48px">
<h3>Receipt</h3>
<p class="verdict ${statusCls}" id="r-verdict" role="status">${esc(status)}</p>
<p class="claim">${esc(payload.claim || '')}</p>
<div class="two">
  <div>
    <div class="card"><canvas id="r-card"></canvas></div>
    <p class="wire"><span id="r-bytes">The whole card is ${row.cosm2_wire.length} bytes of COSM/2:</span><code id="r-wire">${esc(row.cosm2_wire)}</code></p>
  </div>
  <dl class="facts">${factsHtml}</dl>
</div>
<div class="sub"><h3>Blinded controls</h3><ul class="list">${controlsHtml}</ul></div>
<div class="did"><h3>What was tested</h3><ul class="points">${testedHtml}</ul></div>
<div class="not"><h3>What was NOT tested</h3><ul class="points">${limitsHtml}</ul></div>
<div class="acts">
  <button type="button" class="go" id="chg-open" aria-expanded="false">Challenge this result</button>
  <a class="link" href="/api/receipts/${encodeURIComponent(row.id)}" download="${esc(row.id)}.json">Download receipt.json</a>
  <button type="button" class="link" id="copy-cli">Copy CLI verify</button>
</div>
<p class="said" id="r-said" role="status"></p>
<form class="form" id="chg-form" hidden>
  <h3>Submit a challenge</h3>
  <p class="hint">Anyone can challenge a published receipt. Submitting records your counterexample in D1 and flips this receipt to CHALLENGED.</p>
  <div class="fields">
    <label class="field">Author<input id="chg-author" name="author" placeholder="your-handle" autocomplete="off"></label>
    <label class="field">Summary<input id="chg-summary" name="summary" placeholder="Short description of what broke" autocomplete="off"></label>
    <label class="field wide">Repro command or counterexample<textarea id="chg-repro" name="repro" placeholder="Exact command, input, or patch that breaks the claim"></textarea></label>
  </div>
  <div class="run"><button type="button" class="go" id="chg-submit">Record challenge</button><p class="said" id="chg-out" role="status"></p></div>
</form>
<div class="sub" id="chg-box"${challenges.length ? '' : ' hidden'}>
  <h3>Challenges</h3>
  <ul class="tried" id="chg-list">${challengesHtml}</ul>
</div>
</section>
</main>
<footer><p>Part of the COSM family</p><nav class="ring" aria-label="COSM ecosystem"><a href="https://cosm.customer0.dev">cosm</a><a href="https://cosm-ui.customer0.dev">cosm-ui</a><a href="https://cosmic.customer0.dev">cosmic</a><a href="https://cosmic.customer0.dev/browser">cosmic browser</a><a href="https://cloudterm.customer0.dev">cloudterm</a><a href="https://spore.customer0.dev">spore</a><a href="https://coey.dev/cosm">the story</a></nav></footer>
</div>
<script type="module">${pageScript}</script>
</body>
</html>`;
}


const mdRes = (body, status = 200) => new Response(body, {
  status,
  headers: { 'content-type': 'text/markdown; charset=utf-8', 'content-security-policy': CSP, 'strict-transport-security': HSTS, 'x-build': BUILD, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', ...CORS },
});

function renderSpecPage(md) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>prove.receipt.v1 · Open Receipt Specification</title>
<meta name="description" content="prove.receipt.v1 open receipt specification — Ed25519 + SHA-256 + blinded controls + COSM/2 <= 220B">
<meta name="theme-color" content="#141312">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cpath d='M12 34 27 49 54 17' fill='none' stroke='%23f38020' stroke-width='10'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Google+Sans+Code&amp;family=Google+Sans+Flex:wght@400;600&amp;display=swap">
<style>${css}
.spec-wrap{margin-top:40px}
.spec-bar{display:flex;flex-wrap:wrap;gap:12px 18px;align-items:center;justify-content:space-between;margin-bottom:20px}
.spec-pre{padding:22px 24px;border:1px solid var(--line);background:var(--bg);font:400 14px/1.65 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;color:var(--fg)}
</style>
</head>
<body>
<div class="page">
<header class="top"><a class="name" href="/"><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M12 34 27 49 54 17" fill="none" stroke="#f38020" stroke-width="10"/></svg>prove</a><span class="mut">prove.receipt.v1 · Open Specification</span></header>
<main class="spec-wrap">
<div class="spec-bar">
  <h1 style="margin:0;font-size:28px">prove.receipt.v1 Specification</h1>
  <div class="acts" style="margin:0"><a class="link" href="/spec.md" download="SPEC.md">Raw SPEC.md</a><a class="link" href="/">Back to prove</a></div>
</div>
<pre class="spec-pre">${esc(md)}</pre>
</main>
<footer><p>Part of the COSM family</p><nav class="ring" aria-label="COSM ecosystem"><a href="https://cosm.customer0.dev">cosm</a><a href="https://cosm-ui.customer0.dev">cosm-ui</a><a href="https://cosmic.customer0.dev">cosmic</a><a href="https://cosmic.customer0.dev/browser">cosmic browser</a><a href="https://cloudterm.customer0.dev">cloudterm</a><a href="https://spore.customer0.dev">spore</a><a href="https://coey.dev/cosm">the story</a></nav></footer>
</div>
</body>
</html>`;
}

function renderNotFound(id) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Receipt not found · prove</title>
<meta name="theme-color" content="#141312">
<style>${css}</style>
</head>
<body>
<div class="page">
<header class="top"><a class="name" href="/"><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M12 34 27 49 54 17" fill="none" stroke="#f38020" stroke-width="10"/></svg>prove</a></header>
<main>
<h1>Receipt not found.</h1>
<p class="lead">No persisted or replayable receipt exists for <code>${esc(id)}</code>.</p>
<div class="acts"><a class="go" href="/" style="display:inline-flex;align-items:center;text-decoration:none">Back to prove</a></div>
</main>
</div>
</body>
</html>`;
}


// ---- "No Receipt, No Key" Live Admission Gate (/api/admit) ----
const DEMO_SEED_LABEL = 'prove.customer0.dev/demo-only-public-test-keypair-v1';
const DEMO_WARNING = 'demo-only public test keypair — not for production secrets';
const DEMO_KEY_ID = 'ed25519_1df1fca531c9edd1';
const DEMO_PUBLIC_KEY_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  'MCowBQYDK2VwAyEA5qcRgzaX0j+dvdMepxixlZ0rOY7y0ImikuwGUNrTqZE=',
  '-----END PUBLIC KEY-----',
].join('\n');

let demoPrivKeyPromise = null;
let demoPubKeyPromise = null;
const getDemoPrivateKey = () => (demoPrivKeyPromise ??= sha256(DEMO_SEED_LABEL).then((seed) => importPrivateKey(seed)));
const getDemoPublicKey = () => (demoPubKeyPromise ??= importPublicKey(DEMO_PUBLIC_KEY_PEM));

// The production key pair, or null when PROVE_SIGNING_KEY is not set. A bad key throws; it never falls back to the demo key.
let signerCache = null;
function getSigner(env) {
  const secret = env?.PROVE_SIGNING_KEY;
  if (secret === undefined) return null;
  if (signerCache?.secret !== secret) signerCache = { secret, promise: loadSigner(String(secret)) };
  return signerCache.promise;
}

// Compares SHA-256 digests without an early exit, so timing reveals neither the token's length nor its matching prefix.
async function sameSecret(a, b) {
  const [x, y] = await Promise.all([a, b].map(async (t) => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)))));
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// Who may publish: returns the refusal, or null to go ahead. Signing without a publish token configured is refused.
// Only demo mode (no signing key, no publish token) is open, and it stores receipts unsigned.
async function refusePublish(request, env) {
  const expected = String(env?.PROVE_PUBLISH_TOKEN ?? '').trim();
  if (!expected) {
    return env?.PROVE_SIGNING_KEY === undefined ? null : json({ ok: false, error: 'publish token not configured' }, 503);
  }
  const bearer = /^Bearer +(\S+)$/i.exec((request.headers.get('authorization') || '').trim());
  const given = bearer ? bearer[1] : (request.headers.get('x-prove-publish-token') || '').trim();
  if (given && await sameSecret(given, expected)) return null;
  return json({ ok: false, error: 'unauthorized: valid Bearer token required to publish receipts' }, 401, { 'www-authenticate': 'Bearer' });
}

async function getD1Challenges(env, rawReceipt, strict = false) {
  if (!env?.DB) {
    if (strict) throw new Error('challenge lookup unavailable');
    return [];
  }
  let decoded;
  try {
    decoded = typeof rawReceipt === 'string' ? decodeReceiptHeader(rawReceipt) : rawReceipt;
  } catch {
    return [];
  }
  const receiptId = typeof decoded?.id === 'string' ? decoded.id.trim() : '';
  if (!receiptId) return [];
  try {
    const row = await env.DB.prepare('SELECT id, status FROM receipts WHERE id = ?').bind(receiptId).first();
    if (row && row.status === 'CHALLENGED') {
      return [{ id: 'd1:' + row.id, status: 'open', reason: 'Receipt status is CHALLENGED in D1' }];
    }
  } catch {
    // The demo gate falls through to inline challenges. The production gate must not admit what it could not check.
    if (strict) throw new Error('challenge lookup failed');
  }
  return [];
}

async function extractLane(request) {
  try {
    const hdr = request.headers.get('x-prove-receipt');
    if (hdr && hdr.trim()) {
      const r = decodeReceiptHeader(hdr.trim());
      return r?.lane || r?.subject?.lane || r?.subject?.kind || 'pr';
    }
    const ct = request.headers.get('content-type') || '';
    if (ct.toLowerCase().includes('application/json')) {
      const body = await request.clone().json();
      const raw = body?.params?._meta?.proveReceipt ?? body?._meta?.proveReceipt;
      if (raw) {
        const r = typeof raw === 'string' ? decodeReceiptHeader(raw) : raw;
        return r?.lane || r?.subject?.lane || r?.subject?.kind || 'pr';
      }
    }
  } catch {}
  return 'pr';
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method;
    running ??= await hex(html);
    if (running !== BUILD) {
      return json({ error: 'not the tested build: ' + (await Promise.all([engine, page, css, shell].map((f) => hex(String(f))))).map((h) => h.slice(0, 8)).join(' ') }, 500);
    }

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }

    let signer = null;
    if (url.pathname === '/api/pubkey' || url.pathname === '/api/receipts' || url.pathname === '/api/admit') {
      try { signer = await getSigner(env); } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    if (url.pathname === '/api/pubkey') {
      if (method !== 'GET' && method !== 'HEAD') return json({ ok: false, error: 'only GET works here' }, 405);
      return json(signer
        ? { ok: true, mode: 'production', alg: 'Ed25519', kid: signer.kid, publicKeyPem: signer.publicKeyPem, publicKeyHex: signer.publicKeyHex, publicKeyJwk: signer.publicKeyJwk, attests: 'prove.customer0.dev recorded the receipt. It did not run the checks again.' }
        : { ok: true, mode: 'demo', alg: 'Ed25519', kid: DEMO_KEY_ID, publicKeyPem: DEMO_PUBLIC_KEY_PEM, warning: DEMO_WARNING });
    }

    // ---- "No Receipt, No Key" Live Admission Gate ----
    if (url.pathname === '/api/admit/demo-sign') {
      if (method !== 'POST') return json({ ok: false, error: 'only POST works here' }, 405);
      let body = {};
      const ct = request.headers.get('content-type') || '';
      if (ct.toLowerCase().includes('application/json')) {
        try { body = await request.json() || {}; } catch { return json({ ok: false, error: 'invalid JSON body' }, 400); }
      }
      const lane = body.lane === 'fleet' ? 'fleet' : 'pr';
      const receiptId = typeof body.id === 'string' && /^[A-Za-z0-9._-]{4,96}$/.test(body.id)
        ? body.id
        : `demo-${lane}-${randHex(8)}`;
      const now = Date.now();
      const issuedAt = new Date(now).toISOString();
      const expiresAt = new Date(now + 3600_000).toISOString();
      const cosmCard = `COSM/2|card|v:PASS|id:${receiptId}|lane:${lane}|ctrl:3/3|lim:1`.slice(0, 220);
      const payload = {
        id: receiptId,
        lane,
        issuedAt,
        expiresAt,
        issuer: 'prove.customer0.dev',
        subject: typeof body.subject === 'object' && body.subject ? body.subject : { kind: lane, ref: 'acoyfellow/prove@main' },
        verdict: 'PASS',
        controls: { blinded: true, planted: 3, caught: 3, ids: ['ctrl-01', 'ctrl-02', 'ctrl-03'] },
        limitations: Array.isArray(body.limitations) && body.limitations.length
          ? body.limitations
          : ['Demo-only receipt signed with public test keypair; not for production secrets.'],
        cosmCard,
      };
      const privKey = await getDemoPrivateKey();
      const signed = await signReceipt(payload, privKey, { keyId: DEMO_KEY_ID });
      const finalReceipt = body.challenged === true
        ? { ...signed, challenges: [{ id: 'chg-demo-' + randHex(6), status: 'open', reason: 'Demo counterexample filed', filedAt: issuedAt }] }
        : signed;
      const header = encodeReceiptHeader(finalReceipt);
      const tampered = { ...signed, id: signed.id.slice(0, -1) + (signed.id.endsWith('x') ? 'y' : 'x') };
      const tamperedHeader = encodeReceiptHeader(tampered);
      const origin = url.origin.includes('localhost') || url.origin.includes('127.0.0.1') ? url.origin : 'https://prove.customer0.dev';
      return json({
        ok: true,
        warning: DEMO_WARNING,
        keyId: DEMO_KEY_ID,
        publicKeyPem: DEMO_PUBLIC_KEY_PEM,
        receipt: finalReceipt,
        header,
        tamperedHeader,
        curl: `curl -sS -X POST ${origin}/api/admit -H "X-Prove-Receipt: ${header}"`,
      });
    }

    if (url.pathname === '/api/admit') {
      const origin = url.origin.includes('localhost') || url.origin.includes('127.0.0.1') ? url.origin : 'https://prove.customer0.dev';
      if (signer && (method === 'GET' || method === 'HEAD')) {
        const admit = `curl -sS -i -X POST ${origin}/api/admit -H "X-Prove-Receipt: $R"`;
        return json({
          ok: true,
          mode: 'production',
          endpoint: `${origin}/api/admit`,
          title: 'No Receipt, No Key — Live Ed25519 Admission Gate',
          kid: signer.kid,
          publicKeyPem: signer.publicKeyPem,
          note: 'Only receipts signed by this key in the last hour, with no challenge, are admitted. Demo-signed receipts and caller-supplied keys are refused. To gate on your own key, run middleware/cloudflare-gate.mjs in your Worker.',
          curl: {
            publicKey: `curl -sS ${origin}/api/pubkey`,
            missingReceipt: `curl -sS -i -X POST ${origin}/api/admit`,
            validReceipt: `R=$(curl -sS -X POST ${origin}/api/receipts -H "authorization: Bearer $PROVE_PUBLISH_TOKEN" -H "content-type: application/json" -d @receipt.json | jq -r .header) && ${admit}`,
            demoReceiptRefused: `R=$(curl -sS -X POST ${origin}/api/admit/demo-sign | jq -r .header) && ${admit}`,
          },
        });
      }
      if (method === 'GET' || method === 'HEAD') {
        return json({
          ok: true,
          mode: 'demo',
          endpoint: `${origin}/api/admit`,
          title: 'No Receipt, No Key — Live Ed25519 Admission Gate',
          warning: DEMO_WARNING,
          demoKeyId: DEMO_KEY_ID,
          demoPublicKeyPem: DEMO_PUBLIC_KEY_PEM,
          productionNote: 'Production callers pass their own Ed25519 public key via X-Prove-Public-Key header or JSON body { publicKeyPem }.',
          curl: {
            missingReceipt: `curl -sS -i -X POST ${origin}/api/admit`,
            demoSign: `curl -sS -X POST ${origin}/api/admit/demo-sign`,
            validReceipt: `R=$(curl -sS -X POST ${origin}/api/admit/demo-sign | jq -r .header) && curl -sS -i -X POST ${origin}/api/admit -H "X-Prove-Receipt: $R"`,
            tamperedReceipt: `R=$(curl -sS -X POST ${origin}/api/admit/demo-sign | jq -r .tamperedHeader) && curl -sS -i -X POST ${origin}/api/admit -H "X-Prove-Receipt: $R"`,
            challengedReceipt: `R=$(curl -sS -X POST ${origin}/api/admit/demo-sign -H "content-type: application/json" -d '{"challenged":true}' | jq -r .header) && curl -sS -i -X POST ${origin}/api/admit -H "X-Prove-Receipt: $R"`,
          },
        });
      }
      if (method !== 'POST') return json({ ok: false, error: 'only GET and POST work here' }, 405);

      let customKey = request.headers.get('x-prove-public-key')?.trim() || '';
      if (!customKey) {
        const ct = request.headers.get('content-type') || '';
        if (ct.toLowerCase().includes('application/json')) {
          try {
            const b = await request.clone().json();
            if (typeof b?.publicKeyPem === 'string' && b.publicKeyPem.trim()) {
              customKey = b.publicKeyPem.trim();
            }
          } catch {}
        }
      }
      if (customKey) customKey = customKey.replace(/\\n/g, '\n');

      if (signer && customKey) {
        return json(
          { ok: false, error: 'ADMISSION_DENIED', code: 'UNTRUSTED_KEY', reason: 'this gate only trusts the key at /api/pubkey', verifyMs: 0 },
          403,
          { 'x-prove-status': 'DENIED', 'x-prove-reason': 'UNTRUSTED_KEY' }
        );
      }

      const gateConfig = signer
        ? { publicKey: signer.publicKey, maxAgeSecs: 3600, rejectChallenged: true, getChallenges: (raw) => getD1Challenges(env, raw, true) }
        : customKey
        ? { publicKeyPem: customKey, maxAgeSecs: 3600, rejectChallenged: true, getChallenges: (raw) => getD1Challenges(env, raw) }
        : { publicKey: await getDemoPublicKey(), maxAgeSecs: 3600, rejectChallenged: true, getChallenges: (raw) => getD1Challenges(env, raw) };

      const gate = requireProveReceipt(gateConfig);
      let result;
      try { result = await gate.check(request); }
      catch { result = { ok: false, code: 'CHALLENGE_LOOKUP_FAILED', reason: 'could not check this receipt for challenges' }; }

      if (!result.ok) {
        if (result.code === 'MISSING_RECEIPT') {
          return json(
            { ok: false, error: 'ADMISSION_DENIED', code: 'ADMISSION_DENIED', reason: 'missing_receipt', verifyMs: result.verifyMs ?? 0 },
            403,
            { 'x-prove-status': 'DENIED', 'x-prove-reason': 'ADMISSION_DENIED' }
          );
        }
        return json(
          { ok: false, error: 'ADMISSION_DENIED', code: result.code, reason: result.reason, verifyMs: result.verifyMs ?? 0 },
          403,
          { 'x-prove-status': 'DENIED', 'x-prove-reason': result.code }
        );
      }

      const lane = await extractLane(request);
      return json(
        {
          ok: true,
          admitted: true,
          mode: signer ? 'production' : 'demo',
          verifyMs: result.verifyMs,
          receiptId: result.receiptId,
          lane,
          controls: result.controls,
          message: 'Key granted — receipt verified.',
        },
        200,
        { 'x-prove-status': 'PASS', 'x-prove-receipt-id': result.receiptId }
      );
    }

    // ---- D1 Persisted Receipts API ----
    if (url.pathname === '/api/receipts') {
      if (method === 'POST') {
        const refusal = await refusePublish(request, env);
        if (refusal) return refusal;
      }
      if (!env?.DB) return json({ error: 'D1 database binding DB is not configured' }, 500);
      if (method === 'GET') {
        const { results } = await env.DB.prepare(
          'SELECT id, lane, status, target, created_at FROM receipts ORDER BY created_at DESC LIMIT 20'
        ).all();
        return json({ ok: true, receipts: results || [] });
      }
      if (method === 'POST') {
        let body;
        try { body = await request.json(); } catch { return json({ error: 'invalid JSON body' }, 400); }
        const err = validateReceipt(body);
        if (err) return json({ error: err }, 400);

        let id = typeof body.id === 'string' && /^[A-Za-z0-9._-]{4,96}$/.test(body.id)
          ? body.id
          : `${body.lane}-${randHex(8)}`;

        const existing = await env.DB.prepare('SELECT id FROM receipts WHERE id = ?').bind(id).first();
        if (existing) {
          const suffix = /-([0-9a-f]{10})$/.exec(id);
          id = suffix
            ? `${id.slice(0, -11)}-${randHex(4)}-${suffix[1]}`
            : `${id}-${randHex(6)}`;
        }

        const target = typeof body.target === 'string' ? body.target : String(body.target.name || body.lane);
        const createdAt = new Date().toISOString();
        const payload = signer ? await signStoredReceipt(body, { id, target, createdAt, signer }) : { ...body, id };

        await env.DB.prepare(
          'INSERT INTO receipts (id, lane, status, target, cosm2_wire, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        ).bind(id, body.lane, body.status, target, body.cosm2Wire, JSON.stringify(payload), createdAt).run();

        const origin = url.origin.includes('localhost') || url.origin.includes('127.0.0.1') ? url.origin : 'https://prove.customer0.dev';
        const created = { ok: true, id, url: `${origin}/r/${id}` };
        if (!signer) return json(created, 201);
        const { alg, kid, sig } = payload.signature;
        return json({ ...created, alg, kid, sig, receipt: payload, header: encodeReceiptHeader(payload) }, 201);
      }
      return json({ error: 'method not allowed' }, 405);
    }

    const chgMatch = /^\/api\/receipts\/([^/]+)\/challenge$/.exec(url.pathname);
    if (chgMatch) {
      if (!env?.DB) return json({ error: 'D1 database binding DB is not configured' }, 500);
      if (method !== 'POST') return json({ error: 'only POST works here' }, 405);
      const receiptId = decodeURIComponent(chgMatch[1]);
      let body;
      try { body = await request.json(); } catch { return json({ error: 'invalid JSON body' }, 400); }
      const author = typeof body?.author === 'string' ? body.author.trim() : '';
      const summary = typeof body?.summary === 'string' ? body.summary.trim() : '';
      const repro = typeof body?.repro === 'string' ? body.repro.trim() : '';
      if (!author || author.length > 120) return json({ error: 'author is required (1-120 chars)' }, 400);
      if (!summary || summary.length > 1000) return json({ error: 'summary is required (1-1000 chars)' }, 400);
      if (!repro || repro.length > 4000) return json({ error: 'repro is required (1-4000 chars)' }, 400);

      const row = await env.DB.prepare('SELECT id, cosm2_wire FROM receipts WHERE id = ?').bind(receiptId).first();
      if (!row) return json({ error: 'receipt not found' }, 404);

      const challengeId = 'chg-' + randHex(12);
      const createdAt = new Date().toISOString();
      await env.DB.prepare(
        'INSERT INTO challenges (id, receipt_id, author, summary, repro, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      ).bind(challengeId, receiptId, author, summary, repro, createdAt).run();

      const countRow = await env.DB.prepare('SELECT COUNT(*) AS n FROM challenges WHERE receipt_id = ?').bind(receiptId).first();
      const nextWire = updateWireChallenged(row.cosm2_wire, Number(countRow?.n || 1));

      await env.DB.prepare(
        'UPDATE receipts SET status = ?, cosm2_wire = ? WHERE id = ?'
      ).bind('CHALLENGED', nextWire, receiptId).run();

      return json({ ok: true, challengeId, status: 'CHALLENGED' }, 201);
    }

    const oneMatch = /^\/api\/receipts\/([^/]+)$/.exec(url.pathname);
    if (oneMatch) {
      if (!env?.DB) return json({ error: 'D1 database binding DB is not configured' }, 500);
      if (method !== 'GET' && method !== 'HEAD') return json({ error: 'only GET works here' }, 405);
      const receiptId = decodeURIComponent(oneMatch[1]).replace(/\.json$/, '');
      const row = await env.DB.prepare(
        'SELECT id, lane, status, target, cosm2_wire, payload_json, created_at FROM receipts WHERE id = ?'
      ).bind(receiptId).first();
      if (!row) return json({ error: 'receipt not found' }, 404);
      const { results: challenges } = await env.DB.prepare(
        'SELECT id, receipt_id, author, summary, repro, created_at FROM challenges WHERE receipt_id = ? ORDER BY created_at DESC'
      ).bind(receiptId).all();
      const payload = JSON.parse(row.payload_json);
      return json({
        ...payload,
        id: row.id,
        status: row.status,
        cosm2Wire: row.cosm2_wire,
        created_at: row.created_at,
        challenges: challenges && challenges.length ? challenges : (payload.challenges || []),
        persisted: true,
      });
    }

    // ---- Legacy stateless replay API ----
    const legacyApi = /^\/api\/receipt\/([^/]+)$/.exec(url.pathname);
    if (legacyApi) {
      if (method !== 'GET' && method !== 'HEAD') return json({ error: 'only GET works here' }, 405);
      try { return json(openLink(legacyApi[1].replace(/\.json$/, '') + url.search)); }
      catch (e) { return json({ error: e.message }, 400); }
    }

    if (method !== 'GET' && method !== 'HEAD') return json({ error: 'only GET works here' }, 405);

    // ---- Open Receipt Specification (GET /spec and GET /spec.md) ----
    if (url.pathname === '/spec.md') {
      return mdRes(specMd);
    }
    if (url.pathname === '/spec' || url.pathname === '/spec/') {
      const accept = request.headers.get('accept') || '';
      if (url.searchParams.get('format') === 'md' || (accept.includes('text/markdown') && !accept.includes('text/html'))) {
        return mdRes(specMd);
      }
      return htmlRes(renderSpecPage(specMd));
    }

    // ---- Permanent /r/:id page (D1 first, fallback to stateless replay) ----
    const rMatch = /^\/r\/([^/]+)$/.exec(url.pathname);
    if (rMatch) {
      const id = decodeURIComponent(rMatch[1]);
      if (env?.DB) {
        const row = await env.DB.prepare(
          'SELECT id, lane, status, target, cosm2_wire, payload_json, created_at FROM receipts WHERE id = ?'
        ).bind(id).first();
        if (row) {
          const { results: challenges } = await env.DB.prepare(
            'SELECT id, receipt_id, author, summary, repro, created_at FROM challenges WHERE receipt_id = ? ORDER BY created_at DESC'
          ).bind(id).all();
          const payload = JSON.parse(row.payload_json);
          return htmlRes(renderReceiptPage(row, payload, challenges || []));
        }
      }
      try {
        parseLink(id + url.search);
        return htmlRes(html);
      } catch {
        return htmlRes(renderNotFound(id), 404);
      }
    }

    return htmlRes(html);
  },
};
