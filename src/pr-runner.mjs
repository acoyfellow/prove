#!/usr/bin/env node
// pr-runner.mjs — External Git PR runner with auto-mutated blinded broken controls.
// Zero external dependencies, pure Node ESM. Emits prove.receipt.v1 JSON + <=220B COSM/2 card.

import { readFileSync, writeFileSync, mkdtempSync, cpSync, rmSync, existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve, basename, extname } from 'node:path';

export const SCHEMA = 'prove.receipt.v1';
export const DEFAULT_ENDPOINT = 'https://prove.customer0.dev';

// Pinned attestation values matching acoyfellow/prove src/attestation.js
export const ENGINE_SHA256 = 'f7a93459b66ecc3f41aa783e7900b38a6ae1e72a1b75093baa81e63b6016cb72';
export const PARSER_SHA256 = '354c46bc1ded08e8b1fdc6b1bf8a4fac2f566188a3bbc27468963e5e0a83ac15';
export const FIRSTLIGHT = {
  claimId: 'c715b0c798a38f4034422385',
  status: 'VERIFIED',
  ledger: 'prove-mvp',
  scope: 'the engine that made this receipt, not this one result',
};

// Exact pinned 2,471-byte COSM/2 parser from acoyfellow/prove
export function parseCOSM(s){let ln=1;const F=m=>{throw SyntaxError('L'+ln+':'+m)};typeof s!='string'&&F('ty');const K='col row win h t m tgl btn'.split(' '),VK='primary danger secondary ghost'.split(' '),C=new Set(K.slice(0,3)),q=[];let i=0,n=s.length,rt=0;const sk=()=>q[q.length-1],ws=c=>c==' '||c=='\t',nl=c=>c=='\r'||c=='\n',skw=()=>{while(ws(s[i]))i++},sknl=()=>{i+=s[i]+s[i+1]=='\r\n'?2:1;ln++},u=a=>a[1]?'':a[0];while(i<n){const ib=q.length&&sk()[2];let ind=0,t0='';if((!i||s[i-1]=='\n')&&!ib)while(ws(s[i])){t0=t0||s[i];s[i]!=t0&&F('tb');ind++;i++;}else skw();if(i>=n)break;if(nl(s[i])){sknl();continue;}if(s[i]==']'){!ib&&F(']');i++;q.pop();skw();s[i]==';'&&i++;continue;}if(s[i]==';'){!ib&&F(';');i++;continue;}const tk=[];let op=0;while(i<n){const c=s[i];if(nl(c)||c==';'||c==']')break;if(ws(c)){i++;continue;}if(c=='['){op=1;i++;break;}if(c=='"'){i++;let v='';while(i<n&&s[i]!='"'){nl(s[i])&&F('s');if(s[i]=='\\'){i++;const e=s[i];v+=e=='n'?'\n':e=='t'?'\t':e=='"'||e=='\\'?e:F('e');}else v+=s[i];i++;}s[i]!='"'&&F('s');i++;tk.push([v,1]);}else{let v='';while(s[i]&&!' \t\r\n[];"'.includes(s[i]))v+=s[i++];tk.push([v,0]);}}op&&skw();!tk.length&&F('em');tk[0][1]&&F('op');const k=tk[0][0],ty=K.find((v,j)=>v==k||'crwhtmgb'[j]==k);!ty&&F(k);const ic=C.has(ty);op&&!ic&&F('l[');let p=1;const nd={type:ty};if(ic)nd.children=[];if(p<tk.length&&u(tk[p])[0]=='#'){!/^#[A-Za-z_][A-Za-z0-9_-]*$/.test(tk[p][0])&&F('id');nd.id=tk[p++][0].slice(1);}const r=tk.slice(p);if(ty=='col'||ty=='row')r.length&&F('ar');else if(ty=='win'){if(r.length<1||r.length>2)F('wn');nd.title=r[0][0];if(r[1]){!/^\d+x\d+$/.test(u(r[1]))&&F('sz');nd.size=r[1][0];}}else if(ty=='h'||ty=='t'){r.length-1&&F('ar');nd.text=r[0][0];}else if(ty=='m'){r.length-2&&F('ar');nd.label=r[0][0];nd.value=r[1][0];}else if(ty=='tgl'){(!nd.id||r.length-2)&&F('tg');nd.label=r[0][0];const st=u(r[1]);if(st=='on'||st=='1')nd.on=true;else if(st=='off'||st=='0')nd.on=false;else F('st');}else{(!nd.id||r.length<1||r.length>2)&&F('bt');nd.label=r[0][0];if(r[1]){const x=u(r[1]),vr=VK.find(v=>v==x||v[0]==x);!vr&&F('vr');nd.variant=vr;}}if(!ib){while(q.length&&!sk()[2]&&ind<=sk()[1])q.pop();q.length&&!sk()[2]&&ind>sk()[1]&&!C.has(sk()[0].type)&&F('lf');}if(!q.length){rt&&F('rt');rt=nd;}else{const pr=sk()[0];!C.has(pr.type)&&F('lf');pr.children.push(nd);}(!ib||op)&&q.push([nd,ind,op]);if(s[i]==';'){!ib&&!op&&F(';');i++;}else nl(s[i])&&sknl();}for(const f of q)f[2]&&F('[');!rt&&F('em');return{v:1,root:rt};}

export const sha256 = (input) => {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (!sha256.k) {
    const k = [], h = [];
    for (let n = 2; k.length < 64; n++) {
      let prime = true;
      for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
      if (!prime) continue;
      if (h.length < 8) h.push((Math.sqrt(n) % 1) * 4294967296 | 0);
      k.push((Math.cbrt(n) % 1) * 4294967296 | 0);
    }
    sha256.k = k; sha256.h = h;
  }
  const k = sha256.k, h = sha256.h.slice(), len = data.length;
  const buf = new Uint8Array(((len + 72) >> 6) << 6), dv = new DataView(buf.buffer), w = new Int32Array(64);
  buf.set(data); buf[len] = 128;
  dv.setUint32(buf.length - 8, Math.floor(len / 536870912)); dv.setUint32(buf.length - 4, len << 3);
  const r = (x, n) => (x >>> n) | (x << (32 - n));
  for (let at = 0; at < buf.length; at += 64) {
    for (let i = 0; i < 64; i++) {
      if (i < 16) { w[i] = dv.getInt32(at + i * 4); continue; }
      const a = w[i - 15], b = w[i - 2];
      w[i] = w[i - 16] + w[i - 7] + (r(a, 7) ^ r(a, 18) ^ (a >>> 3)) + (r(b, 17) ^ r(b, 19) ^ (b >>> 10));
    }
    let [a, b, c, d, e, f, g, z] = h;
    for (let i = 0; i < 64; i++) {
      const t = (z + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i]) | 0;
      const u = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      z = g; g = f; f = e; e = (d + t) | 0; d = c; c = b; b = a; a = (t + u) | 0;
    }
    [a, b, c, d, e, f, g, z].forEach((v, i) => { h[i] = (h[i] + v) | 0; });
  }
  return h.map((v) => (v >>> 0).toString(16).padStart(8, '0')).join('');
};

export const canonical = (v) => {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
};

export const shuffled = (list, seed) => {
  const out = list.slice();
  let x = (seed + 1) * 2654435761 >>> 0 || 1;
  for (let i = out.length - 1; i > 0; i--) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0;
    const j = x % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
};

const RECEIPT_KEYS = ['lane', 'seed', 'claim', 'target', 'baseResult', 'headResult', 'blindedControls', 'tested', 'limitations'];
export const digestOf = (r) => sha256(canonical({ schema: SCHEMA, ...Object.fromEntries(RECEIPT_KEYS.map((k) => [k, r[k]])) }));

export const statusOf = (r) => {
  const ran =
    r.headResult.verdict === 'PASS' &&
    r.baseResult.verdict === (r.lane === 'pr' ? 'FAIL' : 'PASS') &&
    r.blindedControls.length > 0 &&
    r.blindedControls.every((c) => c.caught === true);
  return !ran ? 'FAIL' : (r.challenges || []).some((c) => c.upheld) ? 'CHALLENGED' : 'PASS';
};

export function cardFor(r) {
  const caught = r.blindedControls.filter((c) => c.caught).length;
  const title = r.target.name.replace(/[^\x20-\x7e]|["\\]/g, '').slice(0, 34);
  const pair = `m Before ${r.baseResult.verdict};m After ${r.headResult.verdict}`;
  const wire = `c[r[h "${title}";m Status ${statusOf(r)}];r[${pair}];r[m Controls ${caught}/${r.blindedControls.length};m Challenges ${(r.challenges || []).length}];b #challenge "Challenge this result" s]`;
  parseCOSM(wire);
  if (wire.length > 220) throw new Error(`card is over 220 bytes (${wire.length})`);
  return wire;
}

export function makeReceipt(body, prefix) {
  const digest = digestOf(body);
  const { lane, target, baseResult, headResult, blindedControls, ...rest } = body;
  const r = {
    schema: SCHEMA,
    id: `${prefix}-${digest.slice(0, 10)}`,
    lane,
    status: '',
    target,
    baseResult,
    headResult,
    blindedControls,
    cosm2Wire: '',
    ...rest,
    digest,
    engine: { name: 'prove', sha256: ENGINE_SHA256 },
    firstlight: { ...FIRSTLIGHT },
    challenges: [],
  };
  r.status = statusOf(r);
  r.cosm2Wire = cardFor(r);
  return r;
}

const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx']);
const isTestPath = (p) => /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(p) || /\.(test|spec)\.[cm]?[jt]sx?$/i.test(p);
const isCodePath = (p) => CODE_EXTS.has(extname(p).toLowerCase());

function runGit(args, cwd) {
  const p = spawnSync('git', args, { cwd, encoding: 'utf8', timeout: 180000 });
  if (p.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${(p.stderr || p.stdout || '').trim()}`);
  }
  return p.stdout;
}

// Parse `git diff -U0 base head` into per-file hunks with exact head 1-based line numbers.
function parseUnifiedZeroDiff(diffText) {
  const files = [];
  let cur = null;
  let headLine = 0;
  for (const raw of diffText.split('\n')) {
    if (raw.startsWith('diff --git ')) {
      cur = { file: '', added: [], removed: [] };
      files.push(cur);
    } else if (cur && raw.startsWith('+++ b/')) {
      cur.file = raw.slice(6).trim();
    } else if (cur && raw.startsWith('@@ ')) {
      const m = /\+(\d+)(?:,(\d+))?/.exec(raw);
      headLine = m ? Number(m[1]) : 0;
    } else if (cur && raw.startsWith('+') && !raw.startsWith('+++')) {
      cur.added.push({ line: headLine, text: raw.slice(1) });
      headLine++;
    } else if (cur && raw.startsWith('-') && !raw.startsWith('---')) {
      cur.removed.push({ line: headLine, text: raw.slice(1) });
    }
  }
  return files.filter((f) => f.file && f.file !== '/dev/null');
}

// Attempt semantic negation/weakening of a single added JS/TS line.
function mutateLineNegate(lineText) {
  // 1. if (<cond>) -> if (!(<cond>))
  const ifMatch = /^(\s*if\s*\()(.+)(\)\s*\{?\s*)$/.exec(lineText);
  if (ifMatch) {
    return { next: `${ifMatch[1]}!(${ifMatch[2]})${ifMatch[3]}`, note: 'negated if-condition' };
  }
  // 2. Regex quantifier / class weakening on changed line (e.g. [^]+ -> [^]*)
  if (lineText.includes('[^]+')) {
    return { next: lineText.replace('[^]+', '[^]?'), note: 'weakened regex [^]+ to [^]?' };
  }
  if (/\)\+/.test(lineText)) {
    return { next: lineText.replace(/\)\+/, ')?'), note: 'weakened regex )+ to )?' };
  }
  // 3. Equality / comparison operators
  const ops = [
    ['===', '!=='],
    ['!==', '==='],
    ['==', '!='],
    ['!=', '=='],
    ['<=', '>'],
    ['>=', '<'],
    ['&&', '||'],
    ['||', '&&'],
  ];
  for (const [a, b] of ops) {
    const idx = lineText.indexOf(a);
    if (idx !== -1) {
      return { next: lineText.slice(0, idx) + b + lineText.slice(idx + a.length), note: `flipped ${a} to ${b}` };
    }
  }
  // 4. Predicate method calls
  for (const fn of ['.test(', '.startsWith(', '.endsWith(', '.includes(']) {
    if (lineText.includes(fn)) {
      const m = new RegExp(`(!?)([A-Za-z0-9_$.\\/)\\]]+\\${fn})`).exec(lineText);
      if (m) {
        const rep = m[1] ? m[2] : '!' + m[2];
        return { next: lineText.replace(m[0], rep), note: `negated ${fn.slice(1, -1)}()` };
      }
    }
  }
  // 5. Boolean literals
  if (/\btrue\b/.test(lineText)) return { next: lineText.replace(/\btrue\b/, 'false'), note: 'flipped true to false' };
  if (/\bfalse\b/.test(lineText)) return { next: lineText.replace(/\bfalse\b/, 'true'), note: 'flipped false to true' };
  return null;
}

// Attempt early-return or line-drop mutation on a changed JS/TS line.
function mutateLineEarlyReturn(lineText) {
  const indent = /^(\s*)/.exec(lineText)?.[1] || '';
  const trimmed = lineText.trim();
  if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*') || trimmed === '{' || trimmed === '}') {
    return null;
  }
  // 1. If the added line is a return statement, return undefined instead
  if (/^return\b/.test(trimmed)) {
    const rep = /^return\s+undefined\b/.test(trimmed) ? 'return null;' : 'return undefined;';
    return { next: indent + rep, note: `replaced return with "${rep}"` };
  }
  // 2. If the added line is a chained call (like .replace(...) or .filter(...)), comment it out
  if (/^\.[A-Za-z_$]/.test(trimmed)) {
    return { next: `${indent}/* prove-control: dropped ${trimmed.slice(0, 48)} */`, note: 'dropped chained transform line' };
  }
  // 3. If the added line is a statement inside a block (if/const/let/var/expression), insert an early return before it
  if (/^(if|const|let|var|for|while|switch|throw)\b/.test(trimmed)) {
    return { next: `${indent}return undefined; /* prove-control: early return */\n${lineText}`, note: 'injected early return before fix' };
  }
  // 4. Fallback: comment out the added line
  return { next: `${indent}/* prove-control: removed line */`, note: 'removed added fix line' };
}

/**
 * Generates 3 real, distinct auto-mutated blinded broken controls against `headDir`:
 *   1. revert-hunk       — reverts the changed source file(s) from head back to base
 *   2. negate-condition  — negates a condition/operator/pattern on the changed lines of head
 *   3. return-early      — injects early return / drops changed logic line on head
 */
export function generateAutoControls(repoDir, baseDir, headDir, baseRef, headRef) {
  const diffText = runGit(['diff', '-U0', baseRef, headRef], repoDir);
  const parsed = parseUnifiedZeroDiff(diffText);
  const srcFiles = parsed.filter((f) => isCodePath(f.file) && !isTestPath(f.file));
  const candidates = srcFiles.length ? srcFiles : parsed.filter((f) => isCodePath(f.file));
  if (!candidates.length) {
    throw new Error(`no changed JS/TS source files found between ${baseRef} and ${headRef}`);
  }

  const headSnapshotHash = (files) =>
    sha256(files.map((f) => f + ':' + (existsSync(join(headDir, f)) ? readFileSync(join(headDir, f), 'utf8') : '')).join('\n---\n'));
  const targetFiles = candidates.map((c) => c.file);
  const seenHashes = new Set([headSnapshotHash(targetFiles)]);
  const controls = [];

  const registerControl = (strategy, file, line, defect, mutations) => {
    // mutations: Map<relPath, newContent>
    const hash = sha256(
      targetFiles.map((f) => f + ':' + (mutations.has(f) ? mutations.get(f) : (existsSync(join(headDir, f)) ? readFileSync(join(headDir, f), 'utf8') : ''))).join('\n---\n')
    );
    if (seenHashes.has(hash)) return false;
    seenHashes.add(hash);
    controls.push({ strategy, file, line, defect, mutations });
    return true;
  };

  // Control 1: revert-hunk — revert changed source file(s) back to base
  {
    const mutations = new Map();
    for (const c of candidates) {
      const bp = join(baseDir, c.file);
      if (existsSync(bp)) {
        mutations.set(c.file, readFileSync(bp, 'utf8'));
      }
    }
    const primary = candidates[0];
    registerControl(
      'revert-hunk',
      primary.file,
      primary.added[0]?.line || 1,
      `auto-mutated [revert-hunk]: reverted ${candidates.map((c) => c.file).join(', ')} to base`,
      mutations
    );
  }

  // Control 2: negate-condition — mutate condition/operator/pattern on added lines across changed source files
  {
    const mutations = new Map();
    let hitFile = '';
    let hitLine = 0;
    let hitNote = '';
    for (const c of candidates) {
      const hp = join(headDir, c.file);
      if (!existsSync(hp)) continue;
      const lines = readFileSync(hp, 'utf8').split('\n');
      let changed = false;
      for (const a of c.added) {
        const idx = a.line - 1;
        if (idx < 0 || idx >= lines.length) continue;
        const m = mutateLineNegate(lines[idx]);
        if (m) {
          lines[idx] = m.next;
          changed = true;
          if (!hitFile) {
            hitFile = c.file;
            hitLine = a.line;
            hitNote = m.note;
          }
          break;
        }
      }
      if (changed) mutations.set(c.file, lines.join('\n'));
    }
    // Fallback: scan +/- 6 lines around the first hunk if no added line had a direct condition/operator
    if (mutations.size === 0) {
      const c = candidates[0];
      const hp = join(headDir, c.file);
      const lines = readFileSync(hp, 'utf8').split('\n');
      const anchor = Math.max(0, (c.added[0]?.line || c.removed[0]?.line || 1) - 1);
      for (let d = 0; d <= 6 && mutations.size === 0; d++) {
        for (const idx of [anchor - d, anchor + d]) {
          if (idx < 0 || idx >= lines.length) continue;
          const m = mutateLineNegate(lines[idx]);
          if (m) {
            lines[idx] = m.next;
            mutations.set(c.file, lines.join('\n'));
            hitFile = c.file;
            hitLine = idx + 1;
            hitNote = m.note;
            break;
          }
        }
      }
    }
    if (mutations.size > 0) {
      registerControl(
        'negate-condition',
        hitFile,
        hitLine,
        `auto-mutated [negate-condition]: ${hitNote} at ${hitFile}:${hitLine}`,
        mutations
      );
    }
  }

  // Control 3: return-early — inject early return or drop added logic line on changed source files
  {
    const mutations = new Map();
    let hitFile = '';
    let hitLine = 0;
    let hitNote = '';
    for (const c of candidates) {
      const hp = join(headDir, c.file);
      if (!existsSync(hp)) continue;
      const lines = readFileSync(hp, 'utf8').split('\n');
      let changed = false;
      for (const a of c.added) {
        const idx = a.line - 1;
        if (idx < 0 || idx >= lines.length) continue;
        const m = mutateLineEarlyReturn(lines[idx]);
        if (m) {
          lines[idx] = m.next;
          changed = true;
          if (!hitFile) {
            hitFile = c.file;
            hitLine = a.line;
            hitNote = m.note;
          }
          break;
        }
      }
      if (changed) mutations.set(c.file, lines.join('\n'));
    }
    if (mutations.size > 0) {
      registerControl(
        'return-early',
        hitFile,
        hitLine,
        `auto-mutated [return-early]: ${hitNote} at ${hitFile}:${hitLine}`,
        mutations
      );
    }
  }

  if (controls.length < 3) {
    throw new Error(`could only generate ${controls.length}/3 distinct auto-mutated controls for ${baseRef}..${headRef}`);
  }
  return { controls: controls.slice(0, 3), changedSourceFiles: targetFiles };
}

function repoSlug(repo) {
  const clean = repo.replace(/\/+$/, '').replace(/\.git$/, '');
  const parts = clean.split(/[/:]/).filter(Boolean);
  const name = parts.length >= 2 ? `${parts[parts.length - 2]}/${parts[parts.length - 1]}` : parts[parts.length - 1] || 'repo';
  const slug = (parts[parts.length - 1] || 'repo').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 20);
  return { name, slug };
}

// The code under check must not see the publish token.
const checkEnv = () => { const { PROVE_PUBLISH_TOKEN: _token, ...env } = process.env; return env; };

export async function publishReceipt(r, endpoint = DEFAULT_ENDPOINT) {
  const base = String(endpoint || DEFAULT_ENDPOINT).replace(/\/+$/, '');
  const token = process.env.PROVE_PUBLISH_TOKEN?.trim();
  const res = await fetch(`${base}/api/receipts`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) },
    body: JSON.stringify(r),
  });
  let data;
  try { data = await res.json(); } catch { data = null; }
  if (!res.ok) throw new Error(`publish failed (${res.status}): ${data?.error || res.statusText}`);
  return data;
}

export async function runExternalPr({ repo, base, head, check, setup, seed = 7, claim, targetName, publish = false, endpoint = DEFAULT_ENDPOINT }) {
  if (!repo || !base || !head || !check) {
    throw new Error('pr-runner needs --repo, --base, --head, and --check');
  }
  const numSeed = Number(seed);
  if (!Number.isInteger(numSeed) || numSeed < 0 || numSeed > 99999) {
    throw new Error('seed must be an integer between 0 and 99999');
  }

  const root = mkdtempSync(join(tmpdir(), 'prove-ext-'));
  const isRemote = /^(https?:\/\/|ssh:\/\/|git@)/i.test(repo);
  const repoDir = isRemote ? join(root, 'repo') : resolve(repo);
  const baseDir = join(root, 'wt-base');
  const headDir = join(root, 'wt-head');
  const addedWorktrees = [];

  try {
    if (isRemote) {
      runGit(['clone', '--no-checkout', repo, repoDir], root);
    }
    // Ensure both commits exist locally
    for (const ref of [base, head]) {
      const checkRef = spawnSync('git', ['cat-file', '-e', `${ref}^{commit}`], { cwd: repoDir, encoding: 'utf8' });
      if (checkRef.status !== 0 && isRemote) {
        runGit(['fetch', 'origin', ref], repoDir);
      }
    }
    const baseSha = runGit(['rev-parse', base], repoDir).trim();
    const headSha = runGit(['rev-parse', head], repoDir).trim();
    const headSubject = runGit(['log', '-1', '--format=%s', headSha], repoDir).trim();

    runGit(['worktree', 'add', '--detach', baseDir, baseSha], repoDir);
    addedWorktrees.push(baseDir);
    runGit(['worktree', 'add', '--detach', headDir, headSha], repoDir);
    addedWorktrees.push(headDir);

    const { controls, changedSourceFiles } = generateAutoControls(repoDir, baseDir, headDir, baseSha, headSha);

    const copyToRoom = (from) => {
      const to = mkdtempSync(join(root, 'room-'));
      cpSync(from, to, { recursive: true, filter: (p) => basename(p) !== '.git' });
      return to;
    };

    const entries = shuffled(
      [
        { role: 'base', from: baseDir },
        { role: 'head', from: headDir },
        ...controls.map((c) => ({ role: 'control', from: headDir, ...c })),
      ],
      numSeed
    );

    const ran = entries.map((entry) => {
      const dir = copyToRoom(entry.from);
      if (entry.role === 'control' && entry.mutations) {
        for (const [rel, content] of entry.mutations.entries()) {
          writeFileSync(join(dir, rel), content, 'utf8');
        }
      }
      if (setup) {
        const sp = spawnSync(setup, { cwd: dir, shell: true, env: checkEnv(), encoding: 'utf8', timeout: 300000 });
        if (sp.status !== 0) {
          throw new Error(`setup failed in room: ${(sp.stderr || sp.stdout || '').trim().slice(-300)}`);
        }
      }
      const t0 = Date.now();
      const p = spawnSync(check, { cwd: dir, shell: true, env: checkEnv(), encoding: 'utf8', timeout: 300000 });
      const durationMs = Date.now() - t0;
      if (p.error) throw new Error(`check failed to execute: ${p.error.message}`);
      const combined = (p.stdout || '') + (p.stderr || '');
      const cleanTail = combined.replaceAll(dir, '<room>').trim().slice(-300);
      return {
        ...entry,
        code: p.status,
        durationMs,
        outputHash: sha256(combined.replaceAll(dir, '')).slice(0, 16),
        tail: cleanTail,
      };
    });

    const { name: repoName, slug } = repoSlug(repo);
    const shortBase = baseSha.slice(0, 7);
    const shortHead = headSha.slice(0, 7);
    const displayTarget = targetName || `${repoName} ${shortBase}..${shortHead}`;
    const baseRun = ran.find((x) => x.role === 'base');
    const headRun = ran.find((x) => x.role === 'head');
    const blindedControls = ran.flatMap((r, i) =>
      r.role === 'control'
        ? [
            {
              id: `copy-${i + 1}`,
              strategy: r.strategy,
              file: r.file,
              line: r.line,
              defect: r.defect,
              caught: r.code !== 0,
              exitCode: r.code,
            },
          ]
        : []
    );

    const body = {
      lane: 'pr',
      seed: numSeed,
      claim:
        claim ||
        `${repoName} (${shortBase}..${shortHead}): "${headSubject}". The check fails on base, passes on head, and catches all ${blindedControls.length} auto-mutated blinded broken controls.`,
      target: {
        name: displayTarget,
        kind: 'repo',
        repo: isRemote ? repo : repoName,
        base: baseSha,
        head: headSha,
        commitSubject: headSubject,
        changedFiles: changedSourceFiles,
        check,
      },
      baseResult: {
        label: `Before: ${shortBase}`,
        verdict: baseRun.code === 0 ? 'PASS' : 'FAIL',
        exitCode: baseRun.code,
        durationMs: baseRun.durationMs,
        outputTail: baseRun.tail,
      },
      headResult: {
        label: `After: ${shortHead}`,
        verdict: headRun.code === 0 ? 'PASS' : 'FAIL',
        exitCode: headRun.code,
        durationMs: headRun.durationMs,
        outputTail: headRun.tail,
      },
      blindedControls,
      tested: [
        `"${check}" executed in ${ran.length} isolated, unlabelled temp rooms (base, head, and 3 auto-mutated broken controls) in shuffled order (seed ${numSeed})`,
        `Auto-mutated broken controls applied directly to changed source files (${changedSourceFiles.join(', ')}) on head: revert-hunk, negate-condition, return-early`,
      ],
      limitations: [
        'Anything the check command does not assert (edge cases, performance, or unrelated modules outside the repro).',
        'Other runtimes, OSes, or production Cloudflare Workers isolates — executed once on one runner.',
        'Failure root cause — any non-zero exit code on base or a broken control counts as caught, including syntax/runtime crashes.',
        'Offline replay — prove verify validates the cryptographic digest, COSM/2 card, and invariants without re-cloning the external repo.',
      ],
    };

    let receipt = makeReceipt(body, `pr-${slug}-${numSeed}`);
    let published = null;
    if (publish) {
      published = await publishReceipt(receipt, endpoint);
      if (published.id && published.id !== receipt.id) {
        receipt = { ...receipt, id: published.id };
      }
    }
    return { receipt, published };
  } finally {
    if (!isRemote) {
      for (const wt of addedWorktrees) {
        spawnSync('git', ['worktree', 'remove', '--force', wt], { cwd: repoDir, encoding: 'utf8' });
      }
    }
    rmSync(root, { recursive: true, force: true });
  }
}

function parseFlags(argv) {
  const f = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--publish' || a === '--help') {
      f[a.slice(2)] = true;
    } else if (['--repo', '--base', '--head', '--check', '--setup', '--seed', '--claim', '--target', '--out', '--endpoint'].includes(a)) {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} requires a value`);
      f[a.slice(2)] = v;
    } else {
      throw new Error(`unknown argument: ${a}`);
    }
  }
  return f;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname);
if (isMain) {
  const say = (s = '') => process.stderr.write(s + '\n');
  try {
    const f = parseFlags(process.argv.slice(2));
    if (f.help || !f.repo) {
      say('Usage: node pr-runner.mjs --repo <url> --base <sha> --head <sha> --check "<cmd>" [--seed N] [--claim "..."] [--out file.json] [--publish] [--endpoint URL]');
      process.exit(f.help ? 0 : 2);
    }
    const { receipt, published } = await runExternalPr({
      repo: f.repo,
      base: f.base,
      head: f.head,
      check: f.check,
      setup: f.setup,
      seed: f.seed ?? 7,
      claim: f.claim,
      targetName: f.target,
      publish: !!f.publish,
      endpoint: f.endpoint || DEFAULT_ENDPOINT,
    });
    const outJson = JSON.stringify(receipt, null, 2);
    if (f.out) writeFileSync(f.out, outJson + '\n', 'utf8');
    if (published) say(`  published ${published.url}`);
    say(`${receipt.status}  ${receipt.claim}`);
    say(`  before    ${receipt.baseResult.verdict}  (${receipt.baseResult.label}, exit ${receipt.baseResult.exitCode})`);
    say(`  after     ${receipt.headResult.verdict}  (${receipt.headResult.label}, exit ${receipt.headResult.exitCode})`);
    for (const c of receipt.blindedControls) {
      say(`  ${c.caught ? 'caught' : 'MISSED'}    ${c.defect} (exit ${c.exitCode})`);
    }
    say(`  card (${receipt.cosm2Wire.length} bytes): ${receipt.cosm2Wire}`);
    process.stdout.write(outJson + '\n');
    process.exit(receipt.status === 'PASS' ? 0 : 1);
  } catch (e) {
    say('pr-runner: ' + e.message);
    process.exit(2);
  }
}
