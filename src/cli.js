// ---- command line ----
const { readFileSync, writeFileSync, mkdtempSync, cpSync, rmSync, existsSync } = await import('node:fs');
const { spawnSync } = await import('node:child_process');
const { tmpdir } = await import('node:os');
const { join, resolve, basename } = await import('node:path');

const DEFAULT_ENDPOINT = 'https://prove.customer0.dev';

const HELP = `prove: check a fix or a program, and let anyone challenge the result.

  prove pr --demo [--publish]           settle a real bug: cookie CVE-2024-47764
  prove pr --repo URL_OR_PATH --base REF --head REF --check "CMD" [--broken PATCH ...] [--publish]
                                        run base vs head in isolated git worktrees
  prove pr --base DIR --head DIR --check "CMD" --broken DIR_OR_PATCH [--broken ...] [--publish]
                                        the same for local folders. CMD must fail on base,
                                        pass on head, and fail on every broken copy
  prove fleet --lang blood|c [--vms 1000] [--spinners 10] [--publish]
                                        run a program on up to 1,000 tiny rv32i computers
  prove verify FILE_OR_URL [--quick]    check a receipt offline or fetch & verify a live /r/<id> URL
  prove challenge receipt.json '{"kind":"input","name":"toString","value":"v"}'
  prove mcp                             serve these as tools over stdio
  prove ci-init                         print a GitHub Actions workflow

  --publish       POST the receipt to D1 and print its permanent /r/<id> URL.
                  Needs PROVE_PUBLISH_TOKEN in the environment
  --endpoint URL  publish target (default ${DEFAULT_ENDPOINT})
  --seed N        change the shuffle and the inputs (default 7)
  --out FILE      also write the receipt to FILE
  --osc           print the card as OSC 9999, for cloudterm

The receipt goes to stdout and everything else goes to stderr.`;

// The code under check must not see the publish token.
const checkEnv = () => { const { PROVE_PUBLISH_TOKEN: _token, ...env } = process.env; return env; };
const say = (s = '') => process.stderr.write(s + '\n');
function flags(argv) {
  const f = { _: [], broken: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { f._.push(a); continue; }
    const k = a.slice(2);
    if (['demo', 'quick', 'osc', 'help', 'publish'].includes(k)) f[k] = true;
    else if (['repo', 'base', 'head', 'check', 'broken', 'lang', 'vms', 'spinners', 'seed', 'out', 'endpoint'].includes(k)) {
      const v = argv[++i];
      if (v === undefined) throw new Error(`--${k} needs a value`);
      if (k === 'broken') f.broken.push(v); else f[k] = v;
    } else throw new Error(`unknown option --${k}`);
  }
  return f;
}

// Your own code. Every copy goes to a folder with a random name, so the check cannot tell them apart.
function runRepo({ base, head, check, broken, seed = 7, targetName }) {
  if (!base || !head || !check || !broken.length) throw new Error('prove pr needs --base, --head, --check and at least one --broken copy (or use --repo / --demo)');
  const root = mkdtempSync(join(tmpdir(), 'prove-')), hash = (s) => sha256(s).slice(0, 16);
  const copyTo = (from) => { const to = mkdtempSync(join(root, 'room-')); cpSync(resolve(from), to, { recursive: true, filter: (p) => basename(p) !== '.git' }); return to; };
  try {
    const list = shuffled([
      { role: 'base', from: base },
      { role: 'head', from: head },
      ...broken.map((b) => (typeof b === 'string' ? { role: 'control', from: b, label: basename(b) } : { role: 'control', from: b.from, label: b.label })),
    ], Number(seed));
    const ran = list.map((c) => {
      let dir;
      if (c.role === 'control' && c.from.endsWith('.patch')) {
        dir = copyTo(head);
        const p = spawnSync('git', ['apply', '--unsafe-paths', '--directory=' + dir, resolve(c.from)], { cwd: '/', encoding: 'utf8' });
        if (p.status !== 0) throw new Error(`${c.from} does not apply to head: ${p.stderr.trim()}`);
      } else dir = copyTo(c.from);
      const p = spawnSync(check, { cwd: dir, shell: true, env: checkEnv(), encoding: 'utf8', timeout: 300000 });
      if (p.error) throw new Error(`the check did not finish: ${p.error.message}`);
      return { ...c, code: p.status, output: hash((p.stdout + p.stderr).replaceAll(dir, '')), tail: (p.stdout + p.stderr).replaceAll(dir, '').trim().slice(-300) };
    });
    const one = (role, label) => { const r = ran.find((x) => x.role === role); return { label, verdict: r.code === 0 ? 'PASS' : 'FAIL', exitCode: r.code, outputTail: r.tail }; };
    const body = {
      lane: 'pr', seed: Number(seed),
      claim: `The check fails on the base, passes on the head, and fails on ${broken.length} deliberately broken ${broken.length === 1 ? 'copy' : 'copies'}.`,
      target: { name: targetName || basename(resolve(head)), kind: 'repo', check },
      baseResult: one('base', 'Base'), headResult: one('head', 'Head'),
      blindedControls: ran.flatMap((r, i) => (r.role === 'control' ? [{ id: 'copy-' + (i + 1), defect: r.label || basename(r.from), caught: r.code !== 0 }] : [])),
      tested: [`"${check}" run once in each of ${ran.length} unlabelled copies, in shuffled order`],
      limitations: ['Anything the check does not look at.', 'Other machines. This ran once, on one computer.', 'The cause of a failure. Any non-zero exit counts, including a check that crashed.', 'Replay. verify cannot run this receipt again, because it does not contain your code.'],
    };
    return makeReceipt(body, 'pr-repo-' + seed);
  } finally { rmSync(root, { recursive: true, force: true }); }
}

function runGitRepo({ repo, base, head, check, broken = [], seed = 7 }) {
  if (!repo || !base || !head || !check) throw new Error('prove pr --repo needs --repo, --base, --head, and --check');
  const root = mkdtempSync(join(tmpdir(), 'prove-git-'));
  const isRemote = /^(https?:\/\/|ssh:\/\/|git@)/i.test(repo);
  const repoDir = isRemote ? join(root, 'repo') : resolve(repo);
  const baseDir = join(root, 'wt-base');
  const headDir = join(root, 'wt-head');
  const git = (args, cwd = repoDir) => {
    const p = spawnSync('git', args, { cwd, encoding: 'utf8', timeout: 120000 });
    if (p.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${(p.stderr || p.stdout || '').trim()}`);
    return p.stdout.trim();
  };
  const addedWorktrees = [];
  try {
    if (isRemote) git(['clone', repo, repoDir], root);
    git(['worktree', 'add', '--detach', baseDir, base]);
    addedWorktrees.push(baseDir);
    git(['worktree', 'add', '--detach', headDir, head]);
    addedWorktrees.push(headDir);
    const repoName = isRemote ? repo.replace(/\/+$/, '').split('/').pop().replace(/\.git$/, '') : basename(repoDir);
    const controls = broken.length ? broken : [{ from: baseDir, label: `reverted to base (${base})` }];
    return runRepo({ base: baseDir, head: headDir, check, broken: controls, seed, targetName: `${repoName} (${base}..${head})` });
  } finally {
    if (!isRemote) {
      for (const wt of addedWorktrees) {
        spawnSync('git', ['worktree', 'remove', '--force', wt], { cwd: repoDir, encoding: 'utf8' });
      }
    }
    rmSync(root, { recursive: true, force: true });
  }
}

async function publishReceipt(r, endpoint = DEFAULT_ENDPOINT) {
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

async function show(r, f = {}) {
  if (f.publish) {
    const pub = await publishReceipt(r, f.endpoint);
    if (pub.id && pub.id !== r.id) r = { ...r, id: pub.id };
    say(`  published ${pub.url}`);
  }
  const json = JSON.stringify(r, null, 2);
  if (f.out) writeFileSync(f.out, json + '\n');
  say(`${r.status}  ${r.claim}`);
  say(`  before    ${r.baseResult.verdict}   ${r.baseResult.label}`);
  say(`  after     ${r.headResult.verdict}   ${r.headResult.label}`);
  for (const c of r.blindedControls) say(`  ${c.caught ? 'caught' : 'MISSED'}    ${c.defect}`);
  for (const c of r.challenges) say(`  ${c.upheld ? 'STANDS' : 'held up'}   ${c.finding}`);
  say('  not tested');
  for (const l of r.limitations) say('    - ' + l);
  say(`  card (${r.cosm2Wire.length} bytes of COSM/2)`);
  say(f.osc ? `\x1b]9999;${r.cosm2Wire}\x07` : '    ' + r.cosm2Wire);
  process.stdout.write(json + '\n');
  return r.status === 'PASS' ? 0 : 1;
}

const NUM = (description) => ({ type: 'integer', description });
const TOOLS = [
  { name: 'prove_pr', description: 'Check whether a fix works. With no arguments, settles a real bug (cookie CVE-2024-47764). With repo/base/head/check or base/head/check/broken, runs your shell command in unlabelled copies.',
    inputSchema: { type: 'object', properties: { seed: NUM('Shuffle seed'), repo: { type: 'string', description: 'Git repo URL or local path' }, base: { type: 'string', description: 'Folder or git ref with the old code' }, head: { type: 'string', description: 'Folder or git ref with the new code' }, check: { type: 'string', description: 'Shell command that exits 0 when the bug is gone' }, broken: { type: 'array', items: { type: 'string' }, description: 'Folders, or .patch files against head, that the check must reject' } } } },
  { name: 'prove_fleet', description: 'Run the Blood or C ledger on up to 1,000 tiny rv32i computers, some of which loop forever, and check every card.',
    inputSchema: { type: 'object', properties: { lang: { type: 'string', enum: ['blood', 'c'] }, vms: NUM('20 to 1000'), spinners: NUM('Percentage that loop forever, 0 to 50'), seed: NUM('Seed') } } },
  { name: 'prove_verify', description: 'Check a receipt, run the work again, and compare.', inputSchema: { type: 'object', properties: { receipt: { type: 'object' } }, required: ['receipt'] } },
  { name: 'prove_challenge', description: 'Try to break a receipt. pr: {kind:"input",name,value} or {kind:"fix",allow}. fleet: {kind:"fault",computer,fault:"flip"|"oob"|"spin"} or {kind:"seed",seed}. Returns a new receipt.',
    inputSchema: { type: 'object', properties: { receipt: { type: 'object' }, challenge: { type: 'object' } }, required: ['receipt', 'challenge'] } },
];
const CALL = {
  prove_pr: (a) => (a.repo ? runGitRepo({ ...a, broken: a.broken || [] }) : (a.base || a.head || a.check ? runRepo({ ...a, broken: a.broken || [] }) : runPr(a))),
  prove_fleet: (a) => runFleet(a),
  prove_verify: (a) => verify(a.receipt),
  prove_challenge: (a) => challenge(a.receipt, a.challenge),
};

function mcp() {
  const send = (m) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  const handle = (line) => {
    let m;
    try { m = JSON.parse(line); } catch { return send({ id: null, error: { code: -32700, message: 'not JSON' } }); }
    if (m.id === undefined) return;
    const { id, method, params = {} } = m;
    if (method === 'initialize') return send({ id, result: { protocolVersion: params.protocolVersion || '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'prove', version: '0.1.0' } } });
    if (method === 'ping') return send({ id, result: {} });
    if (method === 'tools/list') return send({ id, result: { tools: TOOLS } });
    if (method !== 'tools/call') return send({ id, error: { code: -32601, message: 'unknown method ' + method } });
    if (!Object.hasOwn(CALL, params.name)) return send({ id, error: { code: -32602, message: 'unknown tool ' + params.name } });
    try { const out = CALL[params.name](params.arguments || {}); send({ id, result: { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out } }); }
    catch (e) { send({ id, result: { isError: true, content: [{ type: 'text', text: e.message }] } }); }
  };
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (l) handle(l); } });
  process.stdin.on('end', () => { if (buf.trim()) handle(buf.trim()); });
}

const WORKFLOW = `# Save as .github/workflows/prove.yml
# First commit prove.mjs to tools/prove.mjs, and at least one patch to .prove/broken/ that puts the bug back.
name: prove
on: pull_request
permissions:
  contents: read
jobs:
  prove:
    runs-on: ubuntu-latest
    env:
      CHECK: node --test   # must fail before the fix and pass after it
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Check the fix
        env:
          BASE_SHA: \${{ github.event.pull_request.base.sha }}
        run: |
          git worktree add ../base "$BASE_SHA"
          broken=()
          for p in .prove/broken/*.patch; do broken+=(--broken "$p"); done
          node tools/prove.mjs pr --base ../base --head . --check "$CHECK" "\${broken[@]}" --out receipt.json
      - name: Check the receipt
        run: node tools/prove.mjs verify receipt.json
      - name: Show the receipt
        if: always()
        run: if [ -f receipt.json ]; then { echo '\`\`\`json'; cat receipt.json; echo '\`\`\`'; } >> "$GITHUB_STEP_SUMMARY"; fi
`;

const readReceiptFile = (p) => { if (!p) throw new Error('give the path or URL to a receipt'); if (!existsSync(p)) throw new Error(`no file at ${p}`); return JSON.parse(readFileSync(p, 'utf8')); };

async function readReceipt(target) {
  if (!target) throw new Error('give the path or URL to a receipt');
  if (/^https?:\/\//i.test(target)) {
    const u = new URL(target);
    const m = /^\/r\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const id = decodeURIComponent(m[1]);
      let res = await fetch(`${u.origin}/api/receipts/${encodeURIComponent(id)}`);
      if (res.status === 404) res = await fetch(`${u.origin}/api/receipt/${encodeURIComponent(id)}${u.search}`);
      if (!res.ok) throw new Error(`could not fetch receipt from ${target} (${res.status})`);
      return await res.json();
    }
    const res = await fetch(target);
    if (!res.ok) throw new Error(`could not fetch receipt from ${target} (${res.status})`);
    return await res.json();
  }
  return readReceiptFile(target);
}

async function main([cmd, ...rest]) {
  const f = flags(rest);
  if (!cmd || cmd === 'help' || cmd === '--help' || f.help) { console.log(HELP); return 0; }
  if (cmd === 'pr') {
    const r = f.demo ? runPr(f) : f.repo ? runGitRepo(f) : runRepo(f);
    return await show(r, f);
  }
  if (cmd === 'fleet') return await show(runFleet(f), f);
  if (cmd === 'challenge') return await show(challenge(await readReceipt(f._[0]), JSON.parse(f._[1] || '{}')), f);
  if (cmd === 'verify') {
    const receipt = await readReceipt(f._[0]);
    const v = verify(receipt, { replay: !f.quick });
    for (const c of v.checks) console.log(`${c.ok ? 'ok  ' : 'FAIL'}  ${c.name}${c.note ? ` (${c.note})` : ''}`);
    console.log(v.ok ? 'VERIFIED' : 'NOT VERIFIED');
    return v.ok ? 0 : 1;
  }
  if (cmd === 'mcp') { mcp(); return; }
  if (cmd === 'ci-init') { process.stdout.write(WORKFLOW); return 0; }
  throw new Error(`unknown command ${cmd}. Try prove help`);
}
try { const code = await main(process.argv.slice(2)); if (code !== undefined) process.exitCode = code; }
catch (e) { say('prove: ' + e.message); process.exitCode = 2; }
