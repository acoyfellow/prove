// ---- command line ----
const { readFileSync, writeFileSync, mkdtempSync, cpSync, rmSync, existsSync } = await import('node:fs');
const { spawnSync } = await import('node:child_process');
const { tmpdir } = await import('node:os');
const { join, resolve, basename } = await import('node:path');

const HELP = `prove: check a fix or a program, and let anyone challenge the result.

  prove pr --demo                       settle a real bug: cookie CVE-2024-47764
  prove pr --base DIR --head DIR --check "CMD" --broken DIR_OR_PATCH [--broken ...]
                                        the same for your own code. CMD must fail on base,
                                        pass on head, and fail on every broken copy
  prove fleet --lang blood|c [--vms 1000] [--spinners 10]
                                        run a program on up to 1,000 tiny rv32i computers
  prove verify receipt.json [--quick]   check a receipt offline, and run it again
  prove challenge receipt.json '{"kind":"input","name":"toString","value":"v"}'
  prove mcp                             serve these as tools over stdio
  prove ci-init                         print a GitHub Actions workflow

  --seed N      change the shuffle and the inputs (default 7)
  --out FILE    also write the receipt to FILE
  --osc         print the card as OSC 9999, for cloudterm

The receipt goes to stdout and everything else goes to stderr.`;

const say = (s = '') => process.stderr.write(s + '\n');
function flags(argv) {
  const f = { _: [], broken: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { f._.push(a); continue; }
    const k = a.slice(2);
    if (['demo', 'quick', 'osc', 'help'].includes(k)) f[k] = true;
    else if (['base', 'head', 'check', 'broken', 'lang', 'vms', 'spinners', 'seed', 'out'].includes(k)) {
      const v = argv[++i];
      if (v === undefined) throw new Error(`--${k} needs a value`);
      if (k === 'broken') f.broken.push(v); else f[k] = v;
    } else throw new Error(`unknown option --${k}`);
  }
  return f;
}

// Your own code. Every copy goes to a folder with a random name, so the check cannot tell them apart.
function runRepo({ base, head, check, broken, seed = 7 }) {
  if (!base || !head || !check || !broken.length) throw new Error('prove pr needs --base, --head, --check and at least one --broken copy (or use --demo)');
  const root = mkdtempSync(join(tmpdir(), 'prove-')), hash = (s) => sha256(s).slice(0, 16);
  const copyTo = (from, i) => { const to = mkdtempSync(join(root, 'room-')); cpSync(resolve(from), to, { recursive: true, filter: (p) => basename(p) !== '.git' }); return to; };
  try {
    const list = shuffled([{ role: 'base', from: base }, { role: 'head', from: head }, ...broken.map((b) => ({ role: 'control', from: b }))], Number(seed));
    const ran = list.map((c) => {
      let dir;
      if (c.role === 'control' && c.from.endsWith('.patch')) {
        dir = copyTo(head);
        const p = spawnSync('git', ['apply', '--unsafe-paths', '--directory=' + dir, resolve(c.from)], { cwd: '/', encoding: 'utf8' });
        if (p.status !== 0) throw new Error(`${c.from} does not apply to head: ${p.stderr.trim()}`);
      } else dir = copyTo(c.from);
      const p = spawnSync(check, { cwd: dir, shell: true, encoding: 'utf8', timeout: 300000 });
      if (p.error) throw new Error(`the check did not finish: ${p.error.message}`);
      return { ...c, code: p.status, output: hash((p.stdout + p.stderr).replaceAll(dir, '')), tail: (p.stdout + p.stderr).replaceAll(dir, '').trim().slice(-300) };
    });
    const one = (role, label) => { const r = ran.find((x) => x.role === role); return { label, verdict: r.code === 0 ? 'PASS' : 'FAIL', exitCode: r.code, outputTail: r.tail }; };
    const body = {
      lane: 'pr', seed: Number(seed),
      claim: `The check fails on the base, passes on the head, and fails on ${broken.length} deliberately broken ${broken.length === 1 ? 'copy' : 'copies'}.`,
      target: { name: basename(resolve(head)), kind: 'repo', check },
      baseResult: one('base', 'Base'), headResult: one('head', 'Head'),
      blindedControls: ran.flatMap((r, i) => (r.role === 'control' ? [{ id: 'copy-' + (i + 1), defect: basename(r.from), caught: r.code !== 0 }] : [])),
      tested: [`"${check}" run once in each of ${ran.length} unlabelled copies, in shuffled order`],
      limitations: ['Anything the check does not look at.', 'Other machines. This ran once, on one computer.', 'The cause of a failure. Any non-zero exit counts, including a check that crashed.', 'Replay. verify cannot run this receipt again, because it does not contain your code.'],
    };
    return makeReceipt(body, 'pr-repo-' + seed);
  } finally { rmSync(root, { recursive: true, force: true }); }
}

function show(r, f = {}) {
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
  { name: 'prove_pr', description: 'Check whether a fix works. With no arguments, settles a real bug (cookie CVE-2024-47764). With base, head, check and broken, runs your shell command in unlabelled copies of your own folders.',
    inputSchema: { type: 'object', properties: { seed: NUM('Shuffle seed'), base: { type: 'string', description: 'Folder with the old code' }, head: { type: 'string', description: 'Folder with the new code' }, check: { type: 'string', description: 'Shell command that exits 0 when the bug is gone' }, broken: { type: 'array', items: { type: 'string' }, description: 'Folders, or .patch files against head, that the check must reject' } } } },
  { name: 'prove_fleet', description: 'Run the Blood or C ledger on up to 1,000 tiny rv32i computers, some of which loop forever, and check every card.',
    inputSchema: { type: 'object', properties: { lang: { type: 'string', enum: ['blood', 'c'] }, vms: NUM('20 to 1000'), spinners: NUM('Percentage that loop forever, 0 to 50'), seed: NUM('Seed') } } },
  { name: 'prove_verify', description: 'Check a receipt, run the work again, and compare.', inputSchema: { type: 'object', properties: { receipt: { type: 'object' } }, required: ['receipt'] } },
  { name: 'prove_challenge', description: 'Try to break a receipt. pr: {kind:"input",name,value} or {kind:"fix",allow}. fleet: {kind:"fault",computer,fault:"flip"|"oob"|"spin"} or {kind:"seed",seed}. Returns a new receipt.',
    inputSchema: { type: 'object', properties: { receipt: { type: 'object' }, challenge: { type: 'object' } }, required: ['receipt', 'challenge'] } },
];
const CALL = {
  prove_pr: (a) => (a.base || a.head || a.check ? runRepo({ ...a, broken: a.broken || [] }) : runPr(a)),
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

const readReceipt = (p) => { if (!p) throw new Error('give the path to a receipt'); if (!existsSync(p)) throw new Error(`no file at ${p}`); return JSON.parse(readFileSync(p, 'utf8')); };
function main([cmd, ...rest]) {
  const f = flags(rest);
  if (!cmd || cmd === 'help' || cmd === '--help' || f.help) { console.log(HELP); return 0; }
  if (cmd === 'pr') return show(f.demo ? runPr(f) : runRepo(f), f);
  if (cmd === 'fleet') return show(runFleet(f), f);
  if (cmd === 'challenge') return show(challenge(readReceipt(f._[0]), JSON.parse(f._[1] || '{}')), f);
  if (cmd === 'verify') {
    const v = verify(readReceipt(f._[0]), { replay: !f.quick });
    for (const c of v.checks) console.log(`${c.ok ? 'ok  ' : 'FAIL'}  ${c.name}${c.note ? ` (${c.note})` : ''}`);
    console.log(v.ok ? 'VERIFIED' : 'NOT VERIFIED');
    return v.ok ? 0 : 1;
  }
  if (cmd === 'mcp') { mcp(); return; }
  if (cmd === 'ci-init') { process.stdout.write(WORKFLOW); return 0; }
  throw new Error(`unknown command ${cmd}. Try prove help`);
}
try { const code = main(process.argv.slice(2)); if (code !== undefined) process.exitCode = code; }
catch (e) { say('prove: ' + e.message); process.exitCode = 2; }
