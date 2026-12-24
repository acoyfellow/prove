import { shuffled } from './sha256.js';
import { COOKIE } from './cookies.js';

const TOKEN = "!#$%&'*+.^_`|~0-9A-Za-z-";
const INPUTS = [
  { why: 'the name from the advisory', name: "userName=<script>alert('XSS3')</script>; Max-Age=2592000; a", value: 'test' },
  { why: 'a name with an equals sign', name: 'a=b', value: 'test' },
  { why: 'a name with a semicolon', name: 'a;b', value: 'test' },
  { why: 'a path that adds a field', name: 'a', value: 'test', path: '/; Domain=evil.example' },
  { why: 'a domain that adds a field', name: 'a', value: 'test', domain: 'example.com; HttpOnly' },
  { why: 'an ordinary name', name: 'session', value: 'abc123', must: true },
  { why: 'a prefixed name', name: '__Host-id', value: 'abc', must: true },
  { why: 'every allowed symbol', name: "a!#$%&'*+-.^_`|~9", value: 'x', must: true },
  { why: 'a value with awkward characters', name: 'note', value: 'a b;c=d "é"', must: true },
  { why: 'an empty value', name: 'empty', value: '', must: true },
];

// The rule: refuse the input, or write a cookie that reads back as exactly what was asked for.
export function cookieRule(lib, input) {
  const { name, value, path, domain, must } = input;
  let text;
  try { text = lib.serialize(name, value, { path, domain }); }
  catch (e) { return { ok: !must, saw: must ? 'refused a valid cookie' : 'refused it' }; }
  if (/[\x00-\x1f\x7f]/.test(text)) return { ok: false, saw: 'wrote a control character into the header' };
  const parts = text.split(';'), fields = 1 + (path ? 1 : 0) + (domain ? 1 : 0);
  if (parts.length !== fields) return { ok: false, saw: `wrote ${parts.length} fields instead of ${fields}` };
  const back = lib.parse(parts[0]), keys = Object.keys(back);
  if (keys.length !== 1 || keys[0] !== name) return { ok: false, saw: keys.length ? `read back as ${JSON.stringify(keys[0])}` : 'the cookie vanished when read back' };
  if (back[name] !== value) return { ok: false, saw: 'the value changed when read back' };
  return { ok: true, saw: 'came back intact' };
}

// The check sees a library and nothing else: no name, no version, no hint.
const check = (lib) => {
  const results = INPUTS.map((i) => cookieRule(lib, i));
  return { pass: results.every((r) => r.ok), results };
};

const PR_FLAWS = [
  ['the name check was deleted', /^[\s\S]+$/],
  ['only semicolons are refused', /^[^;]+$/],
  ['all punctuation is refused, valid or not', /^[A-Za-z0-9]+$/],
];

export function prOptions(o) {
  const seed = Number(o.seed ?? 7);
  if (!Number.isInteger(seed) || seed < 0 || seed > 99999) throw new Error('seed must be a whole number from 0 to 99999');
  return { seed };
}

export function prRun(options) {
  const { seed } = prOptions(options);
  const copies = shuffled([
    { role: 'base', lib: COOKIE.v060() }, { role: 'head', lib: COOKIE.v070() },
    ...PR_FLAWS.map(([defect, re]) => ({ role: 'control', defect, lib: COOKIE.v070(re) })),
  ], seed);
  const seen = copies.map(({ lib }) => check(lib));
  const of = (role) => seen[copies.findIndex((c) => c.role === role)];
  const result = (label, r) => ({ label, verdict: r.pass ? 'PASS' : 'FAIL', passed: r.results.filter((x) => x.ok).length, total: INPUTS.length,
    evidence: r.results.map((x, i) => ({ why: INPUTS[i].why, input: INPUTS[i].path || INPUTS[i].domain || INPUTS[i].name, ok: x.ok, saw: x.saw })) });
  return {
    body: {
      lane: 'pr', seed,
      claim: 'cookie 0.7.0 fixes CVE-2024-47764. It refuses names, paths and domains that would add fields, and any name it accepts reads back unchanged.',
      target: { name: 'jshttp/cookie pull request 167', kind: 'example', advisory: 'https://github.com/advisories/GHSA-pxg6-pf52-xh8x', change: 'https://github.com/jshttp/cookie/pull/167', base: COOKIE.meta.v060, head: COOKIE.meta.v070 },
      baseResult: result('Before: cookie 0.6.0', of('base')),
      headResult: result('After: cookie 0.7.0', of('head')),
      blindedControls: copies.flatMap((c, i) => (c.role === 'control' ? [{ id: 'copy-' + 'abcde'[i], defect: c.defect, caught: !seen[i].pass }] : [])),
      tested: [
        `${INPUTS.length} inputs against five copies of the real npm source, in shuffled order`,
        'Three deliberately broken fixes, checked without telling the check which was which',
      ],
      limitations: [
        'Inputs outside the list. Ten inputs are not a proof, which is why there is a challenge box.',
        'The other options: expires, maxAge, sameSite and custom encoders.',
        'Real browsers. The cookie is read back with the library’s own parser.',
        'The published test suite of cookie, and anything that depends on cookie.',
      ],
    },
  };
}

const unescape = (s) => s.replace(/\\([nrt0\\])/g, (_, c) => ({ n: '\n', r: '\r', t: '\t', 0: '\0', '\\': '\\' })[c]);

export function prChallenge(options, c) {
  prOptions(options);
  if (c.kind === 'input') {
    const name = String(c.name ?? ''), value = String(c.value ?? '');
    if (!name || name.length > 200 || value.length > 200) throw new Error('give a name and value of up to 200 characters');
    const r = cookieRule(COOKIE.v070(), { name: unescape(name), value });
    return { kind: 'input', name, value, upheld: !r.ok, finding: r.ok ? `cookie 0.7.0 handled ${JSON.stringify(name)}: ${r.saw}.` : `cookie 0.7.0 accepted the name ${JSON.stringify(name)}, but ${r.saw.replace(/^wrote/, 'it wrote').replace(/^read/, 'it read')}.` };
  }
  if (c.kind !== 'fix') throw new Error('a pr challenge is an input or a fix');
  const extra = String(c.allow ?? '');
  if (!extra || extra.length > 40) throw new Error('give 1 to 40 characters for your broken fix to allow');
  const chars = [...new Set(unescape(extra))];
  const lib = COOKIE.v070(new RegExp('^[' + TOKEN + chars.map((ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0')).join('') + ']+$'));
  const seen = check(lib), at = seen.results.findIndex((r) => !r.ok);
  if (at >= 0) return { kind: 'fix', allow: extra, upheld: false, finding: `The check caught your broken fix on ${INPUTS[at].why}.` };
  // The check let it through. Try every extra character at the start, middle and end of a name.
  for (const ch of chars) for (const name of [ch + 'b', 'a' + ch + 'b', 'a' + ch]) {
    const r = cookieRule(lib, { name, value: 'v' });
    if (!r.ok) return { kind: 'fix', allow: extra, upheld: true, finding: `Your broken fix passed all ${INPUTS.length} inputs, yet the name ${JSON.stringify(name)} fails: ${r.saw}. The check is too weak.` };
  }
  return { kind: 'fix', allow: extra, upheld: false, finding: 'Your fix passed the check, and no name using those characters broke it. It may not be broken.' };
}
