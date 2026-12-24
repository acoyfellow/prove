// Small synchronous SHA-256, so Node, Workers and the browser hash the same bytes the same way.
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

// Same object, same text, whatever order its keys were written in.
export const canonical = (v) => {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
};

// Seeded shuffle. Used to hide which copy is which from the check.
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
