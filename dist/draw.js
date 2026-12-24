export default `// Draws a COSM/2 card on a canvas. The card is only data: it cannot bring HTML, CSS or script.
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
  const font = (size, weight = 400) => { g.font = \`\${weight} \${size}px \${SANS}\`; };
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
  canvas.setAttribute('aria-label', 'Card: ' + (wire.match(/"[^"]*"|\\bm [^;\\]]+/g) || []).join(', ').replace(/"|\\bm /g, ''));
  return hits;
}
`;
