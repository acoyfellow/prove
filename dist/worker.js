import { engine } from './engine.js';
import images from './images.js';
import { page } from './page.js';
import css from './style.js';
import shell from './shell.js';

const { openLink } = engine(images);
const script = `(${page})((${engine})(${JSON.stringify(images)}));`.replace(/<\/script/gi, '<\\/script');
const html = shell.replace('/*CSS*/', () => css).replace('/*JS*/', () => script);

// The SHA-256 of the page that was tested. If these files differ from it, every request fails.
const BUILD = 'e8e424e4d1a23abcfea6a804acc3647146bf96da527ff0d643414d591b1563e7';
const hex = async (t) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)))].map((b) => b.toString(16).padStart(2, '0')).join('');
let running;

const CSP = "default-src 'none'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self'";
const HSTS = 'max-age=31536000; includeSubDomains; preload';
const json = (body, status = 200) => new Response(JSON.stringify(body, null, 2), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*', 'x-content-type-options': 'nosniff', 'strict-transport-security': HSTS } });

export default {
  async fetch(request) {
    const url = new URL(request.url), api = /\/api\/receipt\/([^/]+)$/.exec(url.pathname);
    running ??= await hex(html);
    if (running !== BUILD) return json({ error: 'not the tested build: ' + (await Promise.all([engine, page, css, shell].map((f) => hex(String(f))))).map((h) => h.slice(0, 8)).join(' ') }, 500);
    if (request.method !== 'GET' && request.method !== 'HEAD') return json({ error: 'only GET works here' }, 405);
    if (api) {
      // Nothing is stored. The server runs the settings in the link and reports what it finds.
      try { return json(openLink(api[1].replace(/\.json$/, '') + url.search)); }
      catch (e) { return json({ error: e.message }, 400); }
    }
    return new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': CSP, 'strict-transport-security': HSTS, 'x-build': BUILD, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' } });
  },
};
