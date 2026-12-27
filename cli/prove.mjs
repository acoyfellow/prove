#!/usr/bin/env node
// prove: one file, no dependencies. Built by build.mjs.
const ENGINE_SHA256 = 'f7a93459b66ecc3f41aa783e7900b38a6ae1e72a1b75093baa81e63b6016cb72', PARSER_SHA256 = '354c46bc1ded08e8b1fdc6b1bf8a4fac2f566188a3bbc27468963e5e0a83ac15', FIRSTLIGHT = {"claimId":"c715b0c798a38f4034422385","status":"VERIFIED","ledger":"prove-mvp","scope":"the engine that made this receipt, not this one result"};
export function parseCOSM(s){let ln=1;const F=m=>{throw SyntaxError('L'+ln+':'+m)};typeof s!='string'&&F('ty');const K='col row win h t m tgl btn'.split(' '),VK='primary danger secondary ghost'.split(' '),C=new Set(K.slice(0,3)),q=[];let i=0,n=s.length,rt=0;const sk=()=>q[q.length-1],ws=c=>c==' '||c=='\t',nl=c=>c=='\r'||c=='\n',skw=()=>{while(ws(s[i]))i++},sknl=()=>{i+=s[i]+s[i+1]=='\r\n'?2:1;ln++},u=a=>a[1]?'':a[0];while(i<n){const ib=q.length&&sk()[2];let ind=0,t0='';if((!i||s[i-1]=='\n')&&!ib)while(ws(s[i])){t0=t0||s[i];s[i]!=t0&&F('tb');ind++;i++;}else skw();if(i>=n)break;if(nl(s[i])){sknl();continue;}if(s[i]==']'){!ib&&F(']');i++;q.pop();skw();s[i]==';'&&i++;continue;}if(s[i]==';'){!ib&&F(';');i++;continue;}const tk=[];let op=0;while(i<n){const c=s[i];if(nl(c)||c==';'||c==']')break;if(ws(c)){i++;continue;}if(c=='['){op=1;i++;break;}if(c=='"'){i++;let v='';while(i<n&&s[i]!='"'){nl(s[i])&&F('s');if(s[i]=='\\'){i++;const e=s[i];v+=e=='n'?'\n':e=='t'?'\t':e=='"'||e=='\\'?e:F('e');}else v+=s[i];i++;}s[i]!='"'&&F('s');i++;tk.push([v,1]);}else{let v='';while(s[i]&&!' \t\r\n[];"'.includes(s[i]))v+=s[i++];tk.push([v,0]);}}op&&skw();!tk.length&&F('em');tk[0][1]&&F('op');const k=tk[0][0],ty=K.find((v,j)=>v==k||'crwhtmgb'[j]==k);!ty&&F(k);const ic=C.has(ty);op&&!ic&&F('l[');let p=1;const nd={type:ty};if(ic)nd.children=[];if(p<tk.length&&u(tk[p])[0]=='#'){!/^#[A-Za-z_][A-Za-z0-9_-]*$/.test(tk[p][0])&&F('id');nd.id=tk[p++][0].slice(1);}const r=tk.slice(p);if(ty=='col'||ty=='row')r.length&&F('ar');else if(ty=='win'){if(r.length<1||r.length>2)F('wn');nd.title=r[0][0];if(r[1]){!/^\d+x\d+$/.test(u(r[1]))&&F('sz');nd.size=r[1][0];}}else if(ty=='h'||ty=='t'){r.length-1&&F('ar');nd.text=r[0][0];}else if(ty=='m'){r.length-2&&F('ar');nd.label=r[0][0];nd.value=r[1][0];}else if(ty=='tgl'){(!nd.id||r.length-2)&&F('tg');nd.label=r[0][0];const st=u(r[1]);if(st=='on'||st=='1')nd.on=true;else if(st=='off'||st=='0')nd.on=false;else F('st');}else{(!nd.id||r.length<1||r.length>2)&&F('bt');nd.label=r[0][0];if(r[1]){const x=u(r[1]),vr=VK.find(v=>v==x||v[0]==x);!vr&&F('vr');nd.variant=vr;}}if(!ib){while(q.length&&!sk()[2]&&ind<=sk()[1])q.pop();q.length&&!sk()[2]&&ind>sk()[1]&&!C.has(sk()[0].type)&&F('lf');}if(!q.length){rt&&F('rt');rt=nd;}else{const pr=sk()[0];!C.has(pr.type)&&F('lf');pr.children.push(nd);}(!ib||op)&&q.push([nd,ind,op]);if(s[i]==';'){!ib&&!op&&F(';');i++;}else nl(s[i])&&sknl();}for(const f of q)f[2]&&F('[');!rt&&F('em');return{v:1,root:rt};}
// Small synchronous SHA-256, so Node, Workers and the browser hash the same bytes the same way.
const sha256 = (input) => {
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
const canonical = (v) => {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
};

// Seeded shuffle. Used to hide which copy is which from the check.
const shuffled = (list, seed) => {
  const out = list.slice();
  let x = (seed + 1) * 2654435761 >>> 0 || 1;
  for (let i = out.length - 1; i > 0; i--) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0;
    const j = x % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
};

// One tiny computer: 32 registers, 16 KB of its own memory, and the RV32I instruction set.
const RAM = 16384;
const QUANTUM = 20000; // the most instructions one computer may use in one tick

class Computer {
  constructor(id, image, seed, ram) {
    this.id = id;
    this.ram = ram || new Uint8Array(RAM);
    this.dv = new DataView(this.ram.buffer);
    this.x = new Int32Array(32);
    this.image = image;
    this.ram.set(image.bytes);
    this.x[2] = RAM; this.x[10] = id; this.x[11] = seed;
    this.pc = 0; this.steps = 0; this.printed = 0; this.cutOff = 0; this.fault = ''; this.wire = '';
  }

  // Runs until the program waits (wfi), faults, or uses up its turn. Returns the instructions used.
  tick(limit) {
    if (this.fault) return 0;
    const { ram, dv, x } = this;
    let pc = this.pc, n = 0;
    const stop = (why) => { this.fault = why; };
    while (n < limit) {
      if (pc > RAM - 4 || pc & 3) { stop('jumped outside its memory'); break; }
      const w = dv.getInt32(pc, true), f3 = (w >>> 12) & 7, rd = (w >>> 7) & 31;
      const a = x[(w >>> 15) & 31], b = x[(w >>> 20) & 31], imm = w >> 20;
      let next = pc + 4, v = 0, d = rd;
      n++;
      switch (w & 127) {
        case 0x13: case 0x33: {
          const reg = (w & 127) === 0x33, y = reg ? b : imm, alt = (w >>> 30) & 1;
          switch (f3) {
            case 0: v = reg && alt ? a - y : a + y; break;
            case 1: v = a << (y & 31); break;
            case 2: v = a < y ? 1 : 0; break;
            case 3: v = (a >>> 0) < (y >>> 0) ? 1 : 0; break;
            case 4: v = a ^ y; break;
            case 5: v = alt ? a >> (y & 31) : a >>> (y & 31); break;
            case 6: v = a | y; break;
            default: v = a & y;
          }
          if (reg && (w >>> 25) & ~32) stop('used an instruction outside RV32I');
          break;
        }
        case 0x03: {
          const at = (a + imm) >>> 0;
          if (at + (1 << (f3 & 3)) > RAM) { stop('read outside its memory'); break; }
          if (f3 === 2) v = dv.getInt32(at, true);
          else if (f3 === 4) v = ram[at];
          else if (f3 === 0) v = dv.getInt8(at);
          else if (f3 === 1) v = dv.getInt16(at, true);
          else if (f3 === 5) v = dv.getUint16(at, true);
          else stop('used an instruction outside RV32I');
          break;
        }
        case 0x23: {
          d = 0;
          const at = (a + ((w >> 25) << 5 | rd)) >>> 0;
          if (at + (1 << f3) > RAM) { stop('wrote outside its memory'); break; }
          if (f3 === 2) dv.setInt32(at, b, true);
          else if (f3 === 0) ram[at] = b;
          else if (f3 === 1) dv.setInt16(at, b, true);
          else stop('used an instruction outside RV32I');
          break;
        }
        case 0x63: {
          d = 0;
          const yes = f3 < 2 ? a === b : f3 < 6 ? a < b : (a >>> 0) < (b >>> 0);
          if (f3 === 2 || f3 === 3) stop('used an instruction outside RV32I');
          else if (yes !== !!(f3 & 1)) next = pc + (((w >> 31) << 12) | ((w << 4) & 0x800) | ((w >> 20) & 0x7e0) | ((w >> 7) & 0x1e));
          break;
        }
        case 0x37: v = w & -4096; break;
        case 0x17: v = pc + (w & -4096); break;
        case 0x6f: v = next; next = pc + (((w >> 31) << 20) | (w & 0xff000) | ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe)); break;
        case 0x67: v = next; next = (a + imm) & -2; break;
        case 0x0f: d = 0; break;
        case 0x73:
          d = 0;
          if (w === 0x73) {
            const at = x[10] >>> 0, len = x[11] >>> 0;
            if (x[17] !== 2 || at + len > RAM) stop('made a bad system call');
            else { this.wire = String.fromCharCode.apply(null, ram.subarray(at, at + len)); this.printed++; }
          } else if (w === 0x10500073) { this.pc = next; this.steps += n; return n; }
          else stop(w === 0x100073 ? 'hit a safety trap' : 'used an instruction outside RV32I');
          break;
        default: stop('used an instruction outside RV32I');
      }
      if (this.fault) break;
      if (d) x[d] = v;
      pc = next >>> 0;
    }
    this.pc = pc; this.steps += n;
    if (!this.fault) this.cutOff++;
    return n;
  }

  // Ways to break a computer on purpose.
  breakIt(how) {
    const put = (words) => { words.forEach((w, i) => this.dv.setInt32(RAM - 2048 + i * 4, w, true)); this.pc = RAM - 2048; };
    if (how === 'flip') this.ram[this.image.state + 12] ^= 64;          // one bit of the balance
    else if (how === 'oob') put([0x00020337, 0x00532023]);              // lui t1,0x20 ; sw t0,0(t1)
    else if (how === 'spin') put([0x0000006f]);                         // j .
    else throw new Error('unknown fault: ' + how);
  }
}

const SPINNER = { bytes: new Uint8Array([0x6f, 0, 0, 0]), state: 0 }; // j . (loops forever)

// Real compiler output for rv32i. `always` replaces the branch at `guard` and removes the overdraft check.
const RAW = {
 "blood": {
  "sha256": "4a712e11b795aef86c6ba4ca754d453522f9ae7627be584df0b3c5397fb696c8",
  "sourceSha256": "632202a65781949b78d754b3d84aa13150161d723657f584c7305b20863a6418",
  "state": 3264,
  "guard": 840,
  "always": 20971631,
  "code": [
   "FxQAABMEBMwjIKQAIyK0ABMFBACTBWAAFxYAABMGhsyTBgAQlxAAAOeAQJ6TBQUAFxUAABMFBcuTCCAAcwAAAHMAUBBv8N/8",
   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAATAQH8Iy4RAiMsgQIjKpEC",
   "IyghAyMmMQMjJEEDIyJRAyMgYQMjLnEBIyyBASMqkQEjKKEBIyaxARMEAQSTigcAEwkHAJOJBgCTBAYAE4sFABMKBQATDAAA",
   "kwsAABOFBgBjhAYCEwwcAJM1HACzi7sAs2V8AWOEBRKTBaAAlxAAAOeAwK7jEAX+Y4hbATO1egFjCAUAbwBAATM1iQFjFgUA",
   "k4sKABMMCQCDKgoAAyWKACMkpPyDLMoAEw0MAJONCwAzZXwBYwAFCBM1HQATDf3/s42tQDMJqwGzNWkBM4W0ATMFtQBjBJUA",
   "szWVAGOSBQxjBpUBMzWVAW8AwAADJYT8MzWpAGMABQyTBaAAE4UJAJcQAADngIClEwoFAJMFoACXEAAA54CAqTOFqUATZQUD",
   "M4kqASMAqQCTCQoAM2W9AeMUBfgzBYsBMzZlAbOFdAGzhcUAY4SVADO2lQBjHgYGgyDBAwMkgQODJEEDAykBA4MpwQIDKoEC",
   "gypBAgMrAQKDK8EBAyyBAYMsQQEDLQEBgy3BABMBAQRngAAANyX1dBMFpf2TBSABlxAAAOeAQKU3JfV0EwWl/ZMFIAOXEAAA",
   "54AApDcl9XQTBaX9kwXwApcQAADngECiNyX1dBMFpf2TBTAElxAAAOeAgKEAAAAAAAAAAAAAAAAAAAAAAAAAABMBAf4jLhEA",
   "IyyBACMqkQAjKCEBIyYxASMkQQEjIlEBEwQBAgMmxQCDJoUAEzYWAJO2ZgAzdtYAYx4GcpOEBQADKQUAAyVJAWMSBQIDJQkA",
   "gyVJABMFFQCTlcUAM0W1ALeFN56ThZWbM0W1AJMFAAADJskAkwYAAG8AwAAzBuYAIybJABO3hQCTtxYAM/fnAGMMBwSThRUA",
   "ExfVAJO3FQAzRacAs4b2ABNXFQEzR6cAExVXADNF5QCTFwUBE3gXABPXhwHjHAj6Y3rmAAMnCQETBxcAIyjpAG/w3/ozBuZA",
   "IybJAG/wH/qDJYkAg6mEAAOqxACThRUAM+ZJASMkuQAjKqkAYwQGZIOqBAATBTAGk8UZALPlRQEjgKoAY4gFYpMFsAUTtjkA",
   "EzUaADN2xQCjgLoAYxwGYJMFIAcTxjkAM2ZGASOBugBjAgZgkwWwBRO2WQAzdsUAo4G6AGMYBl6TBYAGE8ZZADNmRgEjgroA",
   "Yw4GXJMFAAITtnkAM3bFAKOCugBjFAZckwUgAhPGeQAzZkYBI4O6AGMKBlqTBcAEE7aZADN2xQCjg7oAYxAGWpMFUAYTxpkA",
   "M2ZGASOEugBjBgZYkwVABhO2uQAzdsUAo4S6AGMcBlaTBXAGE8a5ADNmRgEjhboAYwIGVpO12QAzdbUAkwVQBqOFugBjGAVU",
   "EwUgB5PF2QCz5UUBI4aqAGOOBVITBQACo4aqAIMmCQCTBeAAEwdAABOFBAATBgAAkwcAAJcAAADngMC8EwYAAJMGAAA3FwAA",
   "EwfHyJM3xgETuBYAs3f4AGOEBwSzB6YAM7jHALOItgAziAgBYwZIATM4SAFvAIAAM7g3AWMICEwzCMcAA0gIALOH+gATBhYA",
   "I4AHAZM3FgCzhvYAb/Af+5MHxQEztacAM4alALM1tgAzdbUAYxYFSoMmyQATBxAAE4UEAJOFBwCTBwAAlwAAAOeAQLNjhkUB",
   "M7ZFAW8AgAAzNjUBYwQGRjOHqgCTB7ADEwYVAJM2FgCzhtUAIwD3AGOGRgGztkYBbwCAALM2NgFjjgZCM4fKAJMH0AYTBiUA",
   "szamALOG1QAjAPcAY4ZGAbO2RgFvAIAAszY2AWOIBkAzh8oAkwcAAhMGNQCzNqYAs4bVACMA9wBjhkYBs7ZGAW8AgACzNjYB",
   "Y4IGPjOHygCTByAFEwZFALM2pgCzhtUAIwD3AGOGRgGztkYBbwCAALM2NgFjjAY6M4fKAJMHUAYTBlUAszamALOG1QAjAPcA",
   "Y4ZGAbO2RgFvAIAAszY2AWOGBjgzh8oAkwdgBhMGZQCzNqYAs4bVACMA9wBjhkYBs7ZGAW8AgACzNjYBY4AGNjOHygCTB1AH",
   "EwZ1ALM2pgCzhtUAIwD3AGOGRgGztkYBbwCAALM2NgFjigYyM4fKAJMHMAcTBoUAszamALOG1QAjAPcAY4ZGAbO2RgFvAIAA",
   "szY2AWOEBjAzh8oAkwdQBhMGlQCzNqYAs4bVACMA9wBjhkYBs7ZGAW8AgACzNjYBY44GLDOHygCTB0AGEwalALM2pgCzhtUA",
   "IwD3AGOGRgGztkYBbwCAALM2NgFjiAYqM4bKAJMGAAIjANYAgyYJAZMHtQAztqcAM4bFABMHEAAThQQAk4UHAJMHAACXAAAA",
   "54BAk2OGRQEztkUBbwCAADM2NQFjBAYmM4eqAJMH0AUTBhUAkzYWALOG1QAjAPcAY4ZGAbO2RgFvAIAAszY2AWOOBiIzh8oA",
   "kwewAxMGJQCzNqYAs4bVACMA9wBjhkYBs7ZGAW8AgACzNjYBY4gGIDOHygCTB0AHEwY1ALM2pgCzhtUAIwD3AGOGRgGztkYB",
   "bwCAALM2NgFjggYeM4fKAJMHAAITBkUAszamALOG1QAjAPcAY4ZGAbO2RgFvAIAAszY2AWOMBhozh8oAkwcgAhMGVQCzNqYA",
   "s4bVACMA9wBjhkYBs7ZGAW8AgACzNjYBY4YGGDOHygCTB0AFEwZlALM2pgCzhtUAIwD3AGOGRgGztkYBbwCAALM2NgFjgAYW",
   "M4fKAJMHkAYTBnUAszamALOG1QAjAPcAY4ZGAbO2RgFvAIAAszY2AWOKBhIzh8oAkwcwBhMGhQCzNqYAs4bVACMA9wBjhkYB",
   "s7ZGAW8AgACzNjYBY4QGEDOHygCTB7AGEwaVALM2pgCzhtUAIwD3AGOGRgGztkYBbwCAALM2NgFjjgYMM4bKAJMGAAIjANYA",
   "gyaJAJMHpQAztqcAM4bFABMHEAAThQQAk4UHAJMHAACX8P//54AAdhMGAACTBgAANxcAABMHl8qTNxYBE7gWALN3+ABjhAcE",
   "swemADO4xwCziLYAM4gIAWMGSAEzOEgBbwCAADO4NwFjAggGMwjHAANICACzh/oAEwYWACOABwGTNxYAs4b2AG/wH/sTBhUB",
   "MzWmALOGpQCztbYAM3W1AGMQBQQTBQYAgyDBAQMkgQGDJEEBAykBAYMpwQADKoEAgypBABMBAQJngAAAN/XTDxMFtU6TBaAA",
   "lwAAAOeAwCk39dMPEwW1TpMFsAGXAAAA54AAKTcVgCQTBZUZkwUwAJcAAADngEAnEwEB9SMmEQojJIEKIyKRCiMgIQsjLjEJ",
   "IyxBCSMqUQkjKGEJIyZxCRMEAQsTiwYAEwoGAJOJBQCTCgUANxUAALcVAACDKwXeg6TF3gOphd6TtRsAEwWE9xMGCQCThgQA",
   "lwAAAOeAwB8jKgT2IygE9jcVAAADRUXfE3UVAGMGBQI3FQAAEwUF34MlRRIDJgUSIyq09rNltgAjKMT2Y4YFACMgBRIjIgUS",
   "E9XZAWMQBRKT1ekBE5YpADMFVgEzNsUAs4XFAGOUBRBjlAoAY5AJECMgVPcjJDT3IyYE9mNICw6zBWoBM7ZFAWMSBg5jFAoA",
   "Yx4LDCMoRPUjLGT1Iy4E9GMICwBj9roAY3SqAGOQCQwTChAAEwUE9pMFBPWX8P//54DAdbcVAACDpQXekwkFAGOABQITBQkA",
   "k4UEAJcAAADngIASY5YLAJcAAADngAASEwWE95cAAADngMAQNxUAAAMlRd8zdUUBYwoFAgMlRPeDJQT3NxYAABMGBt+DJkYS",
   "AycGErPGpgAzR7cAs2bXAGOGBgAjILYSIyKmEhOFCQCDIMEKAySBCoMkQQoDKQEKgynBCQMqgQmDKkEJAysBCYMrwQgTAQEL",
   "Z4AAADcVgCQTBZUZkwXw/5cAAADngEAKEwYFABMFAACTBwAAkwbwARMHEABjzAYCk5cXADNY1gCzGNcAE3gYALNn+AAzuLcA",
   "Ewj4/7N4GAEzeLgAM+WoALOHB0GThvb/49gG/GeAAAATBgAAY4AFApOW9QGT1vZBs/amABMVFQAzhsYAk9UVAOOUBf4TBQYA",
   "Z4AAAGeAAABngAAAZ4AAAGeAAABzABAAb/Df/3MAEABv8N//cwAQAG/w3/8iO20gTGFuZyBCbG9vZF07clttIEJhbGFuY2Ug",
   "AC4gTm8gb3ZlcmRyYWZ0LiJdAA=="
  ]
 },
 "c": {
  "sha256": "db57567e0cb93f8c2d76afed07862d2a1b503a95c0c8f1787df65e7ac539f4d1",
  "sourceSha256": "1e1f5329cb672a682feea636050987ba28481fa01e16635d407b1b63854abb00",
  "state": 960,
  "guard": 188,
  "always": 29360239,
  "code": [
   "FwQAABMEBDwjIKQAIyK0ABMFBACTBWAAFwYAABMGhjyTBgAQlwAAAOeAQAKTBQUAFwUAABMFBTuTCCAAcwAAAHMAUBBv8N/8",
   "EwEB/yMmEQAjJIEAIyKRAJMEBQADJUUBEwQGAGMSBQIDpQQAg6VEABMFFQCTlcUAM0W1ALeFN56ThZWbM0W1AIOlxAATBoAA",
   "YwwGBJMW1QAzxaYAk1YVAbPGpgATlVYAM0XVABMXBQGT9xYAk1aHAWOcBwBj/tUAg6YEAZOGFgAjqNQAbwBAAbOF1QBvAIAA",
   "s4XVQCOmtAATBvb/4xgG+oOlhACThRUAI6S0ACOqpAA3BgAAEwbGNhMFBACTBQAAlwAAAOeAgA0DpgQAkwUFAJMGQAATBQQA",
   "lwAAAOeAQA6TBQUANwYAABMG1jgTBQQAlwAAAOeAgAoDpsQAkwUFAJMGEAATBQQAlwAAAOeAQAuTBQUANwYAABMGZjoTBQQA",
   "lwAAAOeAgAcDpgQBkwUFAJMGEAATBQQAlwAAAOeAQAiTBQUANwYAABMGJjsTBQQAlwAAAOeAgAQDpoQAkwUFAJMGEAATBQQA",
   "lwAAAOeAQAU3BgAAEwa2N5MFBQATBQQAgyDBAAMkgQCDJEEAEwEBARcDAABnAIMAg0YGAGOMBgATBhYAMwe1AJOFFQAjANcA",
   "b/Cf/hOFBQBngAAAEwEB/SMmEQIjJIECIyKRAiMgIQMjLjEBIyxBASMqUQEjKGEBIyZxAROJBgCTCQYAE4QFAJMEBQATCwAA",
   "kwoRAJMLIQBjFAYAY3IrBZMFoAAThQkAlwAAAOeAgAkTCgUAkwWgAJcAAADngIANM4WpQLOFawETZQUDEwsbACOApQCTCQoA",
   "4xQK/G/wH/wzBYBAM4SEALMFYEGzimoBY4AFAgPGCgATBfX/k4r6/yMAxAATBBQAk4UVAOOUBf4zBaBAgyDBAgMkgQKDJEEC",
   "AykBAoMpwQEDKoEBgypBAQMrAQGDK8EAEwEBA2eAAAATBgUAEwUAAJMHAACTBvABEwcQAGPMBgKTlxcAM1jWALMY1wATeBgA",
   "s2f4ADO4twATCPj/s3gYATN4uAAz5agAs4cHQZOG9v/j2Ab8Z4AAABMGAABjgAUCk5b1AZPW9kGz9qYAExUVADOGxgCT1RUA",
   "45QF/hMFBgBngAAAY1tyW2ggIkxlZGdlciAALiBObyBvdmVyZHJhZnQuIl0AIjttIExhbmcgQ107clttIEJhbGFuY2UgADtt",
   "IFJlZnVzZWQgAF07dCAiVGljayAA"
  ]
 }
};
const IMAGES = {};
for (const [k, { code, guard, always, ...v }] of Object.entries(RAW)) {
  const bytes = Uint8Array.from(atob(code.join('')), (c) => c.charCodeAt(0)), broken = bytes.slice();
  if (sha256(bytes) !== v.sha256) throw new Error('the ' + k + ' program was changed');
  new DataView(broken.buffer).setInt32(guard, always, true);
  IMAGES[k] = { ...v, bytes }; IMAGES[k + '-bug'] = { ...v, bytes: broken };
}

// Generated by build.mjs from vendor/. cookie, copyright (c) 2012-2014 Roman Shtylman, (c) 2015 Douglas Christopher Wilson. MIT.
const COOKIE = {
v060(NAME) { const exports = {}; (function () {
'use strict';
exports.parse = parse;
exports.serialize = serialize;
var __toString = Object.prototype.toString
var fieldContentRegExp = /^[\u0009\u0020-\u007e\u0080-\u00ff]+$/;
function parse(str, options) {
  if (typeof str !== 'string') {
    throw new TypeError('argument str must be a string');
  }
  var obj = {}
  var opt = options || {};
  var dec = opt.decode || decode;
  var index = 0
  while (index < str.length) {
    var eqIdx = str.indexOf('=', index)
    if (eqIdx === -1) {
      break
    }
    var endIdx = str.indexOf(';', index)
    if (endIdx === -1) {
      endIdx = str.length
    } else if (endIdx < eqIdx) {
      index = str.lastIndexOf(';', eqIdx - 1) + 1
      continue
    }
    var key = str.slice(index, eqIdx).trim()
    if (undefined === obj[key]) {
      var val = str.slice(eqIdx + 1, endIdx).trim()
      if (val.charCodeAt(0) === 0x22) {
        val = val.slice(1, -1)
      }
      obj[key] = tryDecode(val, dec);
    }
    index = endIdx + 1
  }
  return obj;
}
function serialize(name, val, options) {
  var opt = options || {};
  var enc = opt.encode || encode;
  if (typeof enc !== 'function') {
    throw new TypeError('option encode is invalid');
  }
  if (!fieldContentRegExp.test(name)) {
    throw new TypeError('argument name is invalid');
  }
  var value = enc(val);
  if (value && !fieldContentRegExp.test(value)) {
    throw new TypeError('argument val is invalid');
  }
  var str = name + '=' + value;
  if (null != opt.maxAge) {
    var maxAge = opt.maxAge - 0;
    if (isNaN(maxAge) || !isFinite(maxAge)) {
      throw new TypeError('option maxAge is invalid')
    }
    str += '; Max-Age=' + Math.floor(maxAge);
  }
  if (opt.domain) {
    if (!fieldContentRegExp.test(opt.domain)) {
      throw new TypeError('option domain is invalid');
    }
    str += '; Domain=' + opt.domain;
  }
  if (opt.path) {
    if (!fieldContentRegExp.test(opt.path)) {
      throw new TypeError('option path is invalid');
    }
    str += '; Path=' + opt.path;
  }
  if (opt.expires) {
    var expires = opt.expires
    if (!isDate(expires) || isNaN(expires.valueOf())) {
      throw new TypeError('option expires is invalid');
    }
    str += '; Expires=' + expires.toUTCString()
  }
  if (opt.httpOnly) {
    str += '; HttpOnly';
  }
  if (opt.secure) {
    str += '; Secure';
  }
  if (opt.partitioned) {
    str += '; Partitioned'
  }
  if (opt.priority) {
    var priority = typeof opt.priority === 'string'
      ? opt.priority.toLowerCase()
      : opt.priority
    switch (priority) {
      case 'low':
        str += '; Priority=Low'
        break
      case 'medium':
        str += '; Priority=Medium'
        break
      case 'high':
        str += '; Priority=High'
        break
      default:
        throw new TypeError('option priority is invalid')
    }
  }
  if (opt.sameSite) {
    var sameSite = typeof opt.sameSite === 'string'
      ? opt.sameSite.toLowerCase() : opt.sameSite;
    switch (sameSite) {
      case true:
        str += '; SameSite=Strict';
        break;
      case 'lax':
        str += '; SameSite=Lax';
        break;
      case 'strict':
        str += '; SameSite=Strict';
        break;
      case 'none':
        str += '; SameSite=None';
        break;
      default:
        throw new TypeError('option sameSite is invalid');
    }
  }
  return str;
}
function decode (str) {
  return str.indexOf('%') !== -1
    ? decodeURIComponent(str)
    : str
}
function encode (val) {
  return encodeURIComponent(val)
}
function isDate (val) {
  return __toString.call(val) === '[object Date]' ||
    val instanceof Date
}
function tryDecode(str, decode) {
  try {
    return decode(str);
  } catch (e) {
    return str;
  }
}
}()); return exports; },
v070(NAME) { const exports = {}; (function () {
'use strict';
exports.parse = parse;
exports.serialize = serialize;
var __toString = Object.prototype.toString
var cookieNameRegExp = NAME || /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
var cookieValueRegExp = /^("?)[\u0021\u0023-\u002B\u002D-\u003A\u003C-\u005B\u005D-\u007E]*\1$/;
var domainValueRegExp = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;
var pathValueRegExp = /^[\u0020-\u003A\u003D-\u007E]*$/;
function parse(str, options) {
  if (typeof str !== 'string') {
    throw new TypeError('argument str must be a string');
  }
  var obj = {};
  var len = str.length;
  var max = len - 2;
  if (max < 0) return obj;
  var dec = (options && options.decode) || decode;
  var index = 0;
  var eqIdx = 0;
  var endIdx = 0;
  do {
    eqIdx = str.indexOf('=', index);
    if (eqIdx === -1) {
      break;
    }
    endIdx = str.indexOf(';', index);
    if (endIdx === -1) {
      endIdx = len;
    } else if (eqIdx > endIdx) {
      index = str.lastIndexOf(';', eqIdx - 1) + 1;
      continue;
    }
    var keyStartIdx = startIndex(str, index, eqIdx);
    var keyEndIdx = endIndex(str, eqIdx, keyStartIdx);
    var key = str.slice(keyStartIdx, keyEndIdx);
    if (undefined === obj[key]) {
      var valStartIdx = startIndex(str, eqIdx + 1, endIdx);
      var valEndIdx = endIndex(str, endIdx, valStartIdx);
      if (str.charCodeAt(valStartIdx) === 0x22 /* " */ && str.charCodeAt(valEndIdx - 1) === 0x22 /* " */) {
        valStartIdx++;
        valEndIdx--;
      }
      var val = str.slice(valStartIdx, valEndIdx);
      obj[key] = tryDecode(val, dec);
    }
    index = endIdx + 1
  } while (index < max);
  return obj;
}
function startIndex(str, index, max) {
  do {
    var code = str.charCodeAt(index);
    if (code !== 0x20 /*   */ && code !== 0x09 /* \t */) return index;
  } while (++index < max);
  return max;
}
function endIndex(str, index, min) {
  while (index > min) {
    var code = str.charCodeAt(--index);
    if (code !== 0x20 /*   */ && code !== 0x09 /* \t */) return index + 1;
  }
  return min;
}
function serialize(name, val, options) {
  var opt = options || {};
  var enc = opt.encode || encode;
  if (typeof enc !== 'function') {
    throw new TypeError('option encode is invalid');
  }
  if (!cookieNameRegExp.test(name)) {
    throw new TypeError('argument name is invalid');
  }
  var value = enc(val);
  if (value && !cookieValueRegExp.test(value)) {
    throw new TypeError('argument val is invalid');
  }
  var str = name + '=' + value;
  if (null != opt.maxAge) {
    var maxAge = opt.maxAge - 0;
    if (!isFinite(maxAge)) {
      throw new TypeError('option maxAge is invalid')
    }
    str += '; Max-Age=' + Math.floor(maxAge);
  }
  if (opt.domain) {
    if (!domainValueRegExp.test(opt.domain)) {
      throw new TypeError('option domain is invalid');
    }
    str += '; Domain=' + opt.domain;
  }
  if (opt.path) {
    if (!pathValueRegExp.test(opt.path)) {
      throw new TypeError('option path is invalid');
    }
    str += '; Path=' + opt.path;
  }
  if (opt.expires) {
    var expires = opt.expires
    if (!isDate(expires) || isNaN(expires.valueOf())) {
      throw new TypeError('option expires is invalid');
    }
    str += '; Expires=' + expires.toUTCString()
  }
  if (opt.httpOnly) {
    str += '; HttpOnly';
  }
  if (opt.secure) {
    str += '; Secure';
  }
  if (opt.partitioned) {
    str += '; Partitioned'
  }
  if (opt.priority) {
    var priority = typeof opt.priority === 'string'
      ? opt.priority.toLowerCase()
      : opt.priority
    switch (priority) {
      case 'low':
        str += '; Priority=Low'
        break
      case 'medium':
        str += '; Priority=Medium'
        break
      case 'high':
        str += '; Priority=High'
        break
      default:
        throw new TypeError('option priority is invalid')
    }
  }
  if (opt.sameSite) {
    var sameSite = typeof opt.sameSite === 'string'
      ? opt.sameSite.toLowerCase() : opt.sameSite;
    switch (sameSite) {
      case true:
        str += '; SameSite=Strict';
        break;
      case 'lax':
        str += '; SameSite=Lax';
        break;
      case 'strict':
        str += '; SameSite=Strict';
        break;
      case 'none':
        str += '; SameSite=None';
        break;
      default:
        throw new TypeError('option sameSite is invalid');
    }
  }
  return str;
}
function decode (str) {
  return str.indexOf('%') !== -1
    ? decodeURIComponent(str)
    : str
}
function encode (val) {
  return encodeURIComponent(val)
}
function isDate (val) {
  return __toString.call(val) === '[object Date]' ||
    val instanceof Date
}
function tryDecode(str, decode) {
  try {
    return decode(str);
  } catch (e) {
    return str;
  }
}
}()); return exports; },
meta: {"v060":{"version":"0.6.0","commit":"38323bad3aa04bce840103ff6075bc05cc0bf884","integrity":"sha512-U71cyTamuh1CRNCfpGY6to28lxvNwPG4Guz/EVjgf3Jmzv0vlDp1atT9eS5dDjMYHucpHbWns6Lwf3BKz6svdw==","fileSha256":"9fd02358eabdf6c27b388dfdff94061655620a352253bfc5b01ee4cc30ca36b5"},"v070":{"version":"0.7.0","commit":"ab057d6c06b94a7b1e3358e69a685ae49c97b627","integrity":"sha512-qCf+V4dtlNhSRXGAZatc1TasyFO6GjohcOul807YOb5ik3+kQSnb4d7iajeCL8QHaJ4uZEjCgiCJerKXwdRVlQ==","fileSha256":"678226d605804f875271c6a4a2a033b7d5d43271c436ee91645bdeadf9c898d9"}},
};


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
function cookieRule(lib, input) {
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

function prOptions(o) {
  const seed = Number(o.seed ?? 7);
  if (!Number.isInteger(seed) || seed < 0 || seed > 99999) throw new Error('seed must be a whole number from 0 to 99999');
  return { seed };
}

function prRun(options) {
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

function prChallenge(options, c) {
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


const TICKS = 8;
const FAULTS = { flip: 'flip one bit of its balance', oob: 'write outside its memory', spin: 'loop forever' };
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

class Fleet {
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

function fleetOptions(o) {
  const lang = String(o.lang ?? 'blood'), vms = Number(o.vms ?? 1000), spinners = Number(o.spinners ?? 10), seed = Number(o.seed ?? 7);
  if (!LABEL[lang]) throw new Error('--lang must be blood or c. zerolang and Rattle target native machines, not rv32i.');
  if (!Number.isInteger(vms) || vms < 20 || vms > 1000) throw new Error('vms must be a whole number from 20 to 1000');
  if (!Number.isInteger(spinners) || spinners < 0 || spinners > 50) throw new Error('spinners must be a whole percentage from 0 to 50');
  if (!Number.isInteger(seed) || seed < 0 || seed > 99999) throw new Error('seed must be a whole number from 0 to 99999');
  return { lang, vms, spinners, seed };
}

// Runs in steps so a browser can draw between ticks. Yields the fleet being run.
function* fleetRun(options) {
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

function fleetChallenge(options, c, onFleet) {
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


const SCHEMA = 'prove.receipt.v1';
const KEYS = ['lane', 'seed', 'claim', 'target', 'baseResult', 'headResult', 'blindedControls', 'tested', 'limitations'];
const digestOf = (r) => sha256(canonical({ schema: SCHEMA, ...Object.fromEntries(KEYS.map((k) => [k, r[k]])) }));

const statusOf = (r) => {
  const ran = r.headResult.verdict === 'PASS' && r.baseResult.verdict === (r.lane === 'pr' ? 'FAIL' : 'PASS') && r.blindedControls.length > 0 && r.blindedControls.every((c) => c.caught);
  return !ran ? 'FAIL' : r.challenges.some((c) => c.upheld) ? 'CHALLENGED' : 'PASS';
};

// The receipt's own screen: at most 220 bytes of COSM/2, with no HTML, CSS or script in it.
function cardFor(r) {
  const caught = r.blindedControls.filter((c) => c.caught).length, title = r.target.name.replace(/[^\x20-\x7e]|["\\]/g, '').slice(0, 34);
  const pair = r.lane === 'pr' ? `m Before ${r.baseResult.verdict};m After ${r.headResult.verdict}` : `m Right ${r.headResult.correct}/${r.headResult.healthy};m Looping ${r.headResult.spinners}`;
  const wire = `c[r[h "${title}";m Status ${statusOf(r)}];r[${pair}];r[m Controls ${caught}/${r.blindedControls.length};m Challenges ${r.challenges.length}];b #challenge "Challenge this result" s]`;
  parseCOSM(wire);
  if (wire.length > 220) throw new Error('card is over 220 bytes');
  return wire;
}

const finish = (r) => { r.status = statusOf(r); r.cosm2Wire = cardFor(r); return r; };

function makeReceipt(body, prefix) {
  const digest = digestOf(body);
  const { lane, target, baseResult, headResult, blindedControls, ...rest } = body;
  return finish({
    schema: SCHEMA, id: prefix + '-' + digest.slice(0, 10), lane, status: '', target, baseResult, headResult, blindedControls, cosm2Wire: '', ...rest,
    digest, engine: { name: 'prove', sha256: ENGINE_SHA256 }, firstlight: { ...FIRSTLIGHT }, challenges: [],
  });
}

const prefixFor = (lane, o) => (lane === 'pr' ? `pr-cookie-${o.seed}` : `fleet-${o.lang}-${o.vms}-${o.spinners}-${o.seed}`);

function runPr(o = {}) { return makeReceipt(prRun(o).body, prefixFor('pr', prOptions(o))); }

function* runFleetSteps(o = {}) {
  const { body, live } = yield* fleetRun(o);
  return { receipt: makeReceipt(body, prefixFor('fleet', fleetOptions(o))), live };
}
function runFleet(o = {}) {
  const it = runFleetSteps(o);
  for (;;) { const s = it.next(); if (s.done) return s.value.receipt; }
}

const optionsOf = (r) => (r.lane === 'pr' ? { seed: r.seed } : { lang: r.target.lang, vms: r.target.vms, spinners: r.target.spinnersPercent, seed: r.seed });
const isRepo = (r) => r.lane === 'pr' && r.target.kind === 'repo';

// Runs the challenge for real and returns a new receipt. The original evidence never changes.
function challenge(r, input, onFleet) {
  if (isRepo(r)) throw new Error('challenge a repo receipt by adding your case to its check and running prove pr again');
  const result = r.lane === 'pr' ? prChallenge(optionsOf(r), input) : fleetChallenge(optionsOf(r), input, onFleet);
  return finish({ ...r, challenges: [...r.challenges, result] });
}
const inputOf = ({ upheld, contained, finding, ...input }) => input;

// A receipt link holds only the settings and the challenges. Opening it runs everything again.
function linkFor(r) {
  const x = r.challenges.length ? '?x=' + encodeURIComponent(JSON.stringify(r.challenges.map(inputOf))) : '';
  return r.id + x;
}
function parseLink(link) {
  const [id, query = ''] = link.split('?');
  const p = /^pr-cookie-(\d{1,5})-([0-9a-f]{10})$/.exec(id), f = /^fleet-(blood|c)-(\d{2,4})-(\d{1,2})-(\d{1,5})-([0-9a-f]{10})$/.exec(id);
  if (!p && !f) throw new Error('that is not a receipt this page can run again');
  const challenges = JSON.parse(new URLSearchParams(query).get('x') || '[]');
  if (!Array.isArray(challenges) || challenges.length > 8) throw new Error('a link can carry up to 8 challenges');
  return { id, lane: p ? 'pr' : 'fleet', options: p ? { seed: +p[1] } : { lang: f[1], vms: +f[2], spinners: +f[3], seed: +f[4] }, challenges };
}
function openLink(link) {
  const l = parseLink(link);
  let r = l.lane === 'pr' ? runPr(l.options) : runFleet(l.options);
  if (r.id !== l.id) throw new Error(`this link does not match what the engine finds now (${r.id})`);
  for (const c of l.challenges) r = challenge(r, c);
  return r;
}

// Checks a receipt without trusting it. `replay` runs the work again and compares.
function verify(r, { replay = true } = {}) {
  const checks = [], add = (name, ok, note = '') => { checks.push({ name, ok: !!ok, note }); return ok; };
  try {
    const shape = r && r.schema === SCHEMA && typeof r.id === 'string' && ['pr', 'fleet'].includes(r.lane) && ['blindedControls', 'limitations', 'tested', 'challenges'].every((k) => Array.isArray(r[k])) && r.target && r.baseResult && r.headResult && r.firstlight && typeof r.cosm2Wire === 'string';
    if (!add('schema is ' + SCHEMA, shape)) return { ok: false, checks };
    add('evidence matches its digest and id', digestOf(r) === r.digest && r.id.endsWith('-' + r.digest.slice(0, 10)));
    add('base and head results are as claimed', r.headResult.verdict === 'PASS' && r.baseResult.verdict === (r.lane === 'pr' ? 'FAIL' : 'PASS'));
    const caught = r.blindedControls.filter((c) => c.caught === true).length;
    add('every broken copy was caught', caught > 0 && caught === r.blindedControls.length, `${caught}/${r.blindedControls.length}`);
    add('it says what was not tested', r.limitations.length > 0);
    add('COSM/2 parser is the pinned 2,471 bytes', sha256('export ' + parseCOSM.toString()) === PARSER_SHA256);
    let parsed = false; try { parsed = !!parseCOSM(r.cosm2Wire).root; } catch {}
    add('card parses and is 220 bytes or less', parsed && r.cosm2Wire.length <= 220, r.cosm2Wire.length + ' bytes');
    add('card and status match the evidence', r.cosm2Wire === cardFor(r) && r.status === statusOf(r));
    let challenges = r.challenges;
    if (replay && !isRepo(r)) {
      const again = r.lane === 'pr' ? runPr(optionsOf(r)) : runFleet(optionsOf(r));
      add('running it again gives the same evidence', again.digest === r.digest);
      challenges = r.challenges.map((c) => challenge(again, inputOf(c)).challenges[0]);
      add('running the challenges again gives the same findings', canonical(challenges) === canonical(r.challenges));
    }
    const open = challenges.filter((c) => c.upheld).length;
    add('no challenge stands against it', open === 0, open ? `${open} unresolved` : `${challenges.length} tried`);
  } catch (e) { add('receipt could be read', false, e.message); }
  return { ok: checks.every((c) => c.ok), checks };
}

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
