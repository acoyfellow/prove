// One tiny computer: 32 registers, 16 KB of its own memory, and the RV32I instruction set.
export const RAM = 16384;
export const QUANTUM = 20000; // the most instructions one computer may use in one tick

export class Computer {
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

export const SPINNER = { bytes: new Uint8Array([0x6f, 0, 0, 0]), state: 0 }; // j . (loops forever)
