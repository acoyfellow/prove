/* state: [id, seed, tick, balance, refused, rng] */
typedef unsigned u32; typedef unsigned char u8;

static u32 put(u8 *o, u32 n, const char *s) { while (*s) o[n++] = *s++; return n; }

static u32 num(u8 *o, u32 n, u32 v, u32 min) {
  u8 d[10]; u32 k = 0;
  while (v || k < min) { d[k++] = 48 + v % 10; v /= 10; }
  while (k) o[n++] = d[--k];
  return n;
}

u32 step(u32 *s, u32 slen, u8 *o, u32 cap) {
  (void)slen; (void)cap;
  if (!s[5]) s[5] = (s[0] + 1) ^ (s[1] << 12) ^ 0x9e3779b9u;
  u32 x = s[5];
  for (int i = 0; i < 8; i++) {
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    u32 amt = (x >> 8) & 255;
    if (x & 1) s[3] += amt;
#ifndef BUG
    else if (amt > s[3]) s[4]++;
#endif
    else s[3] -= amt;
  }
  s[5] = x; s[2]++;
  u32 n = put(o, 0, "c[r[h \"Ledger "); n = num(o, n, s[0], 4);
  n = put(o, n, "\";m Lang C];r[m Balance "); n = num(o, n, s[3], 1);
  n = put(o, n, ";m Refused "); n = num(o, n, s[4], 1);
  n = put(o, n, "];t \"Tick "); n = num(o, n, s[2], 1);
  return put(o, n, ". No overdraft.\"]");
}
