/* rv32i has no multiply or divide, so compilers call these. Both languages share them. */
typedef unsigned u;
u __udivsi3(u n, u d) { u q = 0, r = 0; for (int i = 31; i >= 0; i--) { r = (r << 1) | ((n >> i) & 1); if (r >= d) { r -= d; q |= 1u << i; } } return q; }
u __umodsi3(u n, u d) { u r = 0; for (int i = 31; i >= 0; i--) { r = (r << 1) | ((n >> i) & 1); if (r >= d) r -= d; } return r; }
u __mulsi3(u a, u b) { u r = 0; while (b) { if (b & 1) r += a; a <<= 1; b >>= 1; } return r; }
void *memcpy(void *d, const void *s, u n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, u n) { char *a = d; while (n--) *a++ = c; return d; }
void *memmove(void *d, const void *s, u n) { char *a = d; const char *b = s; if (a < b) while (n--) *a++ = *b++; else while (n--) a[n] = b[n]; return d; }
