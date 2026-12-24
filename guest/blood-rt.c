/* Blood's export boundary on bare metal. The guest allocates nothing and has one thread, so enter,
   leave and the arena are empty. Blood's safety traps stay real: each one stops that computer. */
typedef unsigned long long u64;
void *__blood_arena_base; u64 __blood_arena_wm; u64 __blood_rt_tls[64] __attribute__((aligned(16)));
void __blood_export_enter(void *f, void *o, u64 w) {}
void __blood_export_leave(void *f) {}
void __blood_arena_restore(u64 w) {}
void __blood_arena_foreign_exit(void) {}
#define TRAP(n) _Noreturn void __blood_trap_##n##_id(unsigned f, unsigned e) { for (;;) __asm__("ebreak"); }
TRAP(bounds_check) TRAP(integer_overflow) TRAP(assertion_failed)
