// VirtPlatform, the CPU_ON part: starts the other CPUs on the boot CPU's pointer authentication
// keys, which Virtualization.framework's hypervisor does for a vmapple guest
// and a stock VMM (QEMU's, KVM's PSCI) doesn't.
//
// XNU on vmapple never writes the key registers: the kernel and every
// process run on the keys the firmware left on the boot CPU. It starts the
// other CPUs through PSCI CPU_ON, and a CPU the VMM starts has its keys reset,
// so it panics on its first authenticated return, of a pointer the boot CPU
// signed. The configuration redirects AppleVirtualPlatform's `_smc_call`, the
// `hvc #0; ret` every PSCI call goes through, here (`Kernel > Redirect`). For
// CPU_ON this records the caller's keys, the entry point and the context in a
// block, and starts the CPU at `cpu_on_keys_entry` instead, with the block's
// physical address as its context: that sets the keys with the MMU still off
// and goes on to the kernel's entry with its context. Every other call goes
// to the hypervisor as it would.
//
// It must be in place before the kernel starts its CPUs: the kext is in the
// Boot KC (`Early`).

#include <stdint.h>

extern "C" {
uint64_t ml_static_vtop(uint64_t vaddr);
void *IOMallocContiguous(unsigned long size, unsigned long alignment, uint64_t *physical);
void cpu_on_keys_entry(void);
}

namespace {

constexpr uint32_t CPU_ON_32 = 0x84000003;
constexpr uint64_t CPU_ON_64 = 0xc4000003;

// What a starting CPU reads with its MMU off: the ten key halves, in the
// order of the registers, then the kernel's entry and context.
struct alignas(128) Start {
    uint64_t keys[10];
    uint64_t entry;
    uint64_t context;
};


#define KEY(name, out) __asm__ volatile("mrs %0, " name : "=r"(out))

void read_keys(uint64_t *k)
{
    KEY("S3_0_C2_C1_0", k[0]); // APIAKeyLo_EL1
    KEY("S3_0_C2_C1_1", k[1]); // APIAKeyHi_EL1
    KEY("S3_0_C2_C1_2", k[2]); // APIBKeyLo_EL1
    KEY("S3_0_C2_C1_3", k[3]); // APIBKeyHi_EL1
    KEY("S3_0_C2_C2_0", k[4]); // APDAKeyLo_EL1
    KEY("S3_0_C2_C2_1", k[5]); // APDAKeyHi_EL1
    KEY("S3_0_C2_C2_2", k[6]); // APDBKeyLo_EL1
    KEY("S3_0_C2_C2_3", k[7]); // APDBKeyHi_EL1
    KEY("S3_0_C2_C3_0", k[8]); // APGAKeyLo_EL1
    KEY("S3_0_C2_C3_1", k[9]); // APGAKeyHi_EL1
}

// Cleans the block to the point of coherency, where the starting CPU reads
// it with its caches off.
void clean(const void *p, uint64_t len)
{
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t line = 4ull << ((ctr >> 16) & 0xf);
    uint64_t a = (uint64_t)p & ~(line - 1);
    for (; a < (uint64_t)p + len; a += line)
        __asm__ volatile("dc cvac, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

} // namespace

// The entry the starting CPU begins at, physical, its MMU off, with x0 at its
// block.
__asm__(
    "    .text\n"
    "    .globl _cpu_on_keys_entry\n"
    "    .p2align 2\n"
    "_cpu_on_keys_entry:\n"
    "    ldp x1, x2, [x0, #0]\n"
    "    msr S3_0_C2_C1_0, x1\n"
    "    msr S3_0_C2_C1_1, x2\n"
    "    ldp x1, x2, [x0, #16]\n"
    "    msr S3_0_C2_C1_2, x1\n"
    "    msr S3_0_C2_C1_3, x2\n"
    "    ldp x1, x2, [x0, #32]\n"
    "    msr S3_0_C2_C2_0, x1\n"
    "    msr S3_0_C2_C2_1, x2\n"
    "    ldp x1, x2, [x0, #48]\n"
    "    msr S3_0_C2_C2_2, x1\n"
    "    msr S3_0_C2_C2_3, x2\n"
    "    ldp x1, x2, [x0, #64]\n"
    "    msr S3_0_C2_C3_0, x1\n"
    "    msr S3_0_C2_C3_1, x2\n"
    "    isb\n"
    "    ldp x1, x0, [x0, #80]\n"
    "    br x1\n");

// AppleVirtualPlatform's smc_call(function, a1, a2, a3), the PSCI call.
extern "C" __attribute__((visibility("default"))) uint64_t cpu_on_keys_call(uint64_t fn, uint64_t a1,
                                                                            uint64_t a2, uint64_t a3)
{
    if (fn == CPU_ON_64 || (uint32_t)fn == CPU_ON_32) {
        // A block per call, from the heap: the kext has no __DATA, which the
        // Boot KC's tails have no room for. XNU starts each CPU once a boot,
        // and again on wake, so the blocks are never freed.
        uint64_t pa = 0;
        Start *s = (Start *)IOMallocContiguous(sizeof(Start), alignof(Start), &pa);
        if (s && pa) {
            read_keys(s->keys);
            s->entry = a2;
            s->context = a3;
            clean(s, sizeof *s);
            // The entry's address, not its signed function pointer.
            a2 = ml_static_vtop((uint64_t)__builtin_ptrauth_strip((void *)&cpu_on_keys_entry, 0));
            a3 = pa;
        }
    }
    register uint64_t x0 __asm__("x0") = fn;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    __asm__ volatile("hvc #0"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                     :
                     : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                       "x16", "x17", "memory");
    return x0;
}

