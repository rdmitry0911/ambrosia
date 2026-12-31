/*
 * isv0: a QEMU TCG plugin that lists the guest's device-register accesses
 * that a hardware accelerator gets without a syndrome (ISV=0): load and store
 * pairs, SIMD&FP registers, pre- and post-indexed forms, exclusives, atomics
 * and SIMD structure loads and stores. Under KVM, stock QEMU injects an abort
 * for each; under HVF it stops. Under TCG every access is emulated, so this
 * finds them before either.
 *
 *   clang -O2 -shared -fPIC -undefined dynamic_lookup \
 *     -I/opt/homebrew/include -I/opt/homebrew/include/glib-2.0 \
 *     -I/opt/homebrew/lib/glib-2.0/include -o libisv0.dylib isv0-plugin.c
 *   qemu-system-aarch64 ... -plugin ./libisv0.dylib,out=isv0.txt
 *
 * Each site is logged as the guest first makes such an access to I/O (pc,
 * instruction, physical address, load or store), and at exit with its count.
 */
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

struct site {
    uint64_t pc;
    uint64_t pa;
    uint64_t count;
    uint32_t insn;
    uint32_t used;
};

#define NSITES (1u << 22)
static struct site *sites;
static unsigned nused;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static FILE *out;

/* Whether an AArch64 load or store comes without a syndrome. */
static const char *isv0_class(uint32_t i)
{
    if ((i & 0x0a000000) != 0x08000000)
        return NULL; /* not a load or store */
    if ((i & 0x3a000000) == 0x28000000)
        return "pair";
    if ((i & 0x3a000000) == 0x38000000) { /* one register */
        if (i & (1u << 26))
            return "simd";
        if (i & (1u << 24))
            return NULL; /* unsigned offset */
        unsigned op = (i >> 10) & 3;
        if (i & (1u << 21))
            return op == 2 ? NULL : op == 0 ? "atomic" : "pac";
        return op == 1 ? "post" : op == 3 ? "pre" : NULL;
    }
    if ((i & 0x3f000000) == 0x08000000) /* exclusive or ordered */
        return (i & (1u << 23)) && !(i & (1u << 21)) ? NULL : "exclusive";
    if ((i & 0xbe000000) == 0x0c000000)
        return "structure";
    return NULL;
}

static struct site *intern(uint64_t pc, uint32_t insn)
{
    uint64_t h = (pc ^ ((uint64_t)insn << 17)) * 0x9e3779b97f4a7c15ull;
    for (unsigned n = 0; n < 64; n++) {
        struct site *s = &sites[(h >> 40) + n & (NSITES - 1)];
        if (s->used && s->pc == pc && s->insn == insn)
            return s;
        if (!s->used) {
            if (nused >= NSITES / 2)
                return NULL;
            s->used = 1;
            s->pc = pc;
            s->insn = insn;
            nused++;
            return s;
        }
    }
    return NULL;
}

static void mem(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *udata)
{
    struct qemu_plugin_hwaddr *hw = qemu_plugin_get_hwaddr(info, vaddr);
    if (!hw || !qemu_plugin_hwaddr_is_io(hw))
        return;
    struct site *s = udata;
    pthread_mutex_lock(&lock);
    if (!s->count++) {
        s->pa = qemu_plugin_hwaddr_phys_addr(hw);
        fprintf(out, "new %016" PRIx64 " %08x %-9s %s pa %010" PRIx64 " vcpu %u\n", s->pc, s->insn,
                isv0_class(s->insn), qemu_plugin_mem_is_store(info) ? "st" : "ld", s->pa, vcpu);
        fflush(out);
    }
    pthread_mutex_unlock(&lock);
}

static void tb_trans(struct qemu_plugin_tb *tb, void *udata)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint32_t op;
        if (qemu_plugin_insn_data(insn, &op, sizeof op) != sizeof op || !isv0_class(op))
            continue;
        pthread_mutex_lock(&lock);
        struct site *s = intern(qemu_plugin_insn_vaddr(insn), op);
        pthread_mutex_unlock(&lock);
        if (s)
            qemu_plugin_register_vcpu_mem_cb(insn, mem, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, s);
    }
}

static void at_exit(void *p)
{
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < NSITES; i++)
        if (sites[i].used && sites[i].count)
            fprintf(out, "end %016" PRIx64 " %08x %-9s pa %010" PRIx64 " count %" PRIu64 "\n", sites[i].pc,
                    sites[i].insn, isv0_class(sites[i].insn), sites[i].pa, sites[i].count);
    fprintf(out, "done, %u candidate instructions translated\n", nused);
    fclose(out);
    pthread_mutex_unlock(&lock);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc,
                                           char **argv)
{
    const char *path = "isv0.txt";
    for (int i = 0; i < argc; i++)
        if (!strncmp(argv[i], "out=", 4))
            path = argv[i] + 4;
    out = fopen(path, "w");
    sites = calloc(NSITES, sizeof *sites);
    if (!out || !sites)
        return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    return 0;
}
