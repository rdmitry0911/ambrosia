// VirtPlatform, the AES part: the AES engine of Virtualization.framework's machine, in
// software, for a machine that has none, such as QEMU's stock `virt`.
//
// macOS 26 sends the engine commands as it mounts its volumes, through
// AppleS8000AESAccelerator, which drives it at the device tree's `aes` node.
// On `virt` that node points at two 16 KiB blocks of RAM the firmware keeps
// (machine.rs, `aes_regs`), set up as QEMU's vmapple engine resets its
// registers. The firmware's configuration sends the driver's one write to the
// command FIFO, AppleS8000AESAccelerator::_push_command, here
// (`Kernel > Redirect`), and this kext does what QEMU's engine
// (hw/vmapple/aes.c) does with each word, with the same built-in keys. Every
// other register the driver reads or writes is the RAM: the status registers
// this keeps up to date, and the interrupt enable it reads.
//
// It must run before user space, so the configuration places it in the Boot
// KC (`Early`). It has no data segment: its state lives in the register
// block, past the registers, and its parameters at the block's end.

#include <mach/kmod.h>
#include <stdint.h>

#include "aes.h"

extern "C" {
unsigned int ml_phys_read_word_64(uint64_t paddr);
void ml_phys_write_word_64(uint64_t paddr, unsigned int data);
}

namespace {

// Registers, as 32-bit word indexes in the first block.
enum : unsigned {
    REG_IRQ_STATUS = 0x18 / 4,
    REG_FLAG_INFO = 0x30 / 4,
    // The state: past the registers QEMU's engine has.
    ST = 0x1000 / 4,
    ST_FIFO = ST,                 // 9 words
    ST_FIFO_IDX = ST + 9,
    ST_KEY_LEN = ST + 10,         // 2 contexts
    ST_KEY = ST + 12,             // 2 x 8 words
    ST_IV = ST + 28,              // 4 x 4 words
    ST_BLOCK_MODE = ST + 44,      // 0 ECB, 1 CBC
    ST_ENCRYPT = ST + 45,
    // A log of the commands, for debugging: 8 words an entry, 256 entries
    // in the second block, the count before it.
    LOG_COUNT = 0x3fe0 / 4,
    LOG = 0x4000 / 4,
    // The firmware's parameters.
    PARAM_GICD = 0x3ff0 / 4,      // 64 bits
    PARAM_INTID = 0x3ff8 / 4,
};

void log_entry(volatile uint32_t *r, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e,
               uint32_t f, uint32_t g, uint32_t h)
{
    uint32_t n = r[LOG_COUNT];
    volatile uint32_t *x = r + LOG + 8 * (n % 256);
    x[0] = a; x[1] = b; x[2] = c; x[3] = d; x[4] = e; x[5] = f; x[6] = g; x[7] = h;
    r[LOG_COUNT] = n + 1;
}

uint32_t word_of(const uint8_t *b) { return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24; }

constexpr unsigned MAX_FIFO = 9;
constexpr uint32_t IRQ_INVALID_CMD = 1u << 2;
constexpr uint32_t IRQ_FLAG = 1u << 5;

// Where the driver keeps its mapping of the registers
// (AppleS8000AESAccelerator, at +0x178 on 26.x).
constexpr unsigned SELF_REGS = 0x178;

struct Engine {
    volatile uint32_t *r;
    uint32_t irq;
};

uint32_t get(Engine &e, unsigned i) { return e.r[i]; }
void set(Engine &e, unsigned i, uint32_t v) { e.r[i] = v; }

// Bytes of words as the engine's memcpy from its FIFO takes them.
void bytes_of(Engine &e, unsigned at, unsigned n, uint8_t *out)
{
    for (unsigned i = 0; i < n / 4; i++) {
        uint32_t w = get(e, at + i);
        out[4 * i] = (uint8_t)w;
        out[4 * i + 1] = (uint8_t)(w >> 8);
        out[4 * i + 2] = (uint8_t)(w >> 16);
        out[4 * i + 3] = (uint8_t)(w >> 24);
    }
}

void phys_read(uint64_t pa, uint8_t *b)
{
    for (unsigned i = 0; i < 16; i += 4) {
        uint32_t w = ml_phys_read_word_64(pa + i);
        b[i] = (uint8_t)w;
        b[i + 1] = (uint8_t)(w >> 8);
        b[i + 2] = (uint8_t)(w >> 16);
        b[i + 3] = (uint8_t)(w >> 24);
    }
}

void phys_write(uint64_t pa, const uint8_t *b)
{
    for (unsigned i = 0; i < 16; i += 4) {
        ml_phys_write_word_64(pa + i, (uint32_t)b[i] | (uint32_t)b[i + 1] << 8 |
                                          (uint32_t)b[i + 2] << 16 | (uint32_t)b[i + 3] << 24);
    }
}

bool has_payload(Engine &e, uint32_t elems) { return get(e, ST_FIFO_IDX) >= elems + 1; }

bool cmd_key(Engine &e)
{
    static const uint32_t key_lens[4] = {16, 24, 32, 64};
    uint32_t cmd = get(e, ST_FIFO);
    uint32_t select = (cmd >> 24) & 7;
    uint32_t ctxt = (cmd >> 27) & 1;
    uint32_t mode = (cmd >> 16) & 3;
    if (mode > 1)
        return false;
    set(e, ST_BLOCK_MODE, mode);
    set(e, ST_ENCRYPT, (cmd >> 20) & 1);
    uint32_t len = key_lens[(cmd >> 22) & 3];
    if (select) {
        // QEMU's built-in keys: 1, 2 and 3 are 32 bytes, the first the
        // index; the others have no length, which a data command refuses.
        uint32_t builtin = select <= 3 ? 32 : 0;
        set(e, ST_KEY_LEN + ctxt, builtin);
        for (unsigned i = 0; i < 8; i++)
            set(e, ST_KEY + 8 * ctxt + i, i == 0 && builtin ? select : 0);
        return true;
    }
    if (len > 32)
        return false;
    if (!has_payload(e, len / 4))
        return false;
    for (unsigned i = 0; i < 8; i++)
        set(e, ST_KEY + 8 * ctxt + i, i < len / 4 ? get(e, ST_FIFO + 1 + i) : 0);
    set(e, ST_KEY_LEN + ctxt, len);
    return true;
}

// QEMU's IV context: the bits of its mask (27-28) shifted by 26.
uint32_t iv_ctxt(uint32_t cmd) { return ((cmd & (3u << 27)) >> 26) & 3; }

bool cmd_iv(Engine &e)
{
    uint32_t ctxt = iv_ctxt(get(e, ST_FIFO));
    if (!has_payload(e, 4))
        return false;
    for (unsigned i = 0; i < 4; i++)
        set(e, ST_IV + 4 * ctxt + i, get(e, ST_FIFO + 1 + i));
    return true;
}

bool cmd_data(Engine &e)
{
    uint32_t cmd = get(e, ST_FIFO);
    uint32_t ctxt_key = (cmd >> 27) & 1;
    uint32_t len = cmd & 0xffffff;
    if (!has_payload(e, 3))
        return false;
    uint64_t hi = get(e, ST_FIFO + 1);
    uint64_t src = get(e, ST_FIFO + 2) | ((hi << 16) & 0xffff00000000ull);
    uint64_t dst = get(e, ST_FIFO + 3) | ((hi << 32) & 0xffff00000000ull);
    uint8_t key[32];
    uint32_t key_len = get(e, ST_KEY_LEN + ctxt_key);
    struct aes_key k;
    if (key_len > 32)
        return false;
    bytes_of(e, ST_KEY + 8 * ctxt_key, key_len, key);
    if (aes_expand(&k, key, key_len) != 0)
        return false;
    uint8_t iv[16], b[16], c[16], first_in[4] = {0}, first_out[4] = {0};
    bytes_of(e, ST_IV, 16, iv);    // QEMU always takes IV context 0
    bool cbc = get(e, ST_BLOCK_MODE) == 1, enc = get(e, ST_ENCRYPT) != 0;
    for (uint32_t off = 0; off + 16 <= len; off += 16) {
        phys_read(src + off, b);
        if (enc) {
            if (cbc)
                for (unsigned i = 0; i < 16; i++)
                    b[i] ^= iv[i];
            aes_encrypt(&k, b);
            if (cbc)
                for (unsigned i = 0; i < 16; i++)
                    iv[i] = b[i];
        } else {
            for (unsigned i = 0; i < 16; i++)
                c[i] = b[i];
            aes_decrypt(&k, b);
            if (cbc)
                for (unsigned i = 0; i < 16; i++) {
                    b[i] ^= iv[i];
                    iv[i] = c[i];
                }
        }
        if (off == 0)
            for (unsigned i = 0; i < 4; i++) {
                first_in[i] = enc ? (cbc ? 0 : 0) : c[i];
                first_out[i] = b[i];
            }
        phys_write(dst + off, b);
    }
    log_entry(e.r, cmd, get(e, ST_FIFO + 1), (uint32_t)src, (uint32_t)dst, key_len | (cbc << 8) | (enc << 9),
              get(e, ST_KEY + 8 * ctxt_key), word_of(first_in), word_of(first_out));
    return true;
}

bool cmd_store_iv(Engine &e)
{
    uint32_t cmd = get(e, ST_FIFO);
    uint32_t ctxt = iv_ctxt(cmd);
    if (!has_payload(e, 1))
        return false;
    uint64_t addr = get(e, ST_FIFO + 1) | (((uint64_t)cmd << 32) & 0xff00000000ull);
    uint8_t iv[16];
    bytes_of(e, ST_IV + 4 * ctxt, 16, iv);
    phys_write(addr, iv);
    return true;
}

bool cmd_flag(Engine &e)
{
    uint32_t cmd = get(e, ST_FIFO);
    if (cmd & (1u << 27))
        e.irq |= IRQ_FLAG;
    set(e, REG_FLAG_INFO, cmd & 0xff);
    return true;
}

void fifo_process(Engine &e)
{
    if (!get(e, ST_FIFO_IDX))
        return;
    bool ok = false;
    if ((get(e, ST_FIFO) >> 28) != 5)
        log_entry(e.r, get(e, ST_FIFO), get(e, ST_FIFO_IDX), get(e, ST_FIFO + 1), get(e, ST_FIFO + 2),
                  get(e, ST_FIFO + 3), get(e, ST_FIFO + 4), 0, 0xffffffff);
    switch (get(e, ST_FIFO) >> 28) {
    case 1: ok = cmd_key(e); break;
    case 2: ok = cmd_iv(e); break;
    case 5: ok = cmd_data(e); break;
    case 6: ok = cmd_store_iv(e); break;
    case 8: ok = cmd_flag(e); break;
    default: e.irq |= IRQ_INVALID_CMD; break;
    }
    if (ok)
        set(e, ST_FIFO_IDX, 0);
}

} // namespace

// AppleS8000AESAccelerator::_push_command(void *cmds, unsigned len), which
// writes each 32-bit word of `cmds` to the FIFO register.
extern "C" __attribute__((visibility("default"))) void softaes_push(void *self, const uint32_t *cmds,
                                                                    uint32_t len)
{
    Engine e = {*(volatile uint32_t *const *)((const char *)self + SELF_REGS), 0};
    if (!e.r)
        return;
    for (uint32_t i = 0; i < len / 4; i++) {
        uint32_t idx = get(e, ST_FIFO_IDX);
        if (idx < MAX_FIFO) {
            set(e, ST_FIFO + idx, cmds[i]);
            set(e, ST_FIFO_IDX, idx + 1);
        }
        fifo_process(e);
    }
    if (e.irq) {
        // The driver clears the status by writing back what it read, which
        // RAM doesn't do: each push states the status afresh. The interrupt
        // is raised at once; the driver's handler runs on its work loop once
        // it sleeps on the command it pushed, with the interrupt enabled.
        set(e, REG_IRQ_STATUS, e.irq);
        uint64_t gicd = get(e, PARAM_GICD) | (uint64_t)get(e, PARAM_GICD + 1) << 32;
        uint32_t intid = get(e, PARAM_INTID);
        if (gicd && intid >= 32)
            ml_phys_write_word_64(gicd + 0x200 + 4 * (intid / 32), 1u << (intid % 32));
    }
}

extern "C" {
static kern_return_t virt_platform_start(kmod_info_t *, void *) { return KERN_SUCCESS; }
static kern_return_t virt_platform_stop(kmod_info_t *, void *) { return KERN_SUCCESS; }

// In __DATA_CONST: the kext has no __DATA, and nothing loads it through
// OSKext (it has no personality), so nothing writes its kmod_info.
__attribute__((visibility("default"), section("__DATA_CONST,__const"), used))
kmod_info_t kmod_info = {
    0, KMOD_INFO_VERSION, 0xffffffffu, "com.osxpve.driver.VirtPlatform", "1.0.0",
    -1, 0, 0, 0, 0, virt_platform_start, virt_platform_stop,
};
}
