// Host test of aes.h against FIPS-197 Appendix C and SP 800-38A F.2.5/F.2.6.
#include <stdio.h>
#include <string.h>
#include "aes.h"
static int hex(const char *h, uint8_t *o) { int n = 0; while (h[0] && h[1]) { sscanf(h, "%2hhx", &o[n++]); h += 2; } return n; }
static int check(const char *what, const uint8_t *a, const char *want) { uint8_t w[64]; int n = hex(want, w); int ok = !memcmp(a, w, n); printf("%s %s\n", ok ? "ok  " : "FAIL", what); return ok; }
int main(void) {
    const char *pt = "00112233445566778899aabbccddeeff";
    const char *keys[3] = {"000102030405060708090a0b0c0d0e0f", "000102030405060708090a0b0c0d0e0f1011121314151617",
                           "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"};
    const char *cts[3] = {"69c4e0d86a7b0430d8cdb78070b4c55a", "dda97ca4864cdfe06eaf70a0ec0d7191", "8ea2b7ca516745bfeafc49904b496089"};
    int all = 1;
    for (int i = 0; i < 3; i++) {
        uint8_t k[32], b[16]; int kl = hex(keys[i], k); struct aes_key ak; aes_expand(&ak, k, kl);
        hex(pt, b); aes_encrypt(&ak, b); all &= check("FIPS-197 encrypt", b, cts[i]);
        aes_decrypt(&ak, b); all &= check("FIPS-197 decrypt", b, pt);
    }
    // SP 800-38A CBC-AES256, first two blocks.
    uint8_t k[32], iv[16], p[32], c[32]; struct aes_key ak;
    hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", k); aes_expand(&ak, k, 32);
    hex("000102030405060708090a0b0c0d0e0f", iv);
    hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", p);
    memcpy(c, p, 32);
    for (int blk = 0; blk < 2; blk++) { for (int j = 0; j < 16; j++) c[16*blk+j] ^= (blk ? c[j] : iv[j]); aes_encrypt(&ak, c + 16*blk); }
    all &= check("CBC-AES256 encrypt", c, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
    return all ? 0 : 1;
}
