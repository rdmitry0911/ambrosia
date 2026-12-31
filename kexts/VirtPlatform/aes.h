// AES-128/192/256 block encryption and decryption (FIPS-197), byte-oriented
// and self-contained: no tables but the S-boxes, no library calls.
#pragma once
#include <stdint.h>
#include "aes_tables.h"

struct aes_key {
    uint8_t rk[240];
    int nr;
};

static inline uint8_t aes_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static inline uint8_t aes_mul(uint8_t x, uint8_t y)
{
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (y & 1)
            p ^= x;
        x = aes_xtime(x);
        y >>= 1;
    }
    return p;
}

// `len` is 16, 24 or 32 bytes; anything else is refused.
static inline int aes_expand(struct aes_key *k, const uint8_t *key, unsigned len)
{
    static const uint8_t rcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
    int nk = (int)len / 4;
    if (len != 16 && len != 24 && len != 32)
        return -1;
    k->nr = nk + 6;
    for (int i = 0; i < (int)len; i++)
        k->rk[i] = key[i];
    for (int i = nk; i < 4 * (k->nr + 1); i++) {
        uint8_t t[4];
        for (int j = 0; j < 4; j++)
            t[j] = k->rk[4 * (i - 1) + j];
        if (i % nk == 0) {
            uint8_t u = t[0];
            t[0] = (uint8_t)(aes_sbox[t[1]] ^ rcon[i / nk]);
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[u];
        } else if (nk > 6 && i % nk == 4) {
            for (int j = 0; j < 4; j++)
                t[j] = aes_sbox[t[j]];
        }
        for (int j = 0; j < 4; j++)
            k->rk[4 * i + j] = (uint8_t)(k->rk[4 * (i - nk) + j] ^ t[j]);
    }
    return 0;
}

static inline void aes_add(uint8_t *s, const uint8_t *rk)
{
    for (int i = 0; i < 16; i++)
        s[i] ^= rk[i];
}

static inline void aes_encrypt(const struct aes_key *k, uint8_t *s)
{
    aes_add(s, k->rk);
    for (int r = 1; r <= k->nr; r++) {
        for (int i = 0; i < 16; i++)
            s[i] = aes_sbox[s[i]];
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (r != k->nr) {
            for (int c = 0; c < 4; c++) {
                uint8_t *a = s + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                a[0] = (uint8_t)(a0 ^ x ^ aes_xtime((uint8_t)(a0 ^ a1)));
                a[1] = (uint8_t)(a1 ^ x ^ aes_xtime((uint8_t)(a1 ^ a2)));
                a[2] = (uint8_t)(a2 ^ x ^ aes_xtime((uint8_t)(a2 ^ a3)));
                a[3] = (uint8_t)(a3 ^ x ^ aes_xtime((uint8_t)(a3 ^ a0)));
            }
        }
        aes_add(s, k->rk + 16 * r);
    }
}

static inline void aes_decrypt(const struct aes_key *k, uint8_t *s)
{
    aes_add(s, k->rk + 16 * k->nr);
    for (int r = k->nr - 1; r >= 0; r--) {
        uint8_t t;
        t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
        for (int i = 0; i < 16; i++)
            s[i] = aes_rsbox[s[i]];
        aes_add(s, k->rk + 16 * r);
        if (r != 0) {
            for (int c = 0; c < 4; c++) {
                uint8_t *a = s + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                a[0] = (uint8_t)(aes_mul(a0, 14) ^ aes_mul(a1, 11) ^ aes_mul(a2, 13) ^ aes_mul(a3, 9));
                a[1] = (uint8_t)(aes_mul(a0, 9) ^ aes_mul(a1, 14) ^ aes_mul(a2, 11) ^ aes_mul(a3, 13));
                a[2] = (uint8_t)(aes_mul(a0, 13) ^ aes_mul(a1, 9) ^ aes_mul(a2, 14) ^ aes_mul(a3, 11));
                a[3] = (uint8_t)(aes_mul(a0, 11) ^ aes_mul(a1, 13) ^ aes_mul(a2, 9) ^ aes_mul(a3, 14));
            }
        }
    }
}
