/*
 * crypto.c — Self-contained, zero-dependency C cryptography & hashing library for Kurz (kurz-crypto).
 *
 * Implements:
 *   - MD5 (RFC 1321)
 *   - SHA-1 (FIPS 180-4)
 *   - SHA-256 (FIPS 180-4)
 *   - SHA-512 (FIPS 180-4)
 *   - HMAC-SHA1, HMAC-SHA256, HMAC-SHA512 (RFC 2104)
 *   - CRC32 (IEEE 802.3)
 *   - Adler-32 (RFC 1950)
 *   - FNV-1a 64-bit
 *   - CSPRNG random bytes / hex / UUID v4 (BCryptGenRandom / arc4random_buf / getrandom or /dev/urandom)
 *   - Constant-time equality comparison
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <stdlib.h>
#else
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_hex_out[256];

static void to_hex(const uint8_t *src, size_t len, char *dst) {
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[i * 2] = h[(src[i] >> 4) & 0xF];
        dst[i * 2 + 1] = h[src[i] & 0xF];
    }
    dst[len * 2] = '\0';
}

static uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}
static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void write_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48); p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16); p[6] = (uint8_t)(v >> 8); p[7] = (uint8_t)v;
}

/* ---------------- MD5 (RFC 1321) ---------------- */

typedef struct {
    uint32_t h[4];
    uint64_t total;
    uint8_t buf[64];
    size_t used;
} Md5Ctx;

static void md5_block(Md5Ctx *c, const uint8_t b[64]) {
    static const uint32_t s[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    static const uint32_t k[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
    };
    uint32_t m[16];
    for (int i = 0; i < 16; i++) m[i] = read_le32(b + i * 4);
    uint32_t A = c->h[0], B = c->h[1], C = c->h[2], D = c->h[3];
    for (int i = 0; i < 64; i++) {
        uint32_t F, g;
        if (i < 16) { F = (B & C) | ((~B) & D); g = (uint32_t)i; }
        else if (i < 32) { F = (D & B) | ((~D) & C); g = (uint32_t)((5 * i + 1) % 16); }
        else if (i < 48) { F = B ^ C ^ D; g = (uint32_t)((3 * i + 5) % 16); }
        else { F = C ^ (B | (~D)); g = (uint32_t)((7 * i) % 16); }
        uint32_t tmp = D;
        D = C;
        C = B;
        B = B + rotl32(A + F + k[i] + m[g], (int)s[i]);
        A = tmp;
    }
    c->h[0] += A; c->h[1] += B; c->h[2] += C; c->h[3] += D;
}

static void md5_compute(const uint8_t *data, size_t len, uint8_t out[16]) {
    Md5Ctx c;
    c.h[0] = 0x67452301; c.h[1] = 0xefcdab89; c.h[2] = 0x98badcfe; c.h[3] = 0x10325476;
    c.total = (uint64_t)len * 8;
    c.used = 0;
    size_t i = 0;
    while (i + 64 <= len) { md5_block(&c, data + i); i += 64; }
    c.used = len - i;
    if (c.used > 0) memcpy(c.buf, data + i, c.used);
    c.buf[c.used++] = 0x80;
    if (c.used > 56) {
        memset(c.buf + c.used, 0, 64 - c.used);
        md5_block(&c, c.buf);
        c.used = 0;
    }
    memset(c.buf + c.used, 0, 56 - c.used);
    for (int j = 0; j < 8; j++) c.buf[56 + j] = (uint8_t)(c.total >> (j * 8));
    md5_block(&c, c.buf);
    for (int j = 0; j < 4; j++) write_le32(out + j * 4, c.h[j]);
}

/* ---------------- SHA-1 (FIPS 180-4) ---------------- */

static void sha1_block(uint32_t h[5], const uint8_t b[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = read_be32(b + i * 4);
    for (int i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) { f = (bb & c) | ((~bb) & d); k = 0x5A827999; }
        else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
        uint32_t t = rotl32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rotl32(bb, 30); bb = a; a = t;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
}

static void sha1_compute(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    uint64_t bits = (uint64_t)len * 8;
    size_t i = 0;
    while (i + 64 <= len) { sha1_block(h, data + i); i += 64; }
    uint8_t buf[64];
    size_t rem = len - i;
    if (rem > 0) memcpy(buf, data + i, rem);
    buf[rem++] = 0x80;
    if (rem > 56) {
        memset(buf + rem, 0, 64 - rem);
        sha1_block(h, buf);
        rem = 0;
    }
    memset(buf + rem, 0, 56 - rem);
    write_be64(buf + 56, bits);
    sha1_block(h, buf);
    for (int j = 0; j < 5; j++) write_be32(out + j * 4, h[j]);
}

/* ---------------- SHA-256 (FIPS 180-4) ---------------- */

static void sha256_block(uint32_t h[8], const uint8_t b[64]) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = read_be32(b + i * 4);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_compute(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    uint64_t bits = (uint64_t)len * 8;
    size_t i = 0;
    while (i + 64 <= len) { sha256_block(h, data + i); i += 64; }
    uint8_t buf[64];
    size_t rem = len - i;
    if (rem > 0) memcpy(buf, data + i, rem);
    buf[rem++] = 0x80;
    if (rem > 56) {
        memset(buf + rem, 0, 64 - rem);
        sha256_block(h, buf);
        rem = 0;
    }
    memset(buf + rem, 0, 56 - rem);
    write_be64(buf + 56, bits);
    sha256_block(h, buf);
    for (int j = 0; j < 8; j++) write_be32(out + j * 4, h[j]);
}

/* ---------------- SHA-512 (FIPS 180-4) ---------------- */

static void sha512_block(uint64_t h[8], const uint8_t b[128]) {
    static const uint64_t k[80] = {
        0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
        0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
        0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
        0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
    };
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = read_be64(b + i * 8);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = hh + S1 + ch + k[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint64_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha512_compute(const uint8_t *data, size_t len, uint8_t out[64]) {
    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    uint64_t bits_lo = (uint64_t)len * 8;
    uint64_t bits_hi = (uint64_t)len >> 61;
    size_t i = 0;
    while (i + 128 <= len) { sha512_block(h, data + i); i += 128; }
    uint8_t buf[128];
    size_t rem = len - i;
    if (rem > 0) memcpy(buf, data + i, rem);
    buf[rem++] = 0x80;
    if (rem > 112) {
        memset(buf + rem, 0, 128 - rem);
        sha512_block(h, buf);
        rem = 0;
    }
    memset(buf + rem, 0, 112 - rem);
    write_be64(buf + 112, bits_hi);
    write_be64(buf + 120, bits_lo);
    sha512_block(h, buf);
    for (int j = 0; j < 8; j++) write_be64(out + j * 8, h[j]);
}

/* ---------------- Generic HMAC (RFC 2104) ---------------- */

typedef void (*HashFn)(const uint8_t *data, size_t len, uint8_t *out);

static void hmac_compute(HashFn hash, size_t block_size, size_t digest_size,
                         const uint8_t *key, size_t key_len,
                         const uint8_t *msg, size_t msg_len,
                         uint8_t *out) {
    uint8_t kblock[128];
    memset(kblock, 0, block_size);
    if (key_len > block_size) {
        hash(key, key_len, kblock);
    } else if (key_len > 0) {
        memcpy(kblock, key, key_len);
    }

    size_t inner_len = block_size + msg_len;
    uint8_t *inner = (uint8_t *)malloc(inner_len);
    if (!inner) return;
    for (size_t i = 0; i < block_size; i++) inner[i] = (uint8_t)(kblock[i] ^ 0x36);
    if (msg_len > 0) memcpy(inner + block_size, msg, msg_len);
    uint8_t inner_digest[64];
    hash(inner, inner_len, inner_digest);
    free(inner);

    uint8_t outer[128 + 64];
    for (size_t i = 0; i < block_size; i++) outer[i] = (uint8_t)(kblock[i] ^ 0x5c);
    memcpy(outer + block_size, inner_digest, digest_size);
    hash(outer, block_size + digest_size, out);
}

static void md5_wrap(const uint8_t *d, size_t n, uint8_t *o) { md5_compute(d, n, o); }
static void sha1_wrap(const uint8_t *d, size_t n, uint8_t *o) { sha1_compute(d, n, o); }
static void sha256_wrap(const uint8_t *d, size_t n, uint8_t *o) { sha256_compute(d, n, o); }
static void sha512_wrap(const uint8_t *d, size_t n, uint8_t *o) { sha512_compute(d, n, o); }

/* ---------------- Checksums ---------------- */

static uint32_t crc32_calc(const uint8_t *data, size_t len) {
    static uint32_t table[256];
    static bool inited = false;
    if (!inited) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int j = 0; j < 8; j++) c = (c & 1) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        inited = true;
    }
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFU;
}

static uint32_t adler32_calc(const uint8_t *data, size_t len) {
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < len; i++) {
        a = (a + data[i]) % 65521U;
        b = (b + a) % 65521U;
    }
    return (b << 16) | a;
}

static uint64_t fnv1a_calc(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* ---------------- CSPRNG ---------------- */

static bool fill_random(uint8_t *out, size_t len) {
    if (len == 0) return true;
#ifdef _WIN32
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#elif defined(__APPLE__)
    arc4random_buf(out, len);
    return true;
#else
    size_t got = 0;
    while (got < len) {
        ssize_t n = getrandom(out + got, len - got, 0);
        if (n > 0) got += (size_t)n;
        else break;
    }
    if (got == len) return true;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n <= 0) { close(fd); return false; }
        got += (size_t)n;
    }
    close(fd);
    return true;
#endif
}

/* ---------------- Public Kurz C entry points ---------------- */

const char *kurz_crypto_md5(const char *s) {
    uint8_t out[16];
    if (!s) s = "";
    md5_compute((const uint8_t *)s, strlen(s), out);
    to_hex(out, 16, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_md5_bytes(uint8_t *data, int64_t len) {
    uint8_t out[16];
    md5_compute(data, len > 0 ? (size_t)len : 0, out);
    to_hex(out, 16, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_sha1(const char *s) {
    uint8_t out[20];
    if (!s) s = "";
    sha1_compute((const uint8_t *)s, strlen(s), out);
    to_hex(out, 20, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_sha1_bytes(uint8_t *data, int64_t len) {
    uint8_t out[20];
    sha1_compute(data, len > 0 ? (size_t)len : 0, out);
    to_hex(out, 20, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_sha256_bytes(uint8_t *data, int64_t len) {
    uint8_t out[32];
    sha256_compute(data, len > 0 ? (size_t)len : 0, out);
    to_hex(out, 32, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_sha512(const char *s) {
    uint8_t out[64];
    if (!s) s = "";
    sha512_compute((const uint8_t *)s, strlen(s), out);
    to_hex(out, 64, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_sha512_bytes(uint8_t *data, int64_t len) {
    uint8_t out[64];
    sha512_compute(data, len > 0 ? (size_t)len : 0, out);
    to_hex(out, 64, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_hmac_sha1(const char *key, const char *msg) {
    uint8_t out[20];
    if (!key) key = "";
    if (!msg) msg = "";
    hmac_compute(sha1_wrap, 64, 20, (const uint8_t *)key, strlen(key), (const uint8_t *)msg, strlen(msg), out);
    to_hex(out, 20, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_hmac_sha256(const char *key, const char *msg) {
    uint8_t out[32];
    if (!key) key = "";
    if (!msg) msg = "";
    hmac_compute(sha256_wrap, 64, 32, (const uint8_t *)key, strlen(key), (const uint8_t *)msg, strlen(msg), out);
    to_hex(out, 32, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_hmac_sha512(const char *key, const char *msg) {
    uint8_t out[64];
    if (!key) key = "";
    if (!msg) msg = "";
    hmac_compute(sha512_wrap, 128, 64, (const uint8_t *)key, strlen(key), (const uint8_t *)msg, strlen(msg), out);
    to_hex(out, 64, g_hex_out);
    return g_hex_out;
}

const char *kurz_crypto_hmac_md5(const char *key, const char *msg) {
    uint8_t out[16];
    if (!key) key = "";
    if (!msg) msg = "";
    hmac_compute(md5_wrap, 64, 16, (const uint8_t *)key, strlen(key), (const uint8_t *)msg, strlen(msg), out);
    to_hex(out, 16, g_hex_out);
    return g_hex_out;
}

int64_t kurz_crypto_crc32(const char *s) {
    if (!s) s = "";
    return (int64_t)crc32_calc((const uint8_t *)s, strlen(s));
}

int64_t kurz_crypto_crc32_bytes(uint8_t *data, int64_t len) {
    return (int64_t)crc32_calc(data, len > 0 ? (size_t)len : 0);
}

int64_t kurz_crypto_adler32(const char *s) {
    if (!s) s = "";
    return (int64_t)adler32_calc((const uint8_t *)s, strlen(s));
}

int64_t kurz_crypto_adler32_bytes(uint8_t *data, int64_t len) {
    return (int64_t)adler32_calc(data, len > 0 ? (size_t)len : 0);
}

const char *kurz_crypto_fnv1a_hex(const char *s) {
    if (!s) s = "";
    uint64_t h = fnv1a_calc((const uint8_t *)s, strlen(s));
    snprintf(g_hex_out, sizeof(g_hex_out), "%016llx", (unsigned long long)h);
    return g_hex_out;
}

bool kurz_crypto_random_bytes(uint8_t *out, int64_t len) {
    if (!out || len < 0) return false;
    return fill_random(out, (size_t)len);
}

const char *kurz_crypto_uuid4(void) {
    uint8_t b[16];
    if (!fill_random(b, 16)) return "";
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40); /* version 4 */
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80); /* variant 1 */
    snprintf(g_hex_out, sizeof(g_hex_out),
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return g_hex_out;
}

bool kurz_crypto_constant_time_equal(const char *a, const char *b) {
    if (!a) a = "";
    if (!b) b = "";
    size_t la = strlen(a), lb = strlen(b);
    size_t max_len = la > lb ? la : lb;
    volatile uint8_t diff = (uint8_t)(la ^ lb);
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ca = i < la ? (uint8_t)a[i] : 0;
        uint8_t cb = i < lb ? (uint8_t)b[i] : 0;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0;
}
