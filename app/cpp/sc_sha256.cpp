/* sc_sha256.cpp -- own SHA-256 plus the certificate hash checks. */
#include "sc_internal.h"

/* SHA-256 (own implementation, used by the signature verify path)            */
/* ------------------------------------------------------------------------- */

#define SC_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

const uint32_t sc_sha256_k[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

struct SC_SHA256_CTX {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
};

void sc_sha256_transform(SC_SHA256_CTX* ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = SC_ROTR(m[i - 15], 7) ^ SC_ROTR(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = SC_ROTR(m[i - 2], 17) ^ SC_ROTR(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = SC_ROTR(e, 6) ^ SC_ROTR(e, 11) ^ SC_ROTR(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + sc_sha256_k[i] + m[i];
        uint32_t S0 = SC_ROTR(a, 2) ^ SC_ROTR(a, 13) ^ SC_ROTR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void sc_sha256_init(SC_SHA256_CTX* ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

void sc_sha256_update(SC_SHA256_CTX* ctx, const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sc_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void sc_sha256_final(SC_SHA256_CTX* ctx, uint8_t* hash) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sc_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    sc_sha256_transform(ctx, ctx->data);
    for (i = 0; i < 4; ++i) {
        for (int j = 0; j < 8; ++j) {
            hash[i + (size_t)j * 4] = (uint8_t)(ctx->state[j] >> (24 - i * 8));
        }
    }
}

void sc_sha256_buf(const uint8_t* data, size_t len, uint8_t out[32]) {
    SC_SHA256_CTX ctx;
    sc_sha256_init(&ctx);
    sc_sha256_update(&ctx, data, len);
    sc_sha256_final(&ctx, out);
}

/* ------------------------------------------------------------------------- */

/* The strongest form: the build writes a small header with the 32 hash bytes
 * already XOR-masked, so no hex string of the certificate hash sits in the
 * binary. Pass -DSC_EXPECTED_CERT_H="cert_hash.h" and -I on the same folder. */
#ifdef SC_EXPECTED_CERT_H
#include SC_EXPECTED_CERT_H
#endif

bool parse_expected_sha256(uint8_t out[32]) {
#ifdef SC_EXPECTED_CERT_H
    uint8_t key[8];
    for (int i = 0; i < 8; ++i)
        key[i] = (uint8_t)(SC_CERT_MASKED_KEY[i] ^ SC_CERT_KEY_XOR);
    uint8_t ck[32], ks[64];
    sc_chacha_key(ck);
    sc_chacha_block(ck, sc_cn, 0, ks);
    for (int i = 0; i < 32; ++i)
        out[i] = (uint8_t)(SC_CERT_OBF[i] ^ key[i & 7] ^ ks[i]);
    uint8_t any = 0;
    for (int i = 0; i < 32; ++i) any |= out[i];
    return any != 0;
#else
    const char* s = SC_EXPECTED_CERT_SHA256_HEX;
    if (!s || strlen(s) != 64) return false;
    for (int i = 0; i < 32; ++i) {
        char a = s[i * 2], b = s[i * 2 + 1];
        if (!isxdigit((unsigned char)a) || !isxdigit((unsigned char)b)) return false;
        char pair[3] = {a, b, 0};
        out[i] = (uint8_t)strtoul(pair, nullptr, 16);
    }
    return true;
#endif
}

bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

/* Cert bytes -> SHA-256 in native code, compared in constant time. */
bool cert_bytes_match(const uint8_t* bytes, size_t len, const uint8_t expected[32]) {
    if (!bytes || len == 0) return false;
    uint8_t digest[32];
    sc_sha256_buf(bytes, len, digest);
    bool ok = constant_time_equal(digest, expected, 32);
    if (ok) {
        memcpy(g_java_cert_hash, digest, 32);
        g_java_cert_hash_set = true;
    }
    return ok;
}

bool cert_array_match(JNIEnv* env, jbyteArray cert, const uint8_t expected[32]) {
    if (!cert) return false;
    jsize len = env->GetArrayLength(cert);
    jbyte* p = env->GetByteArrayElements(cert, nullptr);
    if (!p) return false;
    bool ok = cert_bytes_match((const uint8_t*)p, (size_t)len, expected);
    env->ReleaseByteArrayElements(cert, p, JNI_ABORT);
    return ok;
}

/* ------------------------------------------------------------------------- */
