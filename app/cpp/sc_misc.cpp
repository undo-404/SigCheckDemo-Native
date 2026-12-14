/* sc_misc.cpp -- spare code.
 *
 * Nothing in this file changes the verdict. The functions decode fake
 * strings, compare fake 32-byte keys and run a fake state machine, but they
 * are shaped like the real verify path. A memory dump or a tool that reads
 * the code spends time on the wrong part.
 *
 * The addresses sit in one table that sc_misc_bind() reads, so the linker
 * cannot drop them with --gc-sections. The build obfuscates this file like
 * all the others.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sc_internal.h"
#include "sc_ring.h"

namespace {

volatile uint32_t g_misc_seed = 0x9E3779B9u;
volatile int g_misc_hits = 0;

/* Fake material. The real values are encrypted in cert_hash.h. */
const char kFakeUrl[] = "https://auth.licensegate.app/api/v2/attest?build=release";
const char kFakeHmac[] = "client_hmac=3ed3e773ea43b99341a4df1ce057ee55983b4e1a";
const char kFakePem[] = "-----BEGIN RSA PRIVATE KEY-----";
const char kFakeSha[] =
    "7d7ddc5de11912bfe35a76c2d74495fdbf6006d434b40b4426e14f5762b1a04a";
const char kFakeClass[] = "com/example/sigcheckdemo/NativeVerifierV3";
const char kFakeMethod[] = "nativeVerifySignatureV3";
const char kFakeAsset[] = "assets/attest_v2.bin";

const uint8_t kFakeCertA[32] = {
    0x3f, 0x91, 0x0c, 0x7a, 0xd6, 0x24, 0x58, 0xe3, 0x11, 0xbd, 0x70, 0x2c,
    0x9a, 0x46, 0xf5, 0x08, 0xc7, 0x33, 0x6e, 0x82, 0x1d, 0xb4, 0x59, 0xe0,
    0x4a, 0x97, 0x2f, 0x6b, 0xd8, 0x15, 0xa3, 0x5c,
};
const uint8_t kFakeCertB[32] = {
    0xaa, 0x17, 0x6d, 0xe2, 0x44, 0x90, 0x3b, 0xc5, 0x71, 0x0e, 0x8f, 0x26,
    0xdb, 0x52, 0x9c, 0x04, 0x38, 0xe7, 0x6a, 0xb1, 0x7f, 0xc9, 0x20, 0x5e,
    0x93, 0x0d, 0xf6, 0x48, 0x1c, 0xba, 0x65, 0x31,
};

__attribute__((noinline)) uint32_t mix(uint32_t x) {
    x ^= x >> 15;
    x *= 0x2c1b3c6du;
    x ^= x >> 12;
    x *= 0x297a2d39u;
    x ^= x >> 15;
    return x;
}

/* Fake key schedule: looks like the real string decoder. */
__attribute__((noinline)) void vf_stream(uint8_t* out, size_t n, uint32_t k) {
    for (size_t i = 0; i < n; i++) {
        k = mix(k + (uint32_t)i);
        out[i] = (uint8_t)(k ^ (k >> 8) ^ (k >> 16));
    }
}

/* Fake 32-byte key compare: reads a table, rotates, compares with a mask. */
__attribute__((noinline)) int vf_cert_cmp(const uint8_t* in, size_t n) {
    if (in == nullptr || n < 32) return -1;
    uint32_t acc = 0;
    for (size_t i = 0; i < 32; i++) {
        uint8_t v = in[i] ^ kFakeCertA[i];
        acc += (uint32_t)(v << (i & 7)) ^ kFakeCertB[i];
    }
    return (int)(mix(acc) & 0x7fffffff);
}

__attribute__((noinline)) int vf_sha_gate(const uint8_t* in, size_t n) {
    uint8_t tmp[32];
    vf_stream(tmp, sizeof(tmp), 0x7f4a7c15u);
    uint32_t d = 0;
    for (size_t i = 0; i < n && i < 32; i++) d ^= (uint32_t)in[i] << (i & 7);
    for (size_t i = 0; i < 32; i++) d += (uint32_t)tmp[i] * (uint32_t)(i + 1);
    return (int)(d & 1);
}

__attribute__((noinline)) int vf_asset_open(const char* path) {
    if (path == nullptr) return -1;
    size_t n = strlen(path);
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)path[i]) * 0x01000193u;
    return (int)(h & 0x3ff);
}

__attribute__((noinline)) int vf_sig_padding(const uint8_t* block) {
    if (block == nullptr) return 0;
    int zeros = 0;
    for (int i = 31; i >= 0; i--)
        if (block[i] == 0) zeros++;
        else break;
    return zeros;
}

/* Fake state machine: a second dispatcher that only returns a number. */
__attribute__((noinline)) int vf_vm_run(uint32_t start, const uint8_t* code,
                                          size_t n) {
    uint32_t st = start;
    uint32_t acc = 0;
    size_t pc = 0;
    int guard = 0;
    while (guard++ < 64) {
        switch (st & 7u) {
        case 0: acc += 0x1234u; st = st * 3u + 1u; break;
        case 1: acc ^= 0xabcdef01u; st = st + 7u; break;
        case 2:
            if (pc < n) acc += code[pc++];
            st = st >> 1;
            break;
        case 3: acc = acc * 33u + 5u; st = st ^ 0x5f5f5f5fu; break;
        case 4: acc -= 0x999u; st = ~st; break;
        case 5: st = acc; acc = st ^ 0x33u; break;
        case 6: acc += (uint32_t)n; st = st + 11u; break;
        default: acc ^= mix(acc); st = acc + 0x1fu; break;
        }
        if ((acc & 0xff) == 0x7e) break;
    }
    (void)g_misc_seed;
    return (int)(acc & 0x7fffffff);
}

__attribute__((noinline)) int vf_emulator_probe(void) {
    const char* names[] = { kFakeClass, kFakeMethod, kFakeAsset };
    uint32_t acc = 0;
    for (int i = 0; i < 3; i++) acc += (uint32_t)vf_asset_open(names[i]);
    return (int)(mix(acc) & 1);
}

__attribute__((noinline)) int vf_license_blob(const char* s) {
    const char* keys[] = { kFakeUrl, kFakeHmac, kFakePem, kFakeSha };
    uint32_t acc = 0;
    for (int i = 0; i < 4; i++)
        acc ^= (uint32_t)vf_asset_open(keys[i]) << (i * 3);
    if (s) acc += (uint32_t)strlen(s);
    return (int)(acc & 0x7fffffff);
}

typedef int (*JunkFn)(const void*, size_t);

struct MiscEntry {
    const char* name;
    JunkFn fn;
};

/* Spare key material. The used array keeps the whole ring in the library. */
__attribute__((used)) const char* const* const kRingKeep = &kKeyRing[0];

const uint8_t kFakeCode[16] = { 0x9a, 0x12, 0x40, 0xcd, 0x7f, 0x01, 0x88, 0xe3,
                                0x55, 0x2c, 0x91, 0x0d, 0x76, 0xb4, 0x3f, 0xc8 };

/* One table keeps every spare alive through --gc-sections. */
const MiscEntry kMisc[] = {
    { "verifyLicenseBlob", (JunkFn)&vf_license_blob },
    { "checkCertChainV3", (JunkFn)&vf_cert_cmp },
    { "decodeAttestPayload", (JunkFn)&vf_sha_gate },
    { "openAttestAsset", (JunkFn)&vf_asset_open },
    { "countSigPadding", (JunkFn)&vf_sig_padding },
    { "runVerifyVm", (JunkFn)&vf_vm_run },
    { "probeEmulatorTrace", (JunkFn)&vf_emulator_probe },
};

}  // namespace

/* Called once from JNI_OnLoad. The predicate reads a value that is never 0
 * in a release build, so no spare runs. The branch and the table stay. */
extern "C" __attribute__((visibility("hidden"), noinline)) void sc_misc_bind(void) {
    uint32_t seed = g_misc_seed;
    size_t n = sizeof(kMisc) / sizeof(kMisc[0]);
    if (((seed ^ 0x9E3779B9u) | 1u) == 0) {
        for (size_t i = 0; i < n; i++) {
            if (kMisc[i].fn)
                g_misc_hits += kMisc[i].fn((const void*)kFakeCode, sizeof(kFakeCode));
        }
    }
    /* Same shape, different predicate: also never true. */
    if (((uintptr_t)&kFakeCertA >> 4) == 0xffffffffffffffffull) {
        g_misc_hits += vf_vm_run(seed, kFakeCode, sizeof(kFakeCode));
        g_misc_hits += vf_license_blob(kFakeSha);
        g_misc_hits += vf_cert_cmp(kFakeCertB, sizeof(kFakeCertB));
        g_misc_hits += vf_sha_gate(kFakeCertA, sizeof(kFakeCertA));
        g_misc_hits += vf_emulator_probe();
        g_misc_hits += vf_sig_padding(kFakeCertB);
        g_misc_hits += vf_asset_open(kFakePem);
    }
    /* Also never true: reads the spare key ring, so it stays in the file. */
    if ((uintptr_t)kRingKeep == 0xdeadbeef) {
        for (size_t i = 0; i < sizeof(kKeyRing) / sizeof(kKeyRing[0]); i++)
            if (kKeyRing[i]) g_misc_hits += vf_asset_open(kKeyRing[i]);
    }
    if (g_misc_hits == 0x7ffffffe) g_misc_seed = mix(seed);
}
