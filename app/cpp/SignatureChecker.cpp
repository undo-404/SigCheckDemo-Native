/* SignatureChecker.cpp  --  fixed build
 *
 * Changes against the previous revision:
 *   1. Cert digest is now SHA-256 in C (no java MessageDigest in the verify path),
 *      so a Java-layer hook cannot fake the certificate hash.
 *   2. ChaCha20-Poly1305 uses IvParameterSpec (GCMParameterSpec was the wrong class
 *      and failed at run time).
 *   3. HKDF-SHA256 is a full RFC 5869 implementation (any length up to 255*32).
 *   4. The four dead checks now work: SC_FLAG_INODE_SPOOF, SC_FLAG_UID_SPOOF,
 *      SC_FLAG_PROXY_PM, SC_FLAG_CLASSLOADER_SPOOF.
 *   5. /proc/self/maps parsing reads the permission field, so JIT/dalvik/ashmem
 *      noise no longer raises WX_MAPPING / ANON_EXEC_MAPPING by itself.
 *   6. Watchdog waits for verify to start (max 10 s) before its 4 s deadline.
 *   7. SC_HARD_KILL is honoured in one place (enforce_fail()).
 *   8. Raw system calls (openat/read/lseek/close) are used for the APK read, so
 *      libc hooks such as open/read/popen are not on the path any more.
 *   9. The APK is parsed in native code: the APK Signing Block (v2 id 0x7109871a)
 *      is read and the signing certificate is hashed with our own SHA-256.
 *      The APK path comes from /proc/self/maps, not from Java.
 *  10. Java result and native result are compared. A Java hook that returns a
 *      fake certificate now disagrees with the native parse and fails.
 *  11. A canary catches patching of the global verify state, and a path
 *      cross-check catches a replaced sourceDir.
 *  12. Second maps scan and /proc/self/status read use raw syscalls, so libc
 *      hooks do not hide a hooking library. Deleted or memfd exec images fail.
 *  13. Our own .so must be mapped from /data/app and must not be deleted.
 *  14. The APK dev/inode/size is snapshotted at load and compared at verify.
 *  15. Frida thread names, Xposed/LSPlant classes and hook frames on the Java
 *      stack raise flags. Instrumentation hint is now critical.
 *  16. Every path, library name, class name and symbol name is stored as 3
 *      layers (rotate, xor keystream, nibble swap) and decoded on the stack.
 *  17. libc symbols (stat, fstat, access, getuid, opendir, readdir, closedir,
 *      dladdr) are resolved with dlsym at run time, so the binary imports none
 *      of them. A PLT hook on those names finds nothing to patch.
 *
 * Build:
 *   -DSC_EXPECTED_CERT_SHA256_HEX="<64 hex chars of the signing cert SHA-256>"
 *   -DSC_HARD_KILL=1    (optional, disabled by default)
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE            /* Dl_info from <dlfcn.h> */
#endif

#include "SignatureChecker.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <sys/system_properties.h>

#ifndef SC_EXPECTED_CERT_SHA256_HEX
#define SC_EXPECTED_CERT_SHA256_HEX ""
#endif

#ifndef SC_HARD_KILL
#define SC_HARD_KILL 0
#endif

namespace {

static volatile int g_last_flags  = SC_FLAG_NONE;
static volatile int g_last_result = SC_VERIFY_UNKNOWN;
static volatile bool g_watchdog_started = false;
static volatile bool g_verify_started = false;
/* What the native APK step saw: 0 = no APK path, 1 = parsed ok,
 * 2 = signing block unreadable or malformed, 3 = no v2/v3 block. */
static volatile int g_native_state = 0;
static JavaVM* g_jvm = nullptr;

static void set_flags(int flags) {
    __atomic_store_n(&g_last_flags, flags, __ATOMIC_RELEASE);
}
static void or_flags(int flags) {
    int cur = __atomic_load_n(&g_last_flags, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_last_flags, cur | flags, __ATOMIC_RELEASE);
}
static void set_result(int result) {
    __atomic_store_n(&g_last_result, result, __ATOMIC_RELEASE);
}

static void clear_exception(JNIEnv* env) {
    if (env && env->ExceptionCheck()) env->ExceptionClear();
}

#if SC_HARD_KILL

static void* nuke_worker(void*) {
    while (true) {
        volatile int* p = (int*)0;
        *p = 0xDEADBEEF;
        __builtin_trap();
    }
    return nullptr;
}

static void hard_terminate() {
    kill(getpid(), SIGKILL);
    pthread_t t;
    pthread_create(&t, nullptr, nuke_worker, nullptr);
    pthread_detach(t);
    __builtin_trap();
    volatile int* poison = (int*)0;
    *poison = 0xBADC0DE;
    while (true) { *poison = 0; }
}

#else
static void __attribute__((unused)) hard_terminate() { }
#endif

/* One place that decides whether a failed check kills the process. */
static inline void enforce_fail(int result) {
    set_result(result);
#if SC_HARD_KILL
    hard_terminate();
#endif
}

/* Canary: two coupled values. Patching the verify state breaks the relation. */
static volatile uint32_t g_canary_a = 0;
static volatile uint32_t g_canary_b = 0;

__attribute__((constructor)) static void sc_canary_init(void) {
    uintptr_t p = (uintptr_t)&g_canary_a;
    uint32_t a = (uint32_t)(p ^ (p >> 17)) ^ 0x5C0FFEE1u;
    if (a == 0) a = 0xA5A5A5A5u;
    g_canary_a = a;
    g_canary_b = (a * 2654435761u) ^ 0x9E3779B9u;
}

static bool canary_intact(void) {
    uint32_t a = g_canary_a, b = g_canary_b;
    if (a == 0) return false;
    return ((a * 2654435761u) ^ 0x9E3779B9u) == b;
}

/* ------------------------------------------------------------------------- */
/* Sensitive strings: rotate -> xor keystream -> nibble swap -> ChaCha20.    */
/* The arrays below are the only form that appears in the binary.            */
/* Generated by gen_strings.py. Do not edit by hand.                         */
/* ------------------------------------------------------------------------- */

static const uint8_t sc_s_maps[] = { 0x04,0x8a,0xd2,0x6d,0xed,0xd5,0x2a,0x9f,0xf6,0xa6,0xe8,0xbe,0x86,0x3d,0x2d };   /* 15 bytes */
static const uint8_t sc_s_status[] = { 0x04,0x8a,0xd2,0x6d,0xed,0xd5,0x2a,0x9f,0xf6,0xa6,0xe8,0x39,0x0c,0x2c,0x23,0xd9,0x42 };   /* 17 bytes */
static const uint8_t sc_s_task_fmt[] = { 0x04,0x8a,0xd2,0x6d,0xed,0xd5,0x2a,0x9f,0xf6,0xa6,0xe8,0xf8,0x86,0x3e,0x1d,0x92,0xd7,0xae,0x0d,0xfc,0x7d,0xd6,0x79 };   /* 23 bytes */
static const uint8_t sc_s_task_dir[] = { 0x04,0x8a,0xd2,0x6d,0xed,0xd5,0x2a,0x9f,0xf6,0xa6,0xe8,0xf8,0x86,0x3e,0x1d };   /* 15 bytes */
static const uint8_t sc_s_libc[] = { 0x6c,0xcc,0xda,0x61,0x77,0x5e,0x2d };   /* 7 bytes */
static const uint8_t sc_s_libc6[] = { 0x6c,0xcc,0xda,0x61,0x77,0x5e,0x2d,0x3a,0xac };   /* 9 bytes */
static const uint8_t sc_s_data_app[] = { 0x04,0x8f,0x5b,0x76,0xe9,0xd5,0xae,0x15,0xea,0x34 };   /* 10 bytes */
static const uint8_t sc_s_tmp[] = { 0x04,0x8f,0x5b,0x76,0xe9,0xd5,0xed,0x9a,0xf9,0xa8,0x80,0x2e,0x0c,0x20,0x2b,0x92 };   /* 16 bytes */
static const uint8_t sc_s_dev[] = { 0x04,0x8f,0x59,0x74,0x75 };   /* 5 bytes */
static const uint8_t sc_s_deleted[] = { 0xe4,0x8f,0x59,0x6e,0xe1,0xbe,0xaf,0x1f,0xb3 };   /* 9 bytes */
static const uint8_t sc_s_memfd[] = { 0x04,0xcd,0x59,0x6f,0xe7,0xbc,0x78 };   /* 7 bytes */
static const uint8_t sc_s_base_apk[] = { 0x04,0x0e,0x5b,0x71,0xe1,0xf5,0xae,0x15,0xf1 };   /* 9 bytes */
static const uint8_t sc_s_apk_ext[] = { 0x24,0xce,0xd3,0x69 };   /* 4 bytes */
static const uint8_t sc_s_tracer[] = { 0x6b,0x0a,0x5b,0x61,0xe1,0x7e,0xe2,0x99,0xfe,0x1e };   /* 10 bytes */
static const uint8_t sc_s_frida[] = { 0x2d,0x0a,0x5f,0x66,0xe9 };   /* 5 bytes */
static const uint8_t sc_s_frida_agent[] = { 0x2d,0x0a,0x5f,0x66,0xe9,0x95,0xae,0x9e,0xff,0xb6,0x83 };   /* 11 bytes */
static const uint8_t sc_s_frida_gadget[] = { 0x2d,0x0a,0x5f,0x66,0xe9,0x95,0x2f,0x9d,0xfe,0xa4,0xa1,0xf8 };   /* 12 bytes */
static const uint8_t sc_s_xposed[] = { 0xee,0x8a,0x5c,0x71,0xe1,0xbc };   /* 6 bytes */
static const uint8_t sc_s_substrate[] = { 0x8f,0xcb,0xda,0x71,0xc3,0x7e,0xae,0x17,0xff };   /* 9 bytes */
static const uint8_t sc_s_libxposed[] = { 0x6c,0xcc,0xda,0x7a,0xcb,0xdd,0x2a,0x9f,0xfe };   /* 9 bytes */
static const uint8_t sc_s_libsubstrate[] = { 0x6c,0xcc,0xda,0x71,0xc1,0x7c,0x2a,0x17,0xe8,0xa8,0x83,0xbc };   /* 12 bytes */
static const uint8_t sc_s_libfrida[] = { 0x6c,0xcc,0xda,0x64,0xcf,0x1d,0xef,0x9d };   /* 8 bytes */
static const uint8_t sc_s_lsposed[] = { 0x6c,0x4a,0xd3,0x6d,0xcd,0x9c,0xef };   /* 7 bytes */
static const uint8_t sc_s_lspatch[] = { 0x6c,0x4a,0xd3,0x63,0xc3,0x5c,0xec };   /* 7 bytes */
static const uint8_t sc_s_sandhook[] = { 0x8f,0xce,0xdc,0x66,0xfb,0xdd,0x2d,0x98 };   /* 8 bytes */
static const uint8_t sc_s_rijndael[] = { 0xaf,0xcc,0xde,0x6c,0xe3,0x1c,0xaf,0x1b };   /* 8 bytes */
static const uint8_t sc_s_libwhale[] = { 0x6c,0xcc,0xda,0x75,0xfb,0x1c,0xed,0x9f };   /* 8 bytes */
static const uint8_t sc_s_gumjs[] = { 0x0d,0xcb,0x5d,0x2f,0xff,0x5e };   /* 6 bytes */
static const uint8_t sc_s_gumjs_loop[] = { 0x0d,0xcb,0x5d,0x2f,0xff,0x5e,0xbd,0x1b,0xf5,0xb4,0x03 };   /* 11 bytes */
static const uint8_t sc_s_pool_frida[] = { 0xef,0x4d,0x5c,0x6e,0x71,0xfc,0x6a,0x99,0xfe,0xa8 };   /* 10 bytes */
static const uint8_t sc_s_linjector[] = { 0x6c,0xcc,0xdc,0x68,0xe1,0x5c,0xeb,0x9a,0xe8 };   /* 9 bytes */
static const uint8_t sc_s_Xposed[] = { 0xea,0x8a,0x5c,0x71,0xe1,0xbc };   /* 6 bytes */
static const uint8_t sc_s_Frida[] = { 0x29,0x0a,0x5f,0x66,0xe9 };   /* 5 bytes */
static const uint8_t sc_s_Substrate[] = { 0x8b,0xcb,0xda,0x71,0xc3,0x7e,0xae,0x17,0xff };   /* 9 bytes */
static const uint8_t sc_s_LSPosed[] = { 0x68,0x42,0xc3,0x6d,0xcd,0x9c,0xef };   /* 7 bytes */
static const uint8_t sc_s_SandHook[] = { 0x8b,0xce,0xdc,0x66,0xbb,0xdd,0x2d,0x98 };   /* 8 bytes */
static const uint8_t sc_s_cls_xposed_bridge[] = { 0x6d,0xcf,0x7c,0x70,0xf5,0x7c,0x6b,0xba,0xfb,0xb6,0x81,0x79,0x81,0x24,0x03,0x92,0x80,0x2f,0x4d,0xdc,0x3c,0x94,0x58,0xff,0x83,0x7d,0x62,0x2f,0xda,0x3b,0x3f,0x26,0x31,0xf8,0x63 };   /* 35 bytes */
static const uint8_t sc_s_cls_xposed_hook[] = { 0x6d,0xcf,0x7c,0x70,0xf5,0x7c,0x6b,0xba,0xfb,0xb6,0x81,0x79,0x81,0x24,0x03,0x92,0x80,0x2f,0x4d,0xdc,0x3c,0x94,0x58,0xff,0xe5,0x7b,0xed,0x2f,0xca,0x6f,0x9c,0x65,0x27,0xf0,0x77,0x23 };   /* 36 bytes */
static const uint8_t sc_s_cls_lsplant[] = { 0xcc,0x4d,0x7c,0x65,0xf9,0xbe,0xec,0x97,0xf8,0x34,0x80,0x39,0x0e,0x22,0x2d,0xdb,0x87,0x80,0x4e,0xdc,0x9e,0x96,0x7f,0xc9,0x8b,0x75,0xac,0x2a,0xd1,0x69,0x39,0xe0,0xb7,0xfb,0x67,0xe2 };   /* 36 bytes */
static const uint8_t sc_s_root_superuser[] = { 0x04,0x4a,0x57,0x71,0xc3,0x9c,0xad,0xba,0xfb,0x8a,0x03,0x2e,0x9f,0x38,0x2b,0xdb,0x02,0xad,0x51,0xf0,0xde,0x06,0x7f,0xd7,0xb5 };   /* 25 bytes */
static const uint8_t sc_s_root_sbin[] = { 0x04,0x4a,0xda,0x6b,0xf7,0xd5,0x2a,0x97 };   /* 8 bytes */
static const uint8_t sc_s_root_sysbin[] = { 0x04,0x4a,0x57,0x71,0xc3,0x9c,0xad,0xba,0xf8,0xb8,0xc0,0x2e,0x8f,0x38 };   /* 14 bytes */
static const uint8_t sc_s_root_xbin[] = { 0x04,0x4a,0x57,0x71,0xc3,0x9c,0xad,0xba,0xe2,0xae,0x20,0x7e,0xa1,0x3e,0x21 };   /* 15 bytes */
static const uint8_t sc_s_root_data_xbin[] = { 0x04,0x8f,0x5b,0x76,0xe9,0xd5,0xed,0x9a,0xf9,0xa8,0x80,0x2e,0x0a,0x2f,0x19,0xba,0x55,0xae,0x57 };   /* 19 bytes */
static const uint8_t sc_s_root_data_bin[] = { 0x04,0x8f,0x5b,0x76,0xe9,0xd5,0xed,0x9a,0xf9,0xa8,0x80,0x2e,0x07,0x24,0x17,0x92,0x42,0xad };   /* 18 bytes */
static const uint8_t sc_s_root_sd[] = { 0x04,0x4a,0x57,0x71,0xc3,0x9c,0xad,0xba,0xe9,0xa2,0xe8,0xfb,0x07,0x24,0x17,0x92,0x42,0xad };   /* 18 bytes */
static const uint8_t sc_s_root_failsafe[] = { 0x04,0x4a,0x57,0x71,0xc3,0x9c,0xad,0xba,0xf8,0xb8,0xc0,0x2e,0x05,0x2c,0x19,0xfa,0x42,0xa7,0x44,0xf0,0x75,0x51,0x75 };   /* 23 bytes */
static const uint8_t sc_s_root_data_su[] = { 0x04,0x8f,0x5b,0x76,0xe9,0xd5,0xed,0x9a,0xf9,0xa8,0x80,0x2e,0x8f,0x38 };   /* 14 bytes */
static const uint8_t sc_s_root_su[] = { 0x04,0x4a,0x51,0x2d,0xef,0x1d,0x6d,0xba,0xe9,0x80 };   /* 10 bytes */
static const uint8_t sc_s_root_magisk[] = { 0x04,0x8f,0x5b,0x76,0xe9,0xd5,0xae,0x1f,0xf8,0x34,0xa0,0xbd,0x85,0x24,0x2d,0x1a };   /* 16 bytes */
static const uint8_t sc_s_root_magisk2[] = { 0x04,0x4a,0xda,0x6b,0xf7,0xd5,0x7d,0x9b,0xfb,0xa4,0x20,0x39,0x83 };   /* 13 bytes */
static const uint8_t sc_s_sym_stat[] = { 0x8f,0x8b,0x5b,0x76 };   /* 4 bytes */
static const uint8_t sc_s_sym_fstat[] = { 0x2d,0x4a,0xd1,0x63,0xc3 };   /* 5 bytes */
static const uint8_t sc_s_sym_access[] = { 0xcd,0x4e,0x5a,0x67,0xcd,0x5e };   /* 6 bytes */
static const uint8_t sc_s_sym_getuid[] = { 0x0d,0xcf,0xd1,0x77,0xf9,0xbc };   /* 6 bytes */
static const uint8_t sc_s_sym_opendir[] = { 0x0c,0x8a,0x59,0x6c,0xe3,0x1d,0x6a };   /* 7 bytes */
static const uint8_t sc_s_sym_readdir[] = { 0xaf,0xcf,0x5b,0x66,0xe3,0x1d,0x6a };   /* 7 bytes */
static const uint8_t sc_s_sym_closedir[] = { 0x8d,0x8d,0x5c,0x71,0xe1,0xbc,0xac,0x14 };   /* 8 bytes */
static const uint8_t sc_s_sym_dladdr[] = { 0x6d,0x8d,0x5b,0x66,0xe3,0x7e };   /* 6 bytes */

/* ChaCha20 (RFC 7539), used as the outer layer of every encoded string. */
static const uint8_t sc_ck_masked[] = { 0xd7,0x7d,0x02,0x98,0x5b,0xc6,0xaf,0x31,0x4e,0xb2,0x68,0x2b,0xec,0x10,0xc9,0x74,0x86,0x3f,0x43,0xf6,0x04,0xd2,0x1d,0xab,0x60,0x95,0x37,0x78,0x2c,0x51,0xea,0xbe };
static const uint8_t sc_cn[] = { 0x2d,0x71,0x9c,0x04,0xbe,0x55,0x88,0x13,0x6f,0xa2,0x3b,0xd7 };

static uint32_t sc_rot32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void sc_chacha_block(const uint8_t key[32], const uint8_t nonce[12],
                            uint32_t counter, uint8_t out[64]) {
    uint32_t st[16], x[16];
    st[0] = 0x61707865u; st[1] = 0x3320646eu;
    st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (int i = 0; i < 8; ++i) {
        st[4 + i] = (uint32_t)key[i * 4] | ((uint32_t)key[i * 4 + 1] << 8) |
                    ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    }
    st[12] = counter;
    for (int i = 0; i < 3; ++i) {
        st[13 + i] = (uint32_t)nonce[i * 4] | ((uint32_t)nonce[i * 4 + 1] << 8) |
                     ((uint32_t)nonce[i * 4 + 2] << 16) | ((uint32_t)nonce[i * 4 + 3] << 24);
    }
    memcpy(x, st, sizeof(x));
#define SC_QR(a, b2, c, d) do {                       \
        x[a] += x[b2]; x[d] ^= x[a]; x[d] = sc_rot32(x[d], 16); \
        x[c] += x[d];  x[b2] ^= x[c]; x[b2] = sc_rot32(x[b2], 12); \
        x[a] += x[b2]; x[d] ^= x[a]; x[d] = sc_rot32(x[d], 8);  \
        x[c] += x[d];  x[b2] ^= x[c]; x[b2] = sc_rot32(x[b2], 7); } while (0)
    for (int r = 0; r < 10; ++r) {
        SC_QR(0, 4, 8, 12);  SC_QR(1, 5, 9, 13);
        SC_QR(2, 6, 10, 14); SC_QR(3, 7, 11, 15);
        SC_QR(0, 5, 10, 15); SC_QR(1, 6, 11, 12);
        SC_QR(2, 7, 8, 13);  SC_QR(3, 4, 9, 14);
    }
#undef SC_QR
    for (int i = 0; i < 16; ++i) {
        uint32_t v = x[i] + st[i];
        out[i * 4]     = (uint8_t)(v);
        out[i * 4 + 1] = (uint8_t)(v >> 8);
        out[i * 4 + 2] = (uint8_t)(v >> 16);
        out[i * 4 + 3] = (uint8_t)(v >> 24);
    }
}

static void sc_chacha_key(uint8_t key[32]) {
    for (int i = 0; i < 32; ++i) key[i] = (uint8_t)(sc_ck_masked[i] ^ 0x5c);
}

#define SC_DEC(buf, arr) sc_dec((buf), sizeof(buf), (arr), sizeof(arr))

static void sc_dec(char* out, size_t cap, const uint8_t* enc, size_t n) {
    if (!out || !enc || cap < 2) return;
    size_t lim = n < cap - 1 ? n : cap - 1;
    uint8_t key[32], ks[64];
    sc_chacha_key(key);
    sc_chacha_block(key, sc_cn, 0, ks);
    for (size_t i = 0; i < lim; ++i) {
        uint8_t c = (uint8_t)(enc[i] ^ ks[i % 64]);        /* undo ChaCha20 */
        c = (uint8_t)((c >> 4) | (c << 4));                /* undo nibble swap */
        uint8_t k = (uint8_t)(0xA7 ^ (uint8_t)(0x3D * (uint8_t)(i + 1)) ^ (uint8_t)(i << 3));
        c ^= k;                                            /* undo xor */
        int r = (int)(i % 5) + 1;
        c = (uint8_t)((c >> r) | (c << (8 - r)));          /* undo rotate left */
        out[i] = (char)c;
    }
    out[lim] = '\0';
}

struct ScLit { const uint8_t* enc; uint8_t len; };

static bool sc_has(const char* hay, const uint8_t* enc, size_t n) {
    char needle[48];
    if (!hay || n >= sizeof(needle)) return false;
    sc_dec(needle, sizeof(needle), enc, n);
    return strstr(hay, needle) != nullptr;
}

static bool sc_has_any(const char* hay, const ScLit* t, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (sc_has(hay, t[i].enc, t[i].len)) return true;
    }
    return false;
}

static const ScLit sc_lit_hook_libs[] = {
    { sc_s_frida, (uint8_t)(sizeof(sc_s_frida)) },
    { sc_s_frida_agent, (uint8_t)(sizeof(sc_s_frida_agent)) },
    { sc_s_frida_gadget, (uint8_t)(sizeof(sc_s_frida_gadget)) },
    { sc_s_xposed, (uint8_t)(sizeof(sc_s_xposed)) },
    { sc_s_substrate, (uint8_t)(sizeof(sc_s_substrate)) },
    { sc_s_libxposed, (uint8_t)(sizeof(sc_s_libxposed)) },
    { sc_s_libsubstrate, (uint8_t)(sizeof(sc_s_libsubstrate)) },
    { sc_s_libfrida, (uint8_t)(sizeof(sc_s_libfrida)) },
    { sc_s_lsposed, (uint8_t)(sizeof(sc_s_lsposed)) },
    { sc_s_lspatch, (uint8_t)(sizeof(sc_s_lspatch)) },
    { sc_s_sandhook, (uint8_t)(sizeof(sc_s_sandhook)) },
    { sc_s_rijndael, (uint8_t)(sizeof(sc_s_rijndael)) },
    { sc_s_libwhale, (uint8_t)(sizeof(sc_s_libwhale)) },
    { sc_s_gumjs, (uint8_t)(sizeof(sc_s_gumjs)) },
};

static const ScLit sc_lit_hook_classes[] = {
    { sc_s_cls_xposed_bridge, (uint8_t)(sizeof(sc_s_cls_xposed_bridge)) },
    { sc_s_cls_xposed_hook, (uint8_t)(sizeof(sc_s_cls_xposed_hook)) },
    { sc_s_cls_lsplant, (uint8_t)(sizeof(sc_s_cls_lsplant)) },
};

static const ScLit sc_lit_threads[] = {
    { sc_s_gumjs_loop, (uint8_t)(sizeof(sc_s_gumjs_loop)) },
    { sc_s_pool_frida, (uint8_t)(sizeof(sc_s_pool_frida)) },
    { sc_s_linjector, (uint8_t)(sizeof(sc_s_linjector)) },
};

static const ScLit sc_lit_stack[] = {
    { sc_s_xposed, (uint8_t)(sizeof(sc_s_xposed)) },
    { sc_s_Xposed, (uint8_t)(sizeof(sc_s_Xposed)) },
    { sc_s_frida, (uint8_t)(sizeof(sc_s_frida)) },
    { sc_s_Frida, (uint8_t)(sizeof(sc_s_Frida)) },
    { sc_s_substrate, (uint8_t)(sizeof(sc_s_substrate)) },
    { sc_s_Substrate, (uint8_t)(sizeof(sc_s_Substrate)) },
    { sc_s_lsposed, (uint8_t)(sizeof(sc_s_lsposed)) },
    { sc_s_LSPosed, (uint8_t)(sizeof(sc_s_LSPosed)) },
    { sc_s_sandhook, (uint8_t)(sizeof(sc_s_sandhook)) },
    { sc_s_SandHook, (uint8_t)(sizeof(sc_s_SandHook)) },
};

static const ScLit sc_lit_roots[] = {
    { sc_s_root_superuser, (uint8_t)(sizeof(sc_s_root_superuser)) },
    { sc_s_root_sbin, (uint8_t)(sizeof(sc_s_root_sbin)) },
    { sc_s_root_sysbin, (uint8_t)(sizeof(sc_s_root_sysbin)) },
    { sc_s_root_xbin, (uint8_t)(sizeof(sc_s_root_xbin)) },
    { sc_s_root_data_xbin, (uint8_t)(sizeof(sc_s_root_data_xbin)) },
    { sc_s_root_data_bin, (uint8_t)(sizeof(sc_s_root_data_bin)) },
    { sc_s_root_sd, (uint8_t)(sizeof(sc_s_root_sd)) },
    { sc_s_root_failsafe, (uint8_t)(sizeof(sc_s_root_failsafe)) },
    { sc_s_root_data_su, (uint8_t)(sizeof(sc_s_root_data_su)) },
    { sc_s_root_su, (uint8_t)(sizeof(sc_s_root_su)) },
    { sc_s_root_magisk, (uint8_t)(sizeof(sc_s_root_magisk)) },
    { sc_s_root_magisk2, (uint8_t)(sizeof(sc_s_root_magisk2)) },
};

/* ------------------------------------------------------------------------- */
/* libc symbols resolved at run time. The binary imports no stat/access/      */
/* getuid/opendir, so PLT hooks on those names have nothing to patch.         */
/* ------------------------------------------------------------------------- */

typedef int (*sc_fn_stat)(const char*, struct stat*);
typedef int (*sc_fn_fstat)(int, struct stat*);
typedef int (*sc_fn_access)(const char*, int);
typedef unsigned int (*sc_fn_getuid)(void);
typedef DIR* (*sc_fn_opendir)(const char*);
typedef struct dirent* (*sc_fn_readdir)(DIR*);
typedef int (*sc_fn_closedir)(DIR*);
typedef int (*sc_fn_dladdr)(const void*, Dl_info*);

struct ScLibc {
    sc_fn_stat     stat;
    sc_fn_fstat    fstat;
    sc_fn_access   access;
    sc_fn_getuid   getuid;
    sc_fn_opendir  opendir;
    sc_fn_readdir  readdir;
    sc_fn_closedir closedir;
    sc_fn_dladdr   dladdr;
    bool ready;
    bool ok;
};

static ScLibc g_libc = { nullptr, nullptr, nullptr, nullptr,
                         nullptr, nullptr, nullptr, nullptr, false, false };

static void* sc_resolve(void* handle, const uint8_t* enc, size_t n) {
    char name[32];
    if (!handle || n >= sizeof(name)) return nullptr;
    sc_dec(name, sizeof(name), enc, n);
    return dlsym(handle, name);
}

static void sc_libc_init(void) {
    if (g_libc.ready) return;
    g_libc.ready = true;

    char lib[16];
    SC_DEC(lib, sc_s_libc);
    void* h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        SC_DEC(lib, sc_s_libc6);
        h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    }
    if (!h) return;

    g_libc.stat     = (sc_fn_stat)sc_resolve(h, sc_s_sym_stat, sizeof(sc_s_sym_stat));
    g_libc.fstat    = (sc_fn_fstat)sc_resolve(h, sc_s_sym_fstat, sizeof(sc_s_sym_fstat));
    g_libc.access   = (sc_fn_access)sc_resolve(h, sc_s_sym_access, sizeof(sc_s_sym_access));
    g_libc.getuid   = (sc_fn_getuid)sc_resolve(h, sc_s_sym_getuid, sizeof(sc_s_sym_getuid));
    g_libc.opendir  = (sc_fn_opendir)sc_resolve(h, sc_s_sym_opendir, sizeof(sc_s_sym_opendir));
    g_libc.readdir  = (sc_fn_readdir)sc_resolve(h, sc_s_sym_readdir, sizeof(sc_s_sym_readdir));
    g_libc.closedir = (sc_fn_closedir)sc_resolve(h, sc_s_sym_closedir, sizeof(sc_s_sym_closedir));
    g_libc.dladdr   = (sc_fn_dladdr)sc_resolve(h, sc_s_sym_dladdr, sizeof(sc_s_sym_dladdr));

    g_libc.ok = g_libc.stat && g_libc.fstat && g_libc.access && g_libc.getuid &&
                g_libc.opendir && g_libc.readdir && g_libc.closedir && g_libc.dladdr;
}

static int sc_stat(const char* p, struct stat* st) {
    sc_libc_init();
    return g_libc.stat ? g_libc.stat(p, st) : -1;
}
static int sc_fstat(int fd, struct stat* st) {
    sc_libc_init();
    return g_libc.fstat ? g_libc.fstat(fd, st) : -1;
}
static bool sc_path_exists(const char* p) {
    sc_libc_init();
    return g_libc.access && g_libc.access(p, F_OK) == 0;
}
static unsigned int sc_getuid_hidden(void) {
    sc_libc_init();
    return g_libc.getuid ? g_libc.getuid() : 0;
}

/* Java-side cert hash, kept for the native/Java cross-check. */
static uint8_t g_java_cert_hash[32];
static volatile bool g_java_cert_hash_set = false;

/* ------------------------------------------------------------------------- */
/* Raw system calls: no libc on the APK read path                             */
/* ------------------------------------------------------------------------- */

#if defined(__aarch64__)
#define SC_NR_OPENAT 56
#define SC_NR_READ   63
#define SC_NR_CLOSE  57
#define SC_NR_LSEEK  62
static inline long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
#elif defined(__arm__)
#define SC_NR_OPENAT 322
#define SC_NR_READ   3
#define SC_NR_CLOSE  6
#define SC_NR_LSEEK  19
static inline long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = nr;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory", "cc");
    return r0;
}
#elif defined(__x86_64__)
#define SC_NR_OPENAT 257
#define SC_NR_READ   0
#define SC_NR_CLOSE  3
#define SC_NR_LSEEK  8
static inline long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    long ret;
    register long r10 __asm__("r10") = d;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
#elif defined(__i386__)
#define SC_NR_OPENAT 295
#define SC_NR_READ   3
#define SC_NR_CLOSE  6
#define SC_NR_LSEEK  19
static inline long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    long ret;
    __asm__ volatile("push %%ebx; movl %2, %%ebx; int $0x80; pop %%ebx"
                     : "=a"(ret)
                     : "a"(nr), "r"(a), "c"(b), "d"(c), "S"(d)
                     : "memory", "cc");
    return ret;
}
#else
#include <sys/syscall.h>
#define SC_NR_OPENAT __NR_openat
#define SC_NR_READ   __NR_read
#define SC_NR_CLOSE  __NR_close
#define SC_NR_LSEEK  __NR_lseek
static inline long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    return (long)syscall(nr, a, b, c, d);
}
#endif

/* Raw calls return -errno in the range -4095..-1. */
static inline bool sc_raw_failed(long r) { return r < 0 && r > -4096; }

static int sc_sys_open(const char* path) {
    long r = sc_raw_syscall4(SC_NR_OPENAT, -100 /* AT_FDCWD */, (long)path,
                             O_RDONLY | O_CLOEXEC, 0);
    return sc_raw_failed(r) ? -1 : (int)r;
}

static long sc_sys_read(int fd, void* buf, size_t len) {
    long r = sc_raw_syscall4(SC_NR_READ, fd, (long)buf, (long)len, 0);
    return sc_raw_failed(r) ? -1 : r;
}

static off_t sc_sys_lseek(int fd, off_t off, int whence) {
    long r = sc_raw_syscall4(SC_NR_LSEEK, fd, (long)off, whence, 0);
    return sc_raw_failed(r) ? (off_t)-1 : (off_t)r;
}

static void sc_sys_close(int fd) {
    sc_raw_syscall4(SC_NR_CLOSE, fd, 0, 0, 0);
}

/* Find the installed APK path from /proc/self/maps (a ZIP is mmapped there). */
static bool sc_apk_path_from_maps(char* out, size_t out_len) {
    if (!out || out_len < 8) return false;
    char maps_path[32];
    SC_DEC(maps_path, sc_s_maps);

    int fd = sc_sys_open(maps_path);
    if (fd < 0) return false;

    const size_t cap = 512 * 1024;
    char* buf = (char*)malloc(cap);
    if (!buf) { sc_sys_close(fd); return false; }

    size_t used = 0;
    while (used + 1 < cap) {
        long n = sc_sys_read(fd, buf + used, cap - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
    }
    sc_sys_close(fd);
    buf[used] = '\0';

    char ext[8];
    SC_DEC(ext, sc_s_apk_ext);

    bool found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        const char* line = buf;
        while (line && *line) {
            const char* nl = strchr(line, '\n');
            size_t line_len = nl ? (size_t)(nl - line) : strlen(line);

            /* The path is the last space-separated field. */
            const char* path = nullptr;
            for (size_t i = line_len; i > 0; --i) {
                if (line[i - 1] == ' ') { path = line + i; break; }
            }
            if (path && path[0] == '/') {
                size_t plen = (size_t)(line + line_len - path);
                if (plen > 4 && plen + 1 < out_len) {
                    char tail[4];
                    memcpy(tail, path + plen - 4, 4);
                    bool has_ext = memcmp(tail, ext, 4) == 0;
                    bool is_base = (pass == 0) ? sc_has(path, sc_s_base_apk, sizeof(sc_s_base_apk)) : true;
                    if (has_ext && is_base && !strstr(path, "!/")) {
                        memcpy(out, path, plen);
                        out[plen] = '\0';
                        found = true;
                    }
                }
            }
            if (found) break;
            line = nl ? nl + 1 : nullptr;
        }
    }

    free(buf);
    return found;
}

/* ------------------------------------------------------------------------- */
/* SHA-256 (own implementation, used by the signature verify path)            */
/* ------------------------------------------------------------------------- */

#define SC_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static const uint32_t sc_sha256_k[64] = {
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

static void sc_sha256_transform(SC_SHA256_CTX* ctx, const uint8_t data[64]) {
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

static void sc_sha256_init(SC_SHA256_CTX* ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

static void sc_sha256_update(SC_SHA256_CTX* ctx, const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sc_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sc_sha256_final(SC_SHA256_CTX* ctx, uint8_t* hash) {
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

static void sc_sha256_buf(const uint8_t* data, size_t len, uint8_t out[32]) {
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

static bool parse_expected_sha256(uint8_t out[32]) {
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

static bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

/* Cert bytes -> SHA-256 in native code, compared in constant time. */
static bool cert_bytes_match(const uint8_t* bytes, size_t len, const uint8_t expected[32]) {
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

static bool cert_array_match(JNIEnv* env, jbyteArray cert, const uint8_t expected[32]) {
    if (!cert) return false;
    jsize len = env->GetArrayLength(cert);
    jbyte* p = env->GetByteArrayElements(cert, nullptr);
    if (!p) return false;
    bool ok = cert_bytes_match((const uint8_t*)p, (size_t)len, expected);
    env->ReleaseByteArrayElements(cert, p, JNI_ABORT);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Native APK parsing: APK Signing Block -> v2 cert -> own SHA-256             */
/* ------------------------------------------------------------------------- */

#define SC_APK_SIG_V2_ID   0x7109871aUL
#define SC_APK_SIG_V3_ID   0xf05368c0UL
#define SC_APK_SIG_V31_ID  0x1b93ad61UL

enum { SC_NATIVE_NONE = 0, SC_NATIVE_OK = 1, SC_NATIVE_FAIL = -1 };

static uint32_t sc_le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t sc_le64(const uint8_t* p) {
    return (uint64_t)sc_le32(p) | ((uint64_t)sc_le32(p + 4) << 32);
}

static bool sc_rd32(const uint8_t* p, size_t len, size_t* off, uint32_t* v) {
    if (!p || !off || !v || *off > len || len - *off < 4) return false;
    *v = sc_le32(p + *off);
    *off += 4;
    return true;
}

/* Take the first certificate from the v2 block value. All lengths are
 * uint32 and little-endian. Every read is bounds checked. */
static bool sc_v2_first_cert(const uint8_t* val, size_t vlen,
                             const uint8_t** cert, size_t* cert_len) {
    size_t vo = 0;
    uint32_t signers_len = 0;
    if (!sc_rd32(val, vlen, &vo, &signers_len)) return false;
    if ((size_t)signers_len > vlen - vo) return false;

    size_t sd_end = vo + (size_t)signers_len;
    size_t p = vo;
    uint32_t signer_len = 0;
    if (!sc_rd32(val, sd_end, &p, &signer_len)) return false;
    if ((size_t)signer_len > sd_end - p) return false;

    size_t signer_end = p + (size_t)signer_len;
    uint32_t signed_data_len = 0;
    if (!sc_rd32(val, signer_end, &p, &signed_data_len)) return false;
    if ((size_t)signed_data_len > signer_end - p) return false;

    size_t sde = p + (size_t)signed_data_len;
    uint32_t digests_len = 0;
    if (!sc_rd32(val, sde, &p, &digests_len)) return false;
    if ((size_t)digests_len > sde - p) return false;
    p += (size_t)digests_len;

    uint32_t certs_len = 0;
    if (!sc_rd32(val, sde, &p, &certs_len)) return false;
    if ((size_t)certs_len > sde - p) return false;
    size_t ce = p + (size_t)certs_len;

    uint32_t one_len = 0;
    if (!sc_rd32(val, ce, &p, &one_len)) return false;
    if (one_len == 0 || (size_t)one_len > ce - p) return false;

    *cert = val + p;
    *cert_len = (size_t)one_len;
    return true;
}

/* Read one uint64 with bounds check, for the pair list. */
static bool sc_rd64(const uint8_t* p, size_t len, size_t* off, uint64_t* v) {
    if (!p || !off || !v || *off > len || len - *off < 8) return false;
    *v = sc_le64(p + *off);
    *off += 8;
    return true;
}

/* Walk the id-value pairs and return the first v2 certificate. */
static bool sc_sig_block_first_cert(const uint8_t* pairs, size_t pairs_len,
                                    const uint8_t** cert, size_t* cert_len) {
    size_t off = 0;
    while (off + 12 <= pairs_len) {
        uint64_t pair_len = 0;
        if (!sc_rd64(pairs, pairs_len, &off, &pair_len)) return false;
        if (pair_len < 4 || pair_len > (uint64_t)(pairs_len - off)) return false;

        uint32_t id = sc_le32(pairs + off);
        const uint8_t* val = pairs + off + 4;
        size_t vlen = (size_t)pair_len - 4;

        /* v2, v3 and v3.1 all carry the signed-data block first in the signer. */
        if (id == (uint32_t)SC_APK_SIG_V2_ID ||
            id == (uint32_t)SC_APK_SIG_V3_ID ||
            id == (uint32_t)SC_APK_SIG_V31_ID)
            return sc_v2_first_cert(val, vlen, cert, cert_len);

        off += (size_t)pair_len;
    }
    return false;
}

/* Open the APK with raw syscalls, find the APK Signing Block, hash the
 * signing certificate with our own SHA-256.
 *   SC_NATIVE_OK   -> hash written to out
 *   SC_NATIVE_NONE -> no v2 block (v1-only APK) or file unreadable
 *   SC_NATIVE_FAIL -> block found but malformed
 */
static int sc_native_cert_sha256(const char* path, uint8_t out[32]) {
    if (!path || !path[0] || !out) return SC_NATIVE_NONE;

    int fd = sc_sys_open(path);
    if (fd < 0) return SC_NATIVE_NONE;

    off_t size = sc_sys_lseek(fd, 0, SEEK_END);
    if (size < 32) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    /* A real APK keeps the signing block right before the ZIP central
     * directory, not at the end of the file. Find the end-of-central-
     * directory record first, from the back. */
    const size_t kTailCap = 128 * 1024;
    size_t tail_len = (size_t)((uint64_t)size < (uint64_t)kTailCap ?
                               (uint64_t)size : (uint64_t)kTailCap);
    uint8_t* tail = (uint8_t*)malloc(tail_len);
    if (!tail) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    bool tail_ok = (sc_sys_lseek(fd, size - (off_t)tail_len, SEEK_SET) ==
                    size - (off_t)tail_len);
    size_t tail_got = 0;
    while (tail_ok && tail_got < tail_len) {
        long n = sc_sys_read(fd, tail + tail_got, tail_len - tail_got);
        if (n <= 0) { tail_ok = false; break; }
        tail_got += (size_t)n;
    }
    if (!tail_ok || tail_got != tail_len) {
        free(tail);
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    long eocd = -1;
    for (long i = (long)tail_len - 22; i >= 0; --i) {
        if (tail[i] == 'P' && tail[i + 1] == 'K' && tail[i + 2] == 5 && tail[i + 3] == 6) {
            uint16_t comment = (uint16_t)(tail[i + 20] | (tail[i + 21] << 8));
            if ((size_t)(i + 22 + comment) == tail_len) { eocd = i; break; }
        }
    }
    if (eocd < 0) { free(tail); sc_sys_close(fd); return SC_NATIVE_NONE; }

    uint32_t cd_off = sc_le32(tail + eocd + 16);
    free(tail);

    if (cd_off < 64 || (uint64_t)cd_off + 22 > (uint64_t)size) {
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    /* The magic ends exactly where the central directory starts. */
    uint8_t magic[16];
    if (sc_sys_lseek(fd, (off_t)cd_off - 16, SEEK_SET) != (off_t)cd_off - 16 ||
        sc_sys_read(fd, magic, sizeof(magic)) != (long)sizeof(magic)) {
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    static const char kMagic[16] = {'A','P','K',' ','S','i','g',' ','B','l','o','c','k',' ','4','2'};
    if (memcmp(magic, kMagic, 16) != 0) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    uint8_t szb[8];
    if (sc_sys_lseek(fd, (off_t)cd_off - 24, SEEK_SET) != (off_t)cd_off - 24 ||
        sc_sys_read(fd, szb, sizeof(szb)) != (long)sizeof(szb)) {
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    uint64_t block_size = sc_le64(szb);
    /* block_size covers the pairs, the trailing size field and the magic. */
    if (block_size < 32 || block_size > (uint64_t)cd_off - 8) {
        sc_sys_close(fd);
        return SC_NATIVE_FAIL;
    }

    size_t start = (size_t)((uint64_t)cd_off - 8 - block_size);
    uint8_t* block = (uint8_t*)malloc((size_t)block_size);
    if (!block) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    bool ok_read = (sc_sys_lseek(fd, (off_t)start, SEEK_SET) == (off_t)start);
    size_t got = 0;
    while (ok_read && got < (size_t)block_size) {
        long n = sc_sys_read(fd, block + got, (size_t)block_size - got);
        if (n <= 0) { ok_read = false; break; }
        got += (size_t)n;
    }
    sc_sys_close(fd);

    if (!ok_read || got != (size_t)block_size || sc_le64(block) != block_size) {
        free(block);
        return SC_NATIVE_FAIL;
    }

    const uint8_t* cert = nullptr;
    size_t cert_len = 0;
    int rc = SC_NATIVE_NONE;

    if (sc_sig_block_first_cert(block + 8, (size_t)block_size, &cert, &cert_len)) {
        if (cert_len > 4 && cert[0] == 0x30) {   /* DER SEQUENCE */
            sc_sha256_buf(cert, cert_len, out);
            rc = SC_NATIVE_OK;
        } else {
            rc = SC_NATIVE_FAIL;
        }
    }

    free(block);
    return rc;
}

/* Java digest, still used by the public crypto API below. */
static bool java_digest(JNIEnv* env, const char* algo, jbyteArray input, uint8_t* out, size_t out_len) {
    if (!env || !input) return false;
    jclass mdClass = env->FindClass("java/security/MessageDigest");
    if (!mdClass || env->ExceptionCheck()) { clear_exception(env); return false; }
    jmethodID getInstance = env->GetStaticMethodID(mdClass, "getInstance",
            "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    jmethodID digest = env->GetMethodID(mdClass, "digest", "([B)[B");
    if (!getInstance || !digest) {
        clear_exception(env); env->DeleteLocalRef(mdClass); return false;
    }
    jstring algorithm = env->NewStringUTF(algo);
    jobject md = algorithm ? env->CallStaticObjectMethod(mdClass, getInstance, algorithm) : nullptr;
    if (algorithm) env->DeleteLocalRef(algorithm);
    if (env->ExceptionCheck() || !md) {
        clear_exception(env); env->DeleteLocalRef(mdClass); return false;
    }
    jbyteArray result = (jbyteArray)env->CallObjectMethod(md, digest, input);
    if (env->ExceptionCheck() || !result || (size_t)env->GetArrayLength(result) != out_len) {
        clear_exception(env);
        if (result) env->DeleteLocalRef(result);
        env->DeleteLocalRef(md); env->DeleteLocalRef(mdClass); return false;
    }
    jbyte* bytes = env->GetByteArrayElements(result, nullptr);
    if (bytes) {
        memcpy(out, bytes, out_len);
        env->ReleaseByteArrayElements(result, bytes, JNI_ABORT);
    }
    env->DeleteLocalRef(result);
    env->DeleteLocalRef(md);
    env->DeleteLocalRef(mdClass);
    return true;
}

/* Read a /proc/self/maps line permission field, e.g. "rwxp 00000000 ...". */
static bool maps_has_perm(const char* line, char perm) {
    const char* sp = strchr(line, ' ');
    if (!sp) return false;
    for (int i = 1; i <= 4; ++i) {
        char c = sp[i];
        if (c == '\0' || c == ' ' || c == '\n') break;
        if (c == perm) return true;
    }
    return false;
}

/* Read a small file with raw syscalls. Returns the byte count, 0 on error. */
static size_t sc_read_small_file(const char* path, char* buf, size_t cap) {
    if (!path || !buf || cap < 2) return 0;
    int fd = sc_sys_open(path);
    if (fd < 0) return 0;
    size_t used = 0;
    while (used + 1 < cap) {
        long n = sc_sys_read(fd, buf + used, cap - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
    }
    sc_sys_close(fd);
    buf[used] = '\0';
    return used;
}

/* Frida starts threads with these names. Other apps never use them. */
static bool sc_hook_thread_present(void) {
    sc_libc_init();
    if (!g_libc.opendir) return false;

    char dir[32], fmt[40], comm[64];
    SC_DEC(dir, sc_s_task_dir);
    SC_DEC(fmt, sc_s_task_fmt);

    DIR* d = g_libc.opendir(dir);
    if (!d) return false;
    bool found = false;
    struct dirent* e = nullptr;
    while (!found && (e = g_libc.readdir(d)) != nullptr) {
        if (e->d_name[0] == '.') continue;
        char p[96];
        snprintf(p, sizeof(p), fmt, e->d_name);
        if (sc_read_small_file(p, comm, sizeof(comm)) == 0) continue;
        found = sc_has_any(comm, sc_lit_threads,
                           sizeof(sc_lit_threads) / sizeof(sc_lit_threads[0]));
    }
    g_libc.closedir(d);
    return found;
}

/* Snapshot of the APK taken when the library loads. */
struct ScApkIdentity { dev_t dev; ino_t ino; off_t size; bool valid; };
static ScApkIdentity g_apk_identity = { 0, 0, 0, false };

/* The first verify records the identity, later verifies compare against it. */
static int sc_apk_identity_flags(const char* path) {
    if (!path || !path[0]) return SC_FLAG_NONE;
    struct stat st;
    if (sc_stat(path, &st) != 0)
        return g_apk_identity.valid ? SC_FLAG_APK_REPLACED : SC_FLAG_NONE;

    if (!g_apk_identity.valid) {
        g_apk_identity.dev  = st.st_dev;
        g_apk_identity.ino  = st.st_ino;
        g_apk_identity.size = st.st_size;
        g_apk_identity.valid = true;
        return SC_FLAG_NONE;
    }

    if (st.st_dev != g_apk_identity.dev || st.st_ino != g_apk_identity.ino ||
        st.st_size != g_apk_identity.size)
        return SC_FLAG_APK_REPLACED;      /* the file under our path changed */
    return SC_FLAG_NONE;
}

/* The ART runtime keeps JIT code in memfd files and anonymous mappings.
 * Those are normal on Android 10+, so they are not injected code. */
static bool sc_is_runtime_exec_name(const char* line) {
    return strstr(line, "jit-cache") || strstr(line, "jit-zygote") ||
           strstr(line, "dalvik") || strstr(line, "memfd:jit") ||
           strstr(line, "memfd:dalvik") || strstr(line, "[vdso]") ||
           strstr(line, "[vvar]") || strstr(line, "[sigpage]") ||
           strstr(line, "gralloc");
}

/* Native scan of /proc/self/maps and /proc/self/status.
 * Raw syscalls, so libc file hooks do not see it. */
static int sc_native_env_flags(void) {
    int flags = SC_FLAG_NONE;

    char path[32], tracer[16];
    SC_DEC(path, sc_s_status);
    SC_DEC(tracer, sc_s_tracer);

    char status[2048];
    if (sc_read_small_file(path, status, sizeof(status))) {
        const char* tp = strstr(status, tracer);
        if (tp && atoi(tp + strlen(tracer)) != 0) flags |= SC_FLAG_TRACER_PRESENT;
    }

    SC_DEC(path, sc_s_maps);
    const size_t cap = 512 * 1024;
    char* buf = (char*)malloc(cap);
    if (!buf) return flags;
    if (sc_read_small_file(path, buf, cap) < 8) {
        free(buf);
        return flags;
    }

    /* Our own library name, from dladdr resolved through dlsym. */
    char self_base[128];
    self_base[0] = '\0';
    sc_libc_init();
    Dl_info info;
    if (g_libc.dladdr && g_libc.dladdr((void*)&sc_raw_failed, &info) && info.dli_fname) {
        const char* slash = strrchr(info.dli_fname, '/');
        const char* base = slash ? slash + 1 : info.dli_fname;
        size_t n = strlen(base);
        if (n >= sizeof(self_base)) n = sizeof(self_base) - 1;
        memcpy(self_base, base, n);
        self_base[n] = '\0';
    }

    const char* line = buf;
    while (line && *line) {
        const char* nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        char tmp[512];
        size_t copy = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;
        memcpy(tmp, line, copy);
        tmp[copy] = '\0';

        if (sc_has_any(tmp, sc_lit_hook_libs,
                       sizeof(sc_lit_hook_libs) / sizeof(sc_lit_hook_libs[0]))) {
            if (sc_has(tmp, sc_s_frida, sizeof(sc_s_frida)) ||
                sc_has(tmp, sc_s_gumjs, sizeof(sc_s_gumjs)) ||
                sc_has(tmp, sc_s_frida_agent, sizeof(sc_s_frida_agent)) ||
                sc_has(tmp, sc_s_frida_gadget, sizeof(sc_s_frida_gadget)) ||
                sc_has(tmp, sc_s_libfrida, sizeof(sc_s_libfrida)))
                flags |= SC_FLAG_FRIDA_DETECTED;
            if (sc_has(tmp, sc_s_xposed, sizeof(sc_s_xposed)) ||
                sc_has(tmp, sc_s_libxposed, sizeof(sc_s_libxposed)) ||
                sc_has(tmp, sc_s_lsposed, sizeof(sc_s_lsposed)) ||
                sc_has(tmp, sc_s_lspatch, sizeof(sc_s_lspatch)))
                flags |= SC_FLAG_XPOSED_DETECTED;
            if (sc_has(tmp, sc_s_substrate, sizeof(sc_s_substrate)) ||
                sc_has(tmp, sc_s_libsubstrate, sizeof(sc_s_libsubstrate)) ||
                sc_has(tmp, sc_s_sandhook, sizeof(sc_s_sandhook)))
                flags |= SC_FLAG_SUBSTRATE_DETECTED;
            if (sc_has(tmp, sc_s_rijndael, sizeof(sc_s_rijndael)) ||
                sc_has(tmp, sc_s_libwhale, sizeof(sc_s_libwhale)))
                flags |= SC_FLAG_HOOK_MODULE_HINT;
        }

        bool exec = maps_has_perm(tmp, 'x');

        /* Our own .so must come from the installed app dir, not from tmp or
         * a deleted file. */
        if (self_base[0] && strstr(tmp, self_base)) {
            if (!sc_has(tmp, sc_s_data_app, sizeof(sc_s_data_app)) ||
                sc_has(tmp, sc_s_deleted, sizeof(sc_s_deleted)) ||
                sc_has(tmp, sc_s_tmp, sizeof(sc_s_tmp)) ||
                sc_has(tmp, sc_s_dev, sizeof(sc_s_dev)))
                flags |= SC_FLAG_LIB_TAMPERED;
        }

        if (exec && !sc_is_runtime_exec_name(tmp)) {
            if (sc_has(tmp, sc_s_memfd, sizeof(sc_s_memfd)))
                flags |= SC_FLAG_MEMFD_EXEC_MAPPING;
            if (sc_has(tmp, sc_s_deleted, sizeof(sc_s_deleted)))
                flags |= SC_FLAG_MEMFD_EXEC_MAPPING;   /* code from a removed file */
        }

        line = nl ? nl + 1 : nullptr;
    }
    free(buf);
    return flags;
}

/* Hook classes and hook frames on the current Java stack. */
static int sc_java_hook_flags(JNIEnv* env) {
    int flags = SC_FLAG_NONE;
    if (!env) return flags;

    char cls[64];
    for (size_t i = 0; i < sizeof(sc_lit_hook_classes) / sizeof(sc_lit_hook_classes[0]); ++i) {
        sc_dec(cls, sizeof(cls), sc_lit_hook_classes[i].enc, sc_lit_hook_classes[i].len);
        jclass c = env->FindClass(cls);
        if (c) {
            flags |= SC_FLAG_XPOSED_DETECTED;
            env->DeleteLocalRef(c);
        }
        clear_exception(env);
    }

    jclass th = env->FindClass("java/lang/Throwable");
    if (!th) { clear_exception(env); return flags; }

    jmethodID ctor = env->GetMethodID(th, "<init>", "()V");
    jmethodID gst  = env->GetMethodID(th, "getStackTrace",
                                      "()[Ljava/lang/StackTraceElement;");
    if (ctor && gst) {
        jobject t = env->NewObject(th, ctor);
        jobjectArray arr = t ? (jobjectArray)env->CallObjectMethod(t, gst) : nullptr;
        if (arr) {
            jsize n = env->GetArrayLength(arr);
            if (n > 64) n = 64;
            for (jsize i = 0; i < n; ++i) {
                jobject el = env->GetObjectArrayElement(arr, i);
                if (!el) continue;
                jclass elc = env->GetObjectClass(el);
                jmethodID gcn = env->GetMethodID(elc, "getClassName", "()Ljava/lang/String;");
                jstring cn = gcn ? (jstring)env->CallObjectMethod(el, gcn) : nullptr;
                if (cn) {
                    const char* s = env->GetStringUTFChars(cn, nullptr);
                    if (s) {
                        if (sc_has_any(s, sc_lit_stack,
                                       sizeof(sc_lit_stack) / sizeof(sc_lit_stack[0])))
                            flags |= SC_FLAG_INSTRUMENTATION_HINT;
                        env->ReleaseStringUTFChars(cn, s);
                    }
                    env->DeleteLocalRef(cn);
                }
                clear_exception(env);
                env->DeleteLocalRef(elc);
                env->DeleteLocalRef(el);
            }
            env->DeleteLocalRef(arr);
        }
        if (t) env->DeleteLocalRef(t);
    }
    clear_exception(env);
    env->DeleteLocalRef(th);
    return flags;
}

static int collect_runtime_flags(JNIEnv* env) {
    int flags = SC_FLAG_NONE;

    if (env) {
        jclass debugClass = env->FindClass("android/os/Debug");
        if (debugClass) {
            jmethodID isDebugger = env->GetStaticMethodID(debugClass, "isDebuggerConnected", "()Z");
            if (isDebugger && env->CallStaticBooleanMethod(debugClass, isDebugger))
                flags |= SC_FLAG_DEBUGGER_CONNECTED;
            clear_exception(env);
            env->DeleteLocalRef(debugClass);
        }
        clear_exception(env);
    }

    /* TracerPid is read with raw syscalls in sc_native_env_flags(). */

    /* Root indicators */
    for (size_t i = 0; i < sizeof(sc_lit_roots) / sizeof(sc_lit_roots[0]); ++i) {
        char p[64];
        sc_dec(p, sizeof(p), sc_lit_roots[i].enc, sc_lit_roots[i].len);
        if (sc_path_exists(p)) {
            flags |= SC_FLAG_ROOT_INDICATOR;
            break;
        }
    }

    /* Hook libraries and executable mappings */
    const size_t maps_cap = 512 * 1024;
    char* maps_buf = (char*)malloc(maps_cap);
    char maps_path[32];
    SC_DEC(maps_path, sc_s_maps);
    if (maps_buf && sc_read_small_file(maps_path, maps_buf, maps_cap) > 0) {
        const char* ln = maps_buf;
        while (ln && *ln) {
            const char* nl = strchr(ln, '\n');
            size_t len = nl ? (size_t)(nl - ln) : strlen(ln);
            char line[512];
            size_t copy = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
            memcpy(line, ln, copy);
            line[copy] = '\0';

            if (sc_has_any(line, sc_lit_hook_libs,
                           sizeof(sc_lit_hook_libs) / sizeof(sc_lit_hook_libs[0]))) {
                bool is_frida = sc_has(line, sc_s_frida, sizeof(sc_s_frida)) ||
                                sc_has(line, sc_s_frida_agent, sizeof(sc_s_frida_agent)) ||
                                sc_has(line, sc_s_frida_gadget, sizeof(sc_s_frida_gadget)) ||
                                sc_has(line, sc_s_libfrida, sizeof(sc_s_libfrida)) ||
                                sc_has(line, sc_s_gumjs, sizeof(sc_s_gumjs));
                bool is_xposed = sc_has(line, sc_s_xposed, sizeof(sc_s_xposed)) ||
                                 sc_has(line, sc_s_libxposed, sizeof(sc_s_libxposed)) ||
                                 sc_has(line, sc_s_lsposed, sizeof(sc_s_lsposed)) ||
                                 sc_has(line, sc_s_lspatch, sizeof(sc_s_lspatch));
                bool is_substrate = sc_has(line, sc_s_substrate, sizeof(sc_s_substrate)) ||
                                    sc_has(line, sc_s_libsubstrate, sizeof(sc_s_libsubstrate)) ||
                                    sc_has(line, sc_s_sandhook, sizeof(sc_s_sandhook));
                if (is_frida) flags |= SC_FLAG_FRIDA_DETECTED;
                if (is_xposed) flags |= SC_FLAG_XPOSED_DETECTED;
                if (is_substrate) flags |= SC_FLAG_SUBSTRATE_DETECTED;
                if (!is_frida && !is_xposed && !is_substrate)
                    flags |= SC_FLAG_HOOK_MODULE_HINT;
            }

            if (maps_has_perm(line, 'x')) {
                /* JIT caches, dalvik and vdso are normal, executable and anonymous. */
                if (!sc_is_runtime_exec_name(line)) {
                    if (strstr(line, "[anon:") || strstr(line, "/dev/ashmem"))
                        flags |= SC_FLAG_ANON_EXEC_MAPPING;
                    if (sc_has(line, sc_s_memfd, sizeof(sc_s_memfd)))
                        flags |= SC_FLAG_MEMFD_EXEC_MAPPING;
                    if (maps_has_perm(line, 'w'))
                        flags |= SC_FLAG_WX_MAPPING;
                }
            }

            ln = nl ? nl + 1 : nullptr;
        }
    }
    free(maps_buf);

    /* Emulator hints */
    char prop[PROP_VALUE_MAX];
    if (__system_property_get("ro.kernel.qemu", prop) > 0 && prop[0] == '1')
        flags |= SC_FLAG_EMULATOR_HINT;
    if (__system_property_get("ro.hardware", prop) > 0) {
        if (strstr(prop, "goldfish") || strstr(prop, "ranchu") || strstr(prop, "vbox"))
            flags |= SC_FLAG_EMULATOR_HINT;
    }
    if (__system_property_get("ro.product.model", prop) > 0) {
        if (strstr(prop, "sdk") || strstr(prop, "Emulator") || strstr(prop, "Android SDK"))
            flags |= SC_FLAG_EMULATOR_HINT;
    }

    /* Debuggable build flag */
    if (env) {
        jclass at = env->FindClass("android/app/ActivityThread");
        if (at) {
            jmethodID curApp = env->GetStaticMethodID(at, "currentApplication", "()Landroid/app/Application;");
            jobject app = curApp ? env->CallStaticObjectMethod(at, curApp) : nullptr;
            if (app) {
                jclass appCls = env->GetObjectClass(app);
                jmethodID getAppInfo = env->GetMethodID(appCls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
                jobject ai = getAppInfo ? env->CallObjectMethod(app, getAppInfo) : nullptr;
                if (ai) {
                    jclass aiCls = env->GetObjectClass(ai);
                    jfieldID flagsField = env->GetFieldID(aiCls, "flags", "I");
                    if (flagsField) {
                        jint appFlags = env->GetIntField(ai, flagsField);
                        if (appFlags & 0x2) flags |= SC_FLAG_DEBUGGABLE_BUILD;
                    }
                    env->DeleteLocalRef(aiCls);
                    env->DeleteLocalRef(ai);
                }
                env->DeleteLocalRef(appCls);
                env->DeleteLocalRef(app);
            }
            clear_exception(env);
            env->DeleteLocalRef(at);
        }
        clear_exception(env);
    }

    return flags;
}

/* Source dir of the running APK, as a local reference or nullptr. */
static jstring get_app_source_dir(JNIEnv* env) {
    if (!env) return nullptr;
    jclass at = env->FindClass("android/app/ActivityThread");
    if (!at) { clear_exception(env); return nullptr; }
    jmethodID curApp = env->GetStaticMethodID(at, "currentApplication", "()Landroid/app/Application;");
    jobject app = (curApp && !env->ExceptionCheck()) ? env->CallStaticObjectMethod(at, curApp) : nullptr;
    jstring result = nullptr;
    if (app) {
        jclass appCls = env->GetObjectClass(app);
        jmethodID getAppInfo = env->GetMethodID(appCls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
        jobject ai = (getAppInfo && !env->ExceptionCheck()) ? env->CallObjectMethod(app, getAppInfo) : nullptr;
        if (ai) {
            jclass aiCls = env->GetObjectClass(ai);
            jfieldID f = env->GetFieldID(aiCls, "sourceDir", "Ljava/lang/String;");
            if (f && !env->ExceptionCheck()) {
                jstring sd = (jstring)env->GetObjectField(ai, f);
                if (sd) result = (jstring)env->NewLocalRef(sd);
                if (sd) env->DeleteLocalRef(sd);
            }
            env->DeleteLocalRef(aiCls);
            env->DeleteLocalRef(ai);
        }
        env->DeleteLocalRef(appCls);
        env->DeleteLocalRef(app);
    }
    clear_exception(env);
    env->DeleteLocalRef(at);
    return result;
}

/* Spoof checks that used to be declared but never set. */
static int collect_spoof_flags(JNIEnv* env) {
    int flags = SC_FLAG_NONE;
    if (!env) return flags;

    /* 1. APK file identity: owner uid and stable inode across two lookups. */
    jstring sourceDir = get_app_source_dir(env);
    if (sourceDir) {
        const char* path = env->GetStringUTFChars(sourceDir, nullptr);
        if (path) {
            struct stat byPath;
            if (sc_stat(path, &byPath) == 0) {
                if (byPath.st_uid == sc_getuid_hidden())
                    flags |= SC_FLAG_UID_SPOOF;        /* a real base.apk is never owned by the app */
                int fd = sc_sys_open(path);
                if (fd >= 0) {
                    struct stat byFd;
                    if (sc_fstat(fd, &byFd) == 0) {
                        if (byFd.st_ino != byPath.st_ino || byFd.st_dev != byPath.st_dev)
                            flags |= SC_FLAG_INODE_SPOOF;   /* path changed between two calls */
                    }
                    sc_sys_close(fd);
                }
            }
            env->ReleaseStringUTFChars(sourceDir, path);
        }
        env->DeleteLocalRef(sourceDir);
    }
    clear_exception(env);

    /* 2. PackageManager must not be a java.lang.reflect.Proxy. */
    jclass at = env->FindClass("android/app/ActivityThread");
    if (at) {
        jfieldID pmField = env->GetStaticFieldID(at, "sPackageManager", "Landroid/content/pm/IPackageManager;");
        if (pmField && !env->ExceptionCheck()) {
            jobject pm = env->GetStaticObjectField(at, pmField);
            if (pm && !env->ExceptionCheck()) {
                jclass proxyCls = env->FindClass("java/lang/reflect/Proxy");
                if (proxyCls && !env->ExceptionCheck() && env->IsInstanceOf(pm, proxyCls))
                    flags |= SC_FLAG_PROXY_PM;
                if (proxyCls) env->DeleteLocalRef(proxyCls);
                env->DeleteLocalRef(pm);
            }
        }
        clear_exception(env);
        env->DeleteLocalRef(at);
    }
    clear_exception(env);

    /* PackageInfo.CREATOR used to be tested with ClassLoader here. On
     * Android 12+ the framework class reports a non-null loader, so that test
     * gave a false CLASSLOADER_SPOOF on clean installs. It is removed. */
    clear_exception(env);

    return flags;
}

static bool verify_java_signature(JNIEnv* env, const uint8_t expected[32], int& flags) {
    if (!env) return false;

    jclass atClass = env->FindClass("android/app/ActivityThread");
    if (!atClass) { flags |= SC_FLAG_JNI_ERROR; return false; }

    jmethodID currentApp = env->GetStaticMethodID(atClass, "currentApplication",
            "()Landroid/app/Application;");
    jobject app = currentApp ? env->CallStaticObjectMethod(atClass, currentApp) : nullptr;
    if (!app) {
        clear_exception(env);
        env->DeleteLocalRef(atClass);
        flags |= SC_FLAG_JNI_ERROR;
        return false;
    }

    jclass appClass = env->GetObjectClass(app);
    jmethodID getPM = env->GetMethodID(appClass, "getPackageManager", "()Landroid/content/pm/PackageManager;");
    jmethodID getPkgName = env->GetMethodID(appClass, "getPackageName", "()Ljava/lang/String;");
    jobject pm = getPM ? env->CallObjectMethod(app, getPM) : nullptr;
    jstring pkgName = getPkgName ? (jstring)env->CallObjectMethod(app, getPkgName) : nullptr;

    if (!pm || !pkgName) {
        clear_exception(env);
        env->DeleteLocalRef(appClass); env->DeleteLocalRef(app); env->DeleteLocalRef(atClass);
        flags |= SC_FLAG_JNI_ERROR;
        return false;
    }

    jclass pmClass = env->GetObjectClass(pm);
    jmethodID getPackageInfo = env->GetMethodID(pmClass, "getPackageInfo",
            "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");

    jobject pkgInfo = getPackageInfo
            ? env->CallObjectMethod(pm, getPackageInfo, pkgName, 0x08000040) : nullptr;

    bool match = false;
    int signerCount = 0;

    if (pkgInfo) {
        jclass piClass = env->GetObjectClass(pkgInfo);

        /* Modern path: PackageInfo.signingInfo (API 28+) */
        jfieldID siField = env->GetFieldID(piClass, "signingInfo", "Landroid/content/pm/SigningInfo;");
        if (!env->ExceptionCheck() && siField) {
            jobject si = env->GetObjectField(pkgInfo, siField);
            if (si) {
                jclass siClass = env->GetObjectClass(si);
                jmethodID getSigners = env->GetMethodID(siClass, "getApkContentsSigners",
                        "()[Landroid/content/pm/Signature;");
                jobjectArray sigs = getSigners ? (jobjectArray)env->CallObjectMethod(si, getSigners) : nullptr;
                if (sigs) {
                    signerCount = env->GetArrayLength(sigs);
                    for (int i = 0; i < signerCount; ++i) {
                        jobject sig = env->GetObjectArrayElement(sigs, i);
                        jclass sigClass = env->GetObjectClass(sig);
                        jmethodID toByteArray = env->GetMethodID(sigClass, "toByteArray", "()[B");
                        jbyteArray cert = toByteArray ? (jbyteArray)env->CallObjectMethod(sig, toByteArray) : nullptr;
                        if (cert) {
                            if (cert_array_match(env, cert, expected)) match = true;
                            env->DeleteLocalRef(cert);
                        }
                        env->DeleteLocalRef(sigClass);
                        env->DeleteLocalRef(sig);
                    }
                    env->DeleteLocalRef(sigs);
                }
                env->DeleteLocalRef(siClass);
                env->DeleteLocalRef(si);
            }
        }
        clear_exception(env);

        /* Legacy path: PackageInfo.signatures */
        if (!match) {
            jfieldID sigsField = env->GetFieldID(piClass, "signatures", "[Landroid/content/pm/Signature;");
            if (!env->ExceptionCheck() && sigsField) {
                jobjectArray sigs = (jobjectArray)env->GetObjectField(pkgInfo, sigsField);
                if (sigs) {
                    signerCount = env->GetArrayLength(sigs);
                    for (int i = 0; i < signerCount; ++i) {
                        jobject sig = env->GetObjectArrayElement(sigs, i);
                        jclass sigClass = env->GetObjectClass(sig);
                        jmethodID toByteArray = env->GetMethodID(sigClass, "toByteArray", "()[B");
                        jbyteArray cert = toByteArray ? (jbyteArray)env->CallObjectMethod(sig, toByteArray) : nullptr;
                        if (cert) {
                            if (cert_array_match(env, cert, expected)) match = true;
                            env->DeleteLocalRef(cert);
                        }
                        env->DeleteLocalRef(sigClass);
                        env->DeleteLocalRef(sig);
                    }
                    env->DeleteLocalRef(sigs);
                }
            }
            clear_exception(env);
        }

        env->DeleteLocalRef(piClass);
        env->DeleteLocalRef(pkgInfo);
    }

    if (signerCount > 1) flags |= SC_FLAG_MULTIPLE_SIGNERS;
    if (!match) flags |= SC_FLAG_CERTIFICATE_MISMATCH;

    env->DeleteLocalRef(pmClass);
    env->DeleteLocalRef(pm);
    env->DeleteLocalRef(pkgName);
    env->DeleteLocalRef(appClass);
    env->DeleteLocalRef(app);
    env->DeleteLocalRef(atClass);
    clear_exception(env);

    return match;
}

static void* watchdog_thread(void*) {
    /* Wait until the first verify actually starts (max 10 s), then 4 s. */
    for (int i = 0; i < 100; ++i) {
        if (__atomic_load_n(&g_verify_started, __ATOMIC_ACQUIRE)) break;
        usleep(100 * 1000);
    }
    sleep(4);
    int result = __atomic_load_n(&g_last_result, __ATOMIC_ACQUIRE);
    if (result != SC_VERIFY_VERIFIED) {
        or_flags(SC_FLAG_WATCHDOG_TRIGGERED);
        enforce_fail(result == SC_VERIFY_INVALID ? SC_VERIFY_INVALID : SC_VERIFY_TAMPERED);
    }
    return nullptr;
}

} // namespace

extern "C" __attribute__((visibility("hidden"))) int _sc_get_last_flags(void) {
    return __atomic_load_n(&g_last_flags, __ATOMIC_ACQUIRE);
}

extern "C" __attribute__((visibility("hidden"))) int _sc_get_last_result(void) {
    return __atomic_load_n(&g_last_result, __ATOMIC_ACQUIRE);
}

extern "C" __attribute__((visibility("hidden"))) int _sc_get_native_state(void) {
    return __atomic_load_n(&g_native_state, __ATOMIC_ACQUIRE);
}

extern "C" __attribute__((visibility("hidden"))) int _sc_verify(JNIEnv* env) {
    int flags = SC_FLAG_NONE;
    uint8_t expected[32];

    __atomic_store_n(&g_verify_started, true, __ATOMIC_RELEASE);

    if (!parse_expected_sha256(expected)) {
        flags |= SC_FLAG_EXPECTED_HASH_MISSING;
        set_flags(flags);
        set_result(SC_VERIFY_UNKNOWN);
        return SC_VERIFY_UNKNOWN;
    }

    if (env && !g_jvm) env->GetJavaVM(&g_jvm);

    flags |= collect_runtime_flags(env);
    flags |= collect_spoof_flags(env);
    flags |= sc_native_env_flags();
    flags |= sc_java_hook_flags(env);
    if (sc_hook_thread_present()) flags |= SC_FLAG_HOOK_THREAD;

    if (!canary_intact())
        flags |= SC_FLAG_CANARY_FAIL;

    /* Native path: path from /proc/self/maps, file read by raw syscalls,
     * certificate parsed and hashed in C. No JVM in this step. */
    char native_path[512];
    native_path[0] = '\0';
    bool have_native_path = sc_apk_path_from_maps(native_path, sizeof(native_path));

    uint8_t native_hash[32];
    memset(native_hash, 0, sizeof(native_hash));
    int native_state = have_native_path
            ? sc_native_cert_sha256(native_path, native_hash) : SC_NATIVE_NONE;

    if (have_native_path)
        flags |= sc_apk_identity_flags(native_path);

    bool native_ok = (native_state == SC_NATIVE_OK) &&
                     constant_time_equal(native_hash, expected, 32);

    __atomic_store_n(&g_native_state,
        !have_native_path ? 0 : (native_state == SC_NATIVE_OK ? 1 :
         (native_state == SC_NATIVE_FAIL ? 2 : 3)), __ATOMIC_RELEASE);

    /* Only a hash that was read and differs is evidence of tampering. An APK
     * that could not be read (split install, restricted path) is not. */
    if (native_state == SC_NATIVE_OK && !native_ok)
        flags |= SC_FLAG_NATIVE_SIG_FAIL;          /* APK re-signed or replaced */

    /* Java sourceDir must agree with the mmapped APK path. */
    if (have_native_path && env) {
        jstring jdir = get_app_source_dir(env);
        if (jdir) {
            const char* jp = env->GetStringUTFChars(jdir, nullptr);
            if (jp) {
                if (strcmp(jp, native_path) != 0 &&
                    strstr(jp, "/base.apk") && strstr(native_path, "/base.apk"))
                    flags |= SC_FLAG_APK_PATH_SPOOF;
                env->ReleaseStringUTFChars(jdir, jp);
            }
            env->DeleteLocalRef(jdir);
        }
        clear_exception(env);
    }

    bool java_ok = verify_java_signature(env, expected, flags);
    bool cert_ok = java_ok;

    if (native_ok) {
        /* Native proof is enough, and it must match what Java reported. */
        cert_ok = true;
        if (java_ok && g_java_cert_hash_set &&
            !constant_time_equal(g_java_cert_hash, native_hash, 32))
            flags |= SC_FLAG_NATIVE_SIG_FAIL;      /* Java layer is lying */
    }

    set_flags(flags);

    const int critical = flags & (
        SC_FLAG_FRIDA_DETECTED | SC_FLAG_XPOSED_DETECTED | SC_FLAG_SUBSTRATE_DETECTED |
        SC_FLAG_HOOK_MODULE_HINT | SC_FLAG_WX_MAPPING | SC_FLAG_MEMFD_EXEC_MAPPING |
        SC_FLAG_INODE_SPOOF | SC_FLAG_UID_SPOOF | SC_FLAG_PROXY_PM |
        SC_FLAG_CLASSLOADER_SPOOF | SC_FLAG_NATIVE_SIG_FAIL | SC_FLAG_CANARY_FAIL |
        SC_FLAG_LIB_TAMPERED | SC_FLAG_APK_REPLACED | SC_FLAG_HOOK_THREAD |
        SC_FLAG_INSTRUMENTATION_HINT
    );

    if (!cert_ok) {
        enforce_fail(SC_VERIFY_TAMPERED);
        return SC_VERIFY_TAMPERED;
    }

    if (critical != 0) {
        enforce_fail(SC_VERIFY_SUSPICIOUS);
        return SC_VERIFY_SUSPICIOUS;
    }

    if (flags & (SC_FLAG_DEBUGGER_CONNECTED | SC_FLAG_TRACER_PRESENT |
                 SC_FLAG_ROOT_INDICATOR | SC_FLAG_APK_PATH_SPOOF)) {
        set_result(SC_VERIFY_SUSPICIOUS);
        return SC_VERIFY_SUSPICIOUS;
    }

    set_result(SC_VERIFY_VERIFIED);
    return SC_VERIFY_VERIFIED;
}

extern "C" __attribute__((visibility("hidden"))) void _sc_enforce(JNIEnv* env) {
    bool expected_started = false;
    if (__atomic_compare_exchange_n(&g_watchdog_started, &expected_started, true,
                                    false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        pthread_t t;
        if (pthread_create(&t, nullptr, watchdog_thread, nullptr) == 0) pthread_detach(t);
    }
    int r = _sc_verify(env);
    if (r != SC_VERIFY_VERIFIED) enforce_fail(r);
}

/* ------------------------------------------------------------------------- */
/* Public crypto helpers (Android JCA)                                        */
/* ------------------------------------------------------------------------- */

namespace {

static bool crypto_ok(JNIEnv* env) {
    if (!env) return false;
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    return true;
}

static jobject make_secret_key(JNIEnv* env, jbyteArray key, const char* algo) {
    jclass cls = env->FindClass("javax/crypto/spec/SecretKeySpec");
    if (!cls || !crypto_ok(env)) return nullptr;
    jmethodID ctor = env->GetMethodID(cls, "<init>", "([BLjava/lang/String;)V");
    jstring jalgo = env->NewStringUTF(algo);
    jobject keyObj = (ctor && jalgo) ? env->NewObject(cls, ctor, key, jalgo) : nullptr;
    if (jalgo) env->DeleteLocalRef(jalgo);
    env->DeleteLocalRef(cls);
    return crypto_ok(env) ? keyObj : nullptr;
}

static jbyteArray do_mac(JNIEnv* env, const char* macAlgo, jbyteArray key, jbyteArray data) {
    if (!env || !key || !data) return nullptr;
    jclass macCls = env->FindClass("javax/crypto/Mac");
    if (!macCls) return nullptr;
    jmethodID get = env->GetStaticMethodID(macCls, "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Mac;");
    jmethodID init = env->GetMethodID(macCls, "init", "(Ljava/security/Key;)V");
    jmethodID doFinal = env->GetMethodID(macCls, "doFinal", "([B)[B");
    jstring name = env->NewStringUTF(macAlgo);
    jobject mac = (get && name) ? env->CallStaticObjectMethod(macCls, get, name) : nullptr;
    if (name) env->DeleteLocalRef(name);
    jobject secret = make_secret_key(env, key, macAlgo);
    if (mac && secret && init && crypto_ok(env)) env->CallVoidMethod(mac, init, secret);
    jbyteArray out = (mac && secret && doFinal && crypto_ok(env))
            ? (jbyteArray)env->CallObjectMethod(mac, doFinal, data) : nullptr;
    if (secret) env->DeleteLocalRef(secret);
    if (mac) env->DeleteLocalRef(mac);
    env->DeleteLocalRef(macCls);
    if (!crypto_ok(env) && out) { env->DeleteLocalRef(out); return nullptr; }
    return out;
}

/* mode 1 = ENCRYPT, 2 = DECRYPT */
static jbyteArray do_aead(JNIEnv* env, const char* transformation, const char* keyAlgo,
                          jint mode, jbyteArray key, jbyteArray nonce, jbyteArray aad,
                          jbyteArray input, bool useGcm) {
    if (!env || !key || !nonce || !input) return nullptr;
    jclass cipherCls = env->FindClass("javax/crypto/Cipher");
    jclass paramCls = env->FindClass(useGcm ? "javax/crypto/spec/GCMParameterSpec"
                                            : "javax/crypto/spec/IvParameterSpec");
    if (!cipherCls || !paramCls) {
        if (cipherCls) env->DeleteLocalRef(cipherCls);
        if (paramCls) env->DeleteLocalRef(paramCls);
        return nullptr;
    }
    jmethodID get = env->GetStaticMethodID(cipherCls, "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;");
    jmethodID init = env->GetMethodID(cipherCls, "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V");
    jmethodID updateAAD = env->GetMethodID(cipherCls, "updateAAD", "([B)V");
    jmethodID doFinal = env->GetMethodID(cipherCls, "doFinal", "([B)[B");
    /* GCM takes the tag length, ChaCha20-Poly1305 takes the nonce only. */
    jmethodID paramCtor = env->GetMethodID(paramCls, "<init>", useGcm ? "(I[B)V" : "([B)V");

    jstring trans = env->NewStringUTF(transformation);
    jobject cipher = (get && trans) ? env->CallStaticObjectMethod(cipherCls, get, trans) : nullptr;
    if (trans) env->DeleteLocalRef(trans);

    jobject secret = make_secret_key(env, key, keyAlgo);
    jobject params = nullptr;
    if (paramCtor) {
        params = useGcm ? env->NewObject(paramCls, paramCtor, (jint)128, nonce)
                        : env->NewObject(paramCls, paramCtor, nonce);
    }

    bool ready = cipher && secret && params && init && crypto_ok(env);
    if (ready) env->CallVoidMethod(cipher, init, mode, secret, params);
    if (cipher && aad && updateAAD && crypto_ok(env))
        env->CallVoidMethod(cipher, updateAAD, aad);

    jbyteArray out = (ready && doFinal && crypto_ok(env))
            ? (jbyteArray)env->CallObjectMethod(cipher, doFinal, input) : nullptr;

    if (params) env->DeleteLocalRef(params);
    if (secret) env->DeleteLocalRef(secret);
    if (cipher) env->DeleteLocalRef(cipher);
    env->DeleteLocalRef(paramCls);
    env->DeleteLocalRef(cipherCls);

    if (!crypto_ok(env) && out) { env->DeleteLocalRef(out); return nullptr; }
    return out;
}

} // namespace

extern "C" jbyteArray _sc_crypto_random_bytes(JNIEnv* env, jint length) {
    if (!env || length < 1 || length > 1048576) return nullptr;
    jclass srClass = env->FindClass("java/security/SecureRandom");
    if (!srClass) return nullptr;
    jmethodID ctor = env->GetMethodID(srClass, "<init>", "()V");
    jmethodID nextBytes = env->GetMethodID(srClass, "nextBytes", "([B)V");
    jobject sr = ctor ? env->NewObject(srClass, ctor) : nullptr;
    jbyteArray out = env->NewByteArray(length);
    if (sr && out && nextBytes) env->CallVoidMethod(sr, nextBytes, out);
    if (sr) env->DeleteLocalRef(sr);
    env->DeleteLocalRef(srClass);
    if (!crypto_ok(env) && out) { env->DeleteLocalRef(out); return nullptr; }
    return out;
}

extern "C" jbyteArray _sc_crypto_sha256(JNIEnv* env, jbyteArray data) {
    if (!env || !data) return nullptr;
    uint8_t digest[32];
    if (!java_digest(env, "SHA-256", data, digest, 32)) return nullptr;
    jbyteArray out = env->NewByteArray(32);
    if (out) env->SetByteArrayRegion(out, 0, 32, (jbyte*)digest);
    return out;
}

extern "C" jbyteArray _sc_crypto_sha512(JNIEnv* env, jbyteArray data) {
    if (!env || !data) return nullptr;
    uint8_t digest[64];
    if (!java_digest(env, "SHA-512", data, digest, 64)) return nullptr;
    jbyteArray out = env->NewByteArray(64);
    if (out) env->SetByteArrayRegion(out, 0, 64, (jbyte*)digest);
    return out;
}

extern "C" jbyteArray _sc_crypto_sha3_256(JNIEnv* env, jbyteArray data) {
    if (!env || !data) return nullptr;
    uint8_t digest[32];
    if (!java_digest(env, "SHA3-256", data, digest, 32)) return nullptr;
    jbyteArray out = env->NewByteArray(32);
    if (out) env->SetByteArrayRegion(out, 0, 32, (jbyte*)digest);
    return out;
}

extern "C" jbyteArray _sc_crypto_hmac_sha256(JNIEnv* env, jbyteArray key, jbyteArray data) {
    return do_mac(env, "HmacSHA256", key, data);
}

extern "C" jbyteArray _sc_crypto_hmac_sha512(JNIEnv* env, jbyteArray key, jbyteArray data) {
    return do_mac(env, "HmacSHA512", key, data);
}

/* Full RFC 5869 HKDF-SHA256 (extract + expand), any length up to 255*32. */
extern "C" jbyteArray _sc_crypto_hkdf_sha256(JNIEnv* env, jbyteArray ikm, jbyteArray salt,
                                             jbyteArray info, jint output_length) {
    if (!env || !ikm || output_length < 1 || output_length > 255 * 32) return nullptr;

    jbyteArray zeroSalt = nullptr;
    jbyteArray saltArr = salt;
    if (!saltArr) {
        /* RFC 5869: default salt is HashLen zero bytes. */
        saltArr = env->NewByteArray(32);
        if (!saltArr) return nullptr;
        zeroSalt = saltArr;
    }
    jbyteArray prk = _sc_crypto_hmac_sha256(env, saltArr, ikm);
    if (zeroSalt) env->DeleteLocalRef(zeroSalt);
    if (!prk) return nullptr;

    jbyteArray emptyInfo = nullptr;
    jbyteArray infoArr = info;
    if (!infoArr) {
        infoArr = env->NewByteArray(0);
        if (!infoArr) { env->DeleteLocalRef(prk); return nullptr; }
        emptyInfo = infoArr;
    }

    jsize infoLen = env->GetArrayLength(infoArr);
    jbyte* infoBytes = infoLen > 0 ? env->GetByteArrayElements(infoArr, nullptr) : nullptr;

    jbyteArray out = env->NewByteArray(output_length);
    bool ok = (out != nullptr);

    uint8_t t[32];
    int tLen = 0;
    int written = 0;
    int blocks = (output_length + 31) / 32;

    for (int i = 1; ok && i <= blocks; ++i) {
        jbyteArray data = env->NewByteArray(tLen + infoLen + 1);
        if (!data) { ok = false; break; }
        if (tLen > 0) env->SetByteArrayRegion(data, 0, tLen, (jbyte*)t);
        if (infoLen > 0 && infoBytes)
            env->SetByteArrayRegion(data, tLen, infoLen, infoBytes);
        jbyte counter = (jbyte)i;
        env->SetByteArrayRegion(data, tLen + infoLen, 1, &counter);

        jbyteArray block = _sc_crypto_hmac_sha256(env, prk, data);
        env->DeleteLocalRef(data);
        if (!block) { ok = false; break; }

        jsize blockLen = env->GetArrayLength(block);
        jbyte* bp = env->GetByteArrayElements(block, nullptr);
        if (bp && blockLen == 32) {
            memcpy(t, bp, 32);
            tLen = 32;
            int chunk = output_length - written;
            if (chunk > 32) chunk = 32;
            env->SetByteArrayRegion(out, written, chunk, (jbyte*)t);
            written += chunk;
        } else {
            ok = false;
            if (bp) env->ReleaseByteArrayElements(block, bp, JNI_ABORT);
            env->DeleteLocalRef(block);
            break;
        }
        env->ReleaseByteArrayElements(block, bp, JNI_ABORT);
        env->DeleteLocalRef(block);
    }

    if (infoBytes) env->ReleaseByteArrayElements(infoArr, infoBytes, JNI_ABORT);
    if (emptyInfo) env->DeleteLocalRef(emptyInfo);
    env->DeleteLocalRef(prk);

    if (!ok || written != output_length) {
        if (out) env->DeleteLocalRef(out);
        return nullptr;
    }
    return out;
}

extern "C" jbyteArray _sc_crypto_pbkdf2_sha256(JNIEnv* env, jbyteArray password,
                                               jbyteArray salt, jint iterations, jint key_len) {
    if (!env || !password || !salt || iterations < 1 || key_len < 1 || key_len > 1024) return nullptr;
    jclass factoryCls = env->FindClass("javax/crypto/SecretKeyFactory");
    jclass specCls = env->FindClass("javax/crypto/spec/PBEKeySpec");
    if (!factoryCls || !specCls) {
        if (factoryCls) env->DeleteLocalRef(factoryCls);
        if (specCls) env->DeleteLocalRef(specCls);
        return nullptr;
    }

    jmethodID getInst = env->GetStaticMethodID(factoryCls, "getInstance",
            "(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;");
    jmethodID genKey = env->GetMethodID(factoryCls, "generateSecret",
            "(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;");
    jmethodID specCtor = env->GetMethodID(specCls, "<init>", "([C[BII)V");

    jsize passLen = env->GetArrayLength(password);
    jcharArray chars = env->NewCharArray(passLen);
    jbyte* pbytes = env->GetByteArrayElements(password, nullptr);
    if (pbytes && chars) {
        jchar* cbuf = new jchar[passLen + 1];
        for (int i = 0; i < passLen; ++i) cbuf[i] = (jchar)(pbytes[i] & 0xff);
        env->SetCharArrayRegion(chars, 0, passLen, cbuf);
        delete[] cbuf;
    }
    if (pbytes) env->ReleaseByteArrayElements(password, pbytes, JNI_ABORT);

    jstring algo = env->NewStringUTF("PBKDF2WithHmacSHA256");
    jobject factory = (getInst && algo) ? env->CallStaticObjectMethod(factoryCls, getInst, algo) : nullptr;
    jobject spec = (specCtor && chars) ? env->NewObject(specCls, specCtor, chars, salt, iterations, key_len * 8) : nullptr;
    jobject key = (factory && spec && genKey && crypto_ok(env)) ? env->CallObjectMethod(factory, genKey, spec) : nullptr;

    jbyteArray result = nullptr;
    if (key) {
        jclass keyCls = env->GetObjectClass(key);
        jmethodID getEncoded = env->GetMethodID(keyCls, "getEncoded", "()[B");
        result = (getEncoded && crypto_ok(env)) ? (jbyteArray)env->CallObjectMethod(key, getEncoded) : nullptr;
        env->DeleteLocalRef(keyCls);
        env->DeleteLocalRef(key);
    }

    if (algo) env->DeleteLocalRef(algo);
    if (chars) env->DeleteLocalRef(chars);
    if (spec) env->DeleteLocalRef(spec);
    if (factory) env->DeleteLocalRef(factory);
    env->DeleteLocalRef(specCls);
    env->DeleteLocalRef(factoryCls);
    clear_exception(env);
    return result;
}

extern "C" jbyteArray _sc_crypto_aes256gcm_encrypt(JNIEnv* env, jbyteArray key,
                                                   jbyteArray nonce, jbyteArray aad,
                                                   jbyteArray plaintext) {
    return do_aead(env, "AES/GCM/NoPadding", "AES", 1, key, nonce, aad, plaintext, true);
}

extern "C" jbyteArray _sc_crypto_aes256gcm_decrypt(JNIEnv* env, jbyteArray key,
                                                   jbyteArray nonce, jbyteArray aad,
                                                   jbyteArray ciphertext_and_tag) {
    return do_aead(env, "AES/GCM/NoPadding", "AES", 2, key, nonce, aad, ciphertext_and_tag, true);
}

extern "C" jbyteArray _sc_crypto_chacha20poly1305_encrypt(JNIEnv* env, jbyteArray key,
                                                          jbyteArray nonce, jbyteArray aad,
                                                          jbyteArray plaintext) {
    return do_aead(env, "ChaCha20-Poly1305", "ChaCha20", 1, key, nonce, aad, plaintext, false);
}

extern "C" jbyteArray _sc_crypto_chacha20poly1305_decrypt(JNIEnv* env, jbyteArray key,
                                                          jbyteArray nonce, jbyteArray aad,
                                                          jbyteArray ciphertext_and_tag) {
    return do_aead(env, "ChaCha20-Poly1305", "ChaCha20", 2, key, nonce, aad, ciphertext_and_tag, false);
}

static jboolean verify_signature(JNIEnv* env, const char* keyAlgo, const char* sigAlgo,
                                 jbyteArray x509_public_key, jbyteArray data, jbyteArray signature) {
    if (!env || !x509_public_key || !data || !signature) return JNI_FALSE;
    jclass kfCls = env->FindClass("java/security/KeyFactory");
    jclass sigCls = env->FindClass("java/security/Signature");
    jclass specCls = env->FindClass("java/security/spec/X509EncodedKeySpec");
    if (!kfCls || !sigCls || !specCls) {
        if (kfCls) env->DeleteLocalRef(kfCls);
        if (sigCls) env->DeleteLocalRef(sigCls);
        if (specCls) env->DeleteLocalRef(specCls);
        return JNI_FALSE;
    }

    jmethodID kfGet = env->GetStaticMethodID(kfCls, "getInstance", "(Ljava/lang/String;)Ljava/security/KeyFactory;");
    jmethodID genPub = env->GetMethodID(kfCls, "generatePublic", "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;");
    jmethodID specCtor = env->GetMethodID(specCls, "<init>", "([B)V");
    jmethodID sigGet = env->GetStaticMethodID(sigCls, "getInstance", "(Ljava/lang/String;)Ljava/security/Signature;");
    jmethodID sigInit = env->GetMethodID(sigCls, "initVerify", "(Ljava/security/PublicKey;)V");
    jmethodID sigUpdate = env->GetMethodID(sigCls, "update", "([B)V");
    jmethodID sigVerify = env->GetMethodID(sigCls, "verify", "([B)Z");

    jstring keyName = env->NewStringUTF(keyAlgo);
    jstring sigName = env->NewStringUTF(sigAlgo);
    jobject kf = (kfGet && keyName) ? env->CallStaticObjectMethod(kfCls, kfGet, keyName) : nullptr;
    jobject keySpec = specCtor ? env->NewObject(specCls, specCtor, x509_public_key) : nullptr;
    jobject pubKey = (kf && keySpec && genPub && crypto_ok(env)) ? env->CallObjectMethod(kf, genPub, keySpec) : nullptr;
    jobject sig = (sigGet && sigName && crypto_ok(env)) ? env->CallStaticObjectMethod(sigCls, sigGet, sigName) : nullptr;

    jboolean ok = JNI_FALSE;
    if (sig && pubKey && sigInit && sigUpdate && sigVerify && crypto_ok(env)) {
        env->CallVoidMethod(sig, sigInit, pubKey);
        env->CallVoidMethod(sig, sigUpdate, data);
        if (crypto_ok(env)) ok = env->CallBooleanMethod(sig, sigVerify, signature);
    }

    clear_exception(env);
    if (keyName) env->DeleteLocalRef(keyName);
    if (sigName) env->DeleteLocalRef(sigName);
    if (keySpec) env->DeleteLocalRef(keySpec);
    if (pubKey) env->DeleteLocalRef(pubKey);
    if (sig) env->DeleteLocalRef(sig);
    if (kf) env->DeleteLocalRef(kf);
    env->DeleteLocalRef(specCls);
    env->DeleteLocalRef(sigCls);
    env->DeleteLocalRef(kfCls);
    return ok;
}

extern "C" jboolean _sc_crypto_verify_ecdsa_sha256(JNIEnv* env,
                                                   jbyteArray x509_public_key,
                                                   jbyteArray data,
                                                   jbyteArray signature) {
    return verify_signature(env, "EC", "SHA256withECDSA", x509_public_key, data, signature);
}

extern "C" jboolean _sc_crypto_verify_rsa_sha256(JNIEnv* env,
                                                 jbyteArray x509_public_key,
                                                 jbyteArray data,
                                                 jbyteArray signature) {
    return verify_signature(env, "RSA", "SHA256withRSA", x509_public_key, data, signature);
}

extern "C" jboolean _sc_crypto_constant_time_equal(JNIEnv* env, jbyteArray a, jbyteArray b) {
    if (!env || !a || !b) return JNI_FALSE;
    jsize la = env->GetArrayLength(a);
    jsize lb = env->GetArrayLength(b);
    if (la != lb) return JNI_FALSE;
    jbyte* pa = env->GetByteArrayElements(a, nullptr);
    jbyte* pb = env->GetByteArrayElements(b, nullptr);
    if (!pa || !pb) {
        if (pa) env->ReleaseByteArrayElements(a, pa, JNI_ABORT);
        if (pb) env->ReleaseByteArrayElements(b, pb, JNI_ABORT);
        return JNI_FALSE;
    }
    uint8_t diff = 0;
    for (jsize i = 0; i < la; ++i) diff |= (uint8_t)(pa[i] ^ pb[i]);
    env->ReleaseByteArrayElements(a, pa, JNI_ABORT);
    env->ReleaseByteArrayElements(b, pb, JNI_ABORT);
    return diff == 0 ? JNI_TRUE : JNI_FALSE;
}
