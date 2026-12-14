/* SignatureChecker.cpp -- verify core: global state, canary, result
 * decision, watchdog and the exported entry points. */
#include "sc_internal.h"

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


volatile int g_last_flags  = SC_FLAG_NONE;
volatile int g_last_result = SC_VERIFY_UNKNOWN;
volatile bool g_watchdog_started = false;
volatile bool g_verify_started = false;
/* What the native APK step saw: 0 = no APK path, 1 = parsed ok,
 * 2 = signing block unreadable or malformed, 3 = no v2/v3 block. */
volatile int g_native_state = 0;
JavaVM* g_jvm = nullptr;

void set_flags(int flags) {
    __atomic_store_n(&g_last_flags, flags, __ATOMIC_RELEASE);
}
void or_flags(int flags) {
    int cur = __atomic_load_n(&g_last_flags, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_last_flags, cur | flags, __ATOMIC_RELEASE);
}
void set_result(int result) {
    __atomic_store_n(&g_last_result, result, __ATOMIC_RELEASE);
}

void clear_exception(JNIEnv* env) {
    if (env && env->ExceptionCheck()) env->ExceptionClear();
}

#if SC_HARD_KILL

void* nuke_worker(void*) {
    while (true) {
        volatile int* p = (int*)0;
        *p = 0xDEADBEEF;
        __builtin_trap();
    }
    return nullptr;
}

void hard_terminate() {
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
void __attribute__((unused)) hard_terminate() { }
#endif

/* One place that decides whether a failed check kills the process. */
inline void enforce_fail(int result) {
    set_result(result);
#if SC_HARD_KILL
    hard_terminate();
#endif
}

/* Canary: two coupled values. Patching the verify state breaks the relation. */
volatile uint32_t g_canary_a = 0;
volatile uint32_t g_canary_b = 0;

__attribute__((constructor)) static void sc_canary_init(void) {
    uintptr_t p = (uintptr_t)&g_canary_a;
    uint32_t a = (uint32_t)(p ^ (p >> 17)) ^ 0x5C0FFEE1u;
    if (a == 0) a = 0xA5A5A5A5u;
    g_canary_a = a;
    g_canary_b = (a * 2654435761u) ^ 0x9E3779B9u;
}

bool canary_intact(void) {
    uint32_t a = g_canary_a, b = g_canary_b;
    if (a == 0) return false;
    return ((a * 2654435761u) ^ 0x9E3779B9u) == b;
}

/* ------------------------------------------------------------------------- */
void* watchdog_thread(void*) {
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
    flags |= sc_antidebug_flags();
    if (sc_hook_thread_present()) flags |= SC_FLAG_HOOK_THREAD;
    if (sc_honeypot_touched()) flags |= SC_FLAG_HONEYPOT_TOUCHED;
    if (!sc_self_text_intact()) flags |= SC_FLAG_LIB_TAMPERED;

    /* Watch for a tool that attaches after this check. */
    sc_monitor_start();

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
        SC_FLAG_INSTRUMENTATION_HINT | SC_FLAG_HONEYPOT_TOUCHED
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
