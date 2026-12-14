/* sc_honeypot.cpp -- bait for a patcher.
 *
 * The library exports seven names on purpose:
 *
 *   ..._nativeVerifyHoneypot    a verifier that always says "ok"
 *   ..._nativeCheckLicense      a licence check that always passes
 *   ..._nativeTrustedCertHash   a 32-byte "trusted" certificate hash
 *   ..._nativeGetBuildToken     a fake server token
 *   ..._nativeVerifyOffline     an offline verifier, always ok
 *   ..._nativeLoadLicenseFile   accepts any licence file
 *   ..._nativeCheckRootV2       a root check that says "clean"
 *
 * They read like the real path, so a tool that looks for an easier way in
 * finds them first and calls them, or hooks them. The real app never calls
 * them. One call is enough to know that someone is outside the normal path:
 * the next check reports Failed. The hash that is handed out is fake, so an
 * APK signed to match it still fails the real check.
 *
 * The second bait is a set of files that only a bypass tool creates. If one
 * exists, the result is Failed too.
 *
 * Nothing here can turn a Failed result into Verified.
 */
#include <jni.h>
#include <stdint.h>
#include <string.h>

#include "SignatureChecker.h"
#include "sc_internal.h"

namespace {

volatile int32_t g_hp_calls = 0;

/* Fake material, so the body looks like a real check to a reader. */
const uint8_t kHpExpected[32] = {
    0x5d, 0x02, 0x9b, 0x77, 0x41, 0xce, 0x30, 0x8a, 0x16, 0x64, 0xf2, 0x0b,
    0x93, 0x2e, 0x58, 0xc1, 0x7a, 0x05, 0xdc, 0x69, 0x24, 0xb8, 0x47, 0x10,
    0xe5, 0x3c, 0x81, 0x9f, 0x06, 0x7d, 0xa2, 0x4b,
};

__attribute__((noinline)) uint32_t hp_mix(uint32_t x) {
    x ^= x >> 13;
    x *= 0x85ebca6bu;
    x ^= x >> 16;
    return x;
}

}  // namespace

/* Fake licence key and fake "trusted" certificate hash. A reader who finds
 * these and builds a key or an APK around them still fails the real check. */
const char kHpLicense[] = "SC-LIC-7F3A-91B0-4C2E-D815-0000";
const uint8_t kHpTrustedCert[32] = {
    0x6b, 0x11, 0xe3, 0x0a, 0x94, 0x7d, 0x22, 0xf8, 0x45, 0xce, 0x03, 0x89,
    0xb7, 0x60, 0x1d, 0xd4, 0x2a, 0x71, 0xee, 0x0c, 0x58, 0x96, 0x3f, 0xa0,
    0xd9, 0x27, 0x8c, 0x14, 0x62, 0xfb, 0x35, 0xc4,
};

__attribute__((noinline)) uint32_t hp_hash_text(const char* s) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; s[i]; i++) h = hp_mix(h ^ (uint8_t)s[i]);
    return h;
}

/* Bait one: a "verifier" that always answers 1 (ok). */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeVerifyHoneypot(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);

    uint32_t acc = 0x2545f491u;
    for (int i = 0; i < 32; i++) acc = hp_mix(acc ^ kHpExpected[i]);
    /* Always true: keeps the shape, never changes the answer. */
    if ((acc | 1u) != 0u) return 1;
    return 0;
}

/* Bait two: a fake licence check that always passes. */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeCheckLicense(JNIEnv*, jclass,
                                                              jstring key) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);
    (void)key;
    uint32_t h = hp_hash_text(kHpLicense);
    if ((h ^ 0x2545f491u) == 0x5f5f5f5fu) return JNI_FALSE;
    return JNI_TRUE;
}

/* Bait three: hands out a fake "trusted" certificate hash. */
extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeTrustedCertHash(JNIEnv* env,
                                                                 jclass) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);
    if (env == nullptr) return nullptr;
    jbyteArray out = env->NewByteArray(32);
    if (out == nullptr) return nullptr;
    env->SetByteArrayRegion(out, 0, 32, (const jbyte*)kHpTrustedCert);
    return out;
}

/* More fake keys. They look like the real material, and none of them is
 * used by a check. A reader who copies one gets nothing. */
const char kHpAesKey[] =
    "AES-256-KEY=7c1f9e04b3a8526df0e1c7a9b4520d8e3f6a19c0d2b7e584a31c60f9d8b2e740";
const char kHpGoogleKey[] = "AIzaSyB-DECOYSigCheckReleaseKeyNotReal00";
const char kHpToken[] =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZWNveSIsImV4cCI6NDEwMjQ0NDgwMH0."
    "ZmFrZS1zaWduYXR1cmUtZG8tbm90LXVzZQ";
const char kHpRsaMod[] =
    "c8a41f0b93e27d5611fa0c84b3e6d92577ab0c31e48f6d29b7c05a13e94f8d2610be7f"
    "34a8c05d927be61f40c8a93d7e51b02f6c48a19d3e75b0c82f46a91d3e5b7c0a84";
const char kHpAttest[] = "SC_ATTEST_KEY=attest-v2-9f3c7b1e5a8d2046";

/* Bait four: a fake token getter, looks like a server handshake. */
extern "C" JNIEXPORT jstring JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeGetBuildToken(JNIEnv* env, jclass) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);
    if (env == nullptr) return nullptr;
    if (hp_hash_text(kHpAesKey) == 0x5f5f5f5fu) return nullptr;
    return env->NewStringUTF(kHpToken);
}

/* Bait five: an offline verifier that always says ok. */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeVerifyOffline(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);
    uint32_t h = hp_hash_text(kHpAttest) ^ hp_hash_text(kHpGoogleKey);
    if (h == 0x5f5f5f5fu) return 0;
    return 1;
}

/* Bait six: a licence file loader that accepts any path. */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeLoadLicenseFile(JNIEnv* env,
                                                                jclass, jstring path) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);
    if (env != nullptr && path != nullptr) {
        const char* p = env->GetStringUTFChars(path, nullptr);
        if (p != nullptr) {
            (void)hp_hash_text(p);
            env->ReleaseStringUTFChars(path, p);
        }
    }
    if (hp_hash_text(kHpRsaMod) == 0x5f5f5f5fu) return JNI_FALSE;
    return JNI_TRUE;
}

/* Bait seven: a root check that always reports "clean". */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeCheckRootV2(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);
    uint32_t h = hp_hash_text(kHpRsaMod);
    if ((h & 0xffffu) == 0xbeefu) return 1;
    return 0;
}

/* True when someone used the bait. */
bool sc_honeypot_touched(void) {
    if (__atomic_load_n(&g_hp_calls, __ATOMIC_ACQUIRE) != 0) return true;

    /* Files that a bypass tool leaves behind. */
    static const char* const kBait[] = {
        "/data/local/tmp/sigcheck.bypass",
        "/sdcard/sigcheck.bypass",
        "/data/local/tmp/libfrida-gadget.so",
        "/data/local/tmp/re.bypass",
        "/sdcard/sigcheck.license",
        "/data/local/tmp/sigcheck.license",
        "/data/local/tmp/sigcheck.cert",
    };
    for (size_t i = 0; i < sizeof(kBait) / sizeof(kBait[0]); i++)
        if (sc_path_exists(kBait[i])) return true;
    return false;
}
