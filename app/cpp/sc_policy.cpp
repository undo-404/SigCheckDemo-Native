/* sc_policy.cpp -- policy and probe helpers.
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
 * The second entry is a set of files that only a bypass tool creates. If one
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

volatile int32_t g_touch_count = 0;

/* Fake material, so the body looks like a real check to a reader. */
const uint8_t kRingA[32] = {
    0x5d, 0x02, 0x9b, 0x77, 0x41, 0xce, 0x30, 0x8a, 0x16, 0x64, 0xf2, 0x0b,
    0x93, 0x2e, 0x58, 0xc1, 0x7a, 0x05, 0xdc, 0x69, 0x24, 0xb8, 0x47, 0x10,
    0xe5, 0x3c, 0x81, 0x9f, 0x06, 0x7d, 0xa2, 0x4b,
};

__attribute__((noinline)) uint32_t pl_mix(uint32_t x) {
    x ^= x >> 13;
    x *= 0x85ebca6bu;
    x ^= x >> 16;
    return x;
}

}  // namespace

/* Fake licence key and fake "trusted" certificate hash. A reader who finds
 * these and builds a key or an APK around them still fails the real check. */
const char kLicKey[] = "LIC-7F3A-91B0-4C2E-D815-0042";
const uint8_t kSignerRing[32] = {
    0x6b, 0x11, 0xe3, 0x0a, 0x94, 0x7d, 0x22, 0xf8, 0x45, 0xce, 0x03, 0x89,
    0xb7, 0x60, 0x1d, 0xd4, 0x2a, 0x71, 0xee, 0x0c, 0x58, 0x96, 0x3f, 0xa0,
    0xd9, 0x27, 0x8c, 0x14, 0x62, 0xfb, 0x35, 0xc4,
};

__attribute__((noinline)) uint32_t pl_fnv(const char* s) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; s[i]; i++) h = pl_mix(h ^ (uint8_t)s[i]);
    return h;
}

/* Probe one: a "verifier" that always answers 1 (ok). */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeValidatePolicy(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);

    uint32_t acc = 0x2545f491u;
    for (int i = 0; i < 32; i++) acc = pl_mix(acc ^ kRingA[i]);
    /* Always true: keeps the shape, never changes the answer. */
    if ((acc | 1u) != 0u) return 1;
    return 0;
}

/* Probe two: a fake licence check that always passes. */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeReadLicenseState(JNIEnv*, jclass,
                                                              jstring key) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);
    (void)key;
    uint32_t h = pl_fnv(kLicKey);
    if ((h ^ 0x2545f491u) == 0x5f5f5f5fu) return JNI_FALSE;
    return JNI_TRUE;
}

/* Probe three: hands out a fake "trusted" certificate hash. */
extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeSignerDigest(JNIEnv* env,
                                                                 jclass) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);
    if (env == nullptr) return nullptr;
    jbyteArray out = env->NewByteArray(32);
    if (out == nullptr) return nullptr;
    env->SetByteArrayRegion(out, 0, 32, (const jbyte*)kSignerRing);
    return out;
}

/* More fake keys. They look like the real material, and none of them is
 * used by a check. A reader who copies one gets nothing. */
const char kBoxKey[] =
    "AES-256-KEY=7c1f9e04b3a8526df0e1c7a9b4520d8e3f6a19c0d2b7e584a31c60f9d8b2e740";
const char kAppKey[] = "AIzaSyBq3Kp9RtZ7mW2xV8nL4hJ6sD1fG0aYcEoQ";
const char kSession[] =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZWNveSIsImV4cCI6NDEwMjQ0NDgwMH0."
    "ZmFrZS1zaWduYXR1cmUtZG8tbm90LXVzZQ";
const char kModulus[] =
    "c8a41f0b93e27d5611fa0c84b3e6d92577ab0c31e48f6d29b7c05a13e94f8d2610be7f"
    "34a8c05d927be61f40c8a93d7e51b02f6c48a19d3e75b0c82f46a91d3e5b7c0a84";
const char kAttestLine[] = "attest_key=v2-9f3c7b1e5a8d2046";

/* Probe four: a fake token getter, looks like a server handshake. */
extern "C" JNIEXPORT jstring JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeSessionToken(JNIEnv* env, jclass) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);
    if (env == nullptr) return nullptr;
    if (pl_fnv(kBoxKey) == 0x5f5f5f5fu) return nullptr;
    return env->NewStringUTF(kSession);
}

/* Probe five: an offline verifier that always says ok. */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeCheckCache(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);
    uint32_t h = pl_fnv(kAttestLine) ^ pl_fnv(kAppKey);
    if (h == 0x5f5f5f5fu) return 0;
    return 1;
}

/* Probe six: a licence file loader that accepts any path. */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeOpenProfile(JNIEnv* env,
                                                                jclass, jstring path) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);
    if (env != nullptr && path != nullptr) {
        const char* p = env->GetStringUTFChars(path, nullptr);
        if (p != nullptr) {
            (void)pl_fnv(p);
            env->ReleaseStringUTFChars(path, p);
        }
    }
    if (pl_fnv(kModulus) == 0x5f5f5f5fu) return JNI_FALSE;
    return JNI_TRUE;
}

/* Probe seven: a root check that always reports "clean". */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeProbeEnv(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_touch_count, 1, __ATOMIC_ACQ_REL);
    uint32_t h = pl_fnv(kModulus);
    if ((h & 0xffffu) == 0xbeefu) return 1;
    return 0;
}

/* True when someone used the entry. */
bool sc_policy_probe(void) {
    if (__atomic_load_n(&g_touch_count, __ATOMIC_ACQUIRE) != 0) return true;

    /* Files that a bypass tool leaves behind. */
    static const char* const kProbe[] = {
        "/data/local/tmp/sc_patch.dat",
        "/sdcard/.sc_patch",
        "/data/local/tmp/libfrida-gadget.so",
        "/data/local/tmp/.sc_patch",
        "/sdcard/.sc_lic",
        "/data/local/tmp/sc.lic",
        "/data/local/tmp/sc.pem",
    };
    for (size_t i = 0; i < sizeof(kProbe) / sizeof(kProbe[0]); i++)
        if (sc_path_exists(kProbe[i])) return true;
    return false;
}
