/* sc_honeypot.cpp -- bait for a patcher.
 *
 * The library exports one more name on purpose:
 *
 *   Java_com_example_sigcheckdemo_MainActivity_nativeVerifyHoneypot
 *
 * It reads like a simple verifier that always says "ok", so a tool that
 * looks for an easier way in finds it first and calls it, or hooks it. The
 * real app never calls it. One call is enough to know that someone is
 * outside the normal path: the next check reports Failed.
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

/* The bait: a "verifier" that always answers 1 (ok). */
extern "C" JNIEXPORT jint JNICALL
Java_com_example_sigcheckdemo_MainActivity_nativeVerifyHoneypot(JNIEnv*, jclass) {
    __atomic_add_fetch(&g_hp_calls, 1, __ATOMIC_ACQ_REL);

    uint32_t acc = 0x2545f491u;
    for (int i = 0; i < 32; i++) acc = hp_mix(acc ^ kHpExpected[i]);
    /* Always true: keeps the shape, never changes the answer. */
    if ((acc | 1u) != 0u) return 1;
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
    };
    for (size_t i = 0; i < sizeof(kBait) / sizeof(kBait[0]); i++)
        if (sc_path_exists(kBait[i])) return true;
    return false;
}
