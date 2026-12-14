/* demo.cpp -- JNI bridge for the demo APK.
 * Compile together with SignatureChecker.cpp into libBeru.so.
 *
 * All app text and the result logic live here, not in the dex (a dex2c style
 * move): Java asks for the word, the colour, the log line and the crash
 * message. The strings are stored masked and decoded on the stack.
 *
 * The Java methods are bound in JNI_OnLoad with RegisterNatives, so the
 * library exports one symbol only: JNI_OnLoad. There is no
 * Java_com_example_sigcheckdemo_MainActivity_* name for a hook tool to find.
 */
#include <jni.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "SignatureChecker.h"
#include "text_table.h"

/* Hidden in SignatureChecker.cpp; declared here, not in the public header. */
extern "C" int _sc_get_native_state(void);

/* Internal linkage: no symbol reaches the dynamic symbol table. */
namespace {

/* Text ids, in the same order as STRINGS in build.sh. */
enum {
    TXT_VERIFIED = 0,
    TXT_SUSPICIOUS = 1,
    TXT_TAMPERED = 2,
    TXT_UNKNOWN = 3,
    TXT_INVALID = 4,
    TXT_CRASH = 5,
    TXT_TAG = 6,
    TXT_R = 7,
    TXT_F = 8,
    TXT_N = 9
};

volatile int g_result = SC_VERIFY_UNKNOWN;

/* Volatile reads keep the decoder opaque to the optimizer. Folding the table
 * at build time would put the readable words back into the library. */
static volatile const unsigned char* const s_tab = SC_TEXT;
static volatile const unsigned char* const s_key = SC_TEXT_KEY;

void text(int id, char* out, size_t cap) {
    if (out == nullptr || cap == 0) return;
    if (id < 0 || id >= SC_TEXT_COUNT) { out[0] = 0; return; }
    unsigned off = SC_TEXT_OFF[id];
    unsigned len = SC_TEXT_LEN[id];
    if (len + 1 > cap) len = (unsigned)cap - 1;
    for (unsigned i = 0; i < len; i++) {
        out[i] = (char)(unsigned char)(s_tab[off + i] ^ s_key[i & 7] ^ SC_TEXT_XOR);
    }
    out[len] = 0;
}

jstring make(JNIEnv* env, int id) {
    char buf[64];
    text(id, buf, sizeof(buf));
    return env->NewStringUTF(buf);
}

jint do_verify(JNIEnv* env, jclass) {
    jint r = (jint)_sc_verify(env);
    g_result = (int)r;
    return r;
}

jint do_color(JNIEnv*, jclass) {
    return g_result == SC_VERIFY_VERIFIED ? 0xFF008000 : 0xFFC80000;
}

jstring do_word(JNIEnv* env, jclass) {
    switch (g_result) {
    case SC_VERIFY_VERIFIED:   return make(env, TXT_VERIFIED);
    case SC_VERIFY_SUSPICIOUS: return make(env, TXT_SUSPICIOUS);
    case SC_VERIFY_TAMPERED:   return make(env, TXT_TAMPERED);
    case SC_VERIFY_UNKNOWN:    return make(env, TXT_UNKNOWN);
    default:                   return make(env, TXT_INVALID);
    }
}

/* "r=<result> f=0x<flags> n=<native read>" for logcat. */
jstring do_log(JNIEnv* env, jclass) {
    char pre[8], mid[16], tail[8], flags[16], line[96];
    text(TXT_R, pre, sizeof(pre));
    text(TXT_F, mid, sizeof(mid));
    text(TXT_N, tail, sizeof(tail));
    snprintf(flags, sizeof(flags), "%x", (unsigned)_sc_get_last_flags());
    snprintf(line, sizeof(line), "%s%d%s%s%s%d", pre, g_result, mid, flags, tail,
             _sc_get_native_state());
    return env->NewStringUTF(line);
}

/* The failure reaction lives here, not in Java: a patched Java file cannot
 * keep the app alive. The word shows first, the process dies 600 ms later. */
void* fail_worker(void*) {
    usleep(600 * 1000);
    raise(SIGABRT);
    _exit(1);
    return nullptr;
}

void do_fail_guard(JNIEnv*, jclass) {
    if (g_result == SC_VERIFY_VERIFIED) return;
    pthread_t t;
    if (pthread_create(&t, nullptr, fail_worker, nullptr) == 0) pthread_detach(t);
}

jstring do_tag(JNIEnv* env, jclass) { return make(env, TXT_TAG); }


/* Function pointers are taken here, not at the call site, so the calls from
 * JNI_OnLoad are indirect. */
const JNINativeMethod kMethods[] = {
    { const_cast<char*>("nativeVerify"), const_cast<char*>("()I"),  (void*)&do_verify },
    { const_cast<char*>("nativeColor"),  const_cast<char*>("()I"),  (void*)&do_color  },
    { const_cast<char*>("nativeWord"),   const_cast<char*>("()Ljava/lang/String;"), (void*)&do_word },
    { const_cast<char*>("nativeLog"),    const_cast<char*>("()Ljava/lang/String;"), (void*)&do_log  },
    { const_cast<char*>("nativeTag"),    const_cast<char*>("()Ljava/lang/String;"), (void*)&do_tag  },
    { const_cast<char*>("nativeFailGuard"), const_cast<char*>("()V"), (void*)&do_fail_guard },
};

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass cls = env->FindClass("com/example/sigcheckdemo/MainActivity");
    if (cls == nullptr) {
        return JNI_ERR;
    }
    jint rc = env->RegisterNatives(cls, kMethods,
                                   (jint)(sizeof(kMethods) / sizeof(kMethods[0])));
    env->DeleteLocalRef(cls);
    return rc == 0 ? JNI_VERSION_1_6 : JNI_ERR;
}
