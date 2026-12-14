/* demo.cpp -- JNI bridge for the demo APK.
 * Compile together with SignatureChecker.cpp into libBeru.so.
 *
 * All app text and the result logic live here, not in the dex (a dex2c style
 * move). Java asks for the word, the colour, the log line and the guard.
 *
 * A static JNINativeMethod table gives a reverse engineer a clean list of
 * names and function pointers. So the table is built on the stack at run
 * time: the names are stored encoded, and the pointers are a base plus a
 * small difference, computed from a volatile base. The library exports one
 * symbol only: JNI_OnLoad.
 */
#include <jni.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "SignatureChecker.h"
#include "text_table.h"

/* Hidden in SignatureChecker.cpp; declared here, not in the public header. */
extern "C" int _sc_get_native_state(void);
/* In sc_antidebug.cpp: locks the process against ptrace and memory dumps. */
void sc_antidump_lock(void);
/* In sc_misc.cpp: spare helpers that must stay in the library. */
extern "C" void sc_misc_bind(void);
extern "C" int _sc_get_last_result(void);
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*);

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

/* Filled at load time, so no text decode can be folded into constants. */
volatile uint32_t g_seed = 0;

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
    volatile unsigned char s = (unsigned char)g_seed;
    for (unsigned i = 0; i < len; i++) {
        /* Same bit twice: the compiler cannot fold it, the value is unchanged. */
        out[i] = (char)(unsigned char)((s_tab[off + i] ^ s_key[i & 7] ^ SC_TEXT_XOR ^ s) ^ s);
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
    g_result = _sc_get_last_result();
    return g_result == SC_VERIFY_VERIFIED ? 0xFF008000 : 0xFFC80000;
}

jstring do_word(JNIEnv* env, jclass) {
    g_result = _sc_get_last_result();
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

/* No crash on a failed check: the screen shows the word, and nothing else
 * happens. The method stays because Java calls it, but it does nothing. */
void do_fail_guard(JNIEnv*, jclass) {
}

jstring do_tag(JNIEnv* env, jclass) { return make(env, TXT_TAG); }

/* Method names, stored as byte values XOR 0x5A. Decoded into a stack buffer
 * just before RegisterNatives, so the library holds no readable name. */
const unsigned char E_VERIFY[]  = {52,59,46,51,44,63,12,63,40,51,60,35};
const unsigned char E_RET_INT[] = {114,115,19};
const unsigned char E_COLOR[]   = {52,59,46,51,44,63,25,53,54,53,40};
const unsigned char E_WORD[]    = {52,59,46,51,44,63,13,53,40,62};
const unsigned char E_RET_STR[] = {114,115,22,48,59,44,59,117,54,59,52,61,117,9,46,40,51,52,61,97};
const unsigned char E_LOG[]     = {52,59,46,51,44,63,22,53,61};
const unsigned char E_TAG[]     = {52,59,46,51,44,63,14,59,61};
const unsigned char E_GUARD[]   = {52,59,46,51,44,63,28,59,51,54,29,47,59,40,62};
const unsigned char E_RET_VOID[]= {114,115,12};

const unsigned char* const kEnc[] = {
    E_VERIFY, E_RET_INT, E_COLOR, E_WORD, E_RET_STR, E_LOG, E_TAG, E_GUARD, E_RET_VOID
};
const unsigned char kEncLen[] = {12, 3, 11, 10, 20, 9, 9, 15, 3};

/* Base plus difference, not an absolute pointer: a pointer scan finds nothing. */
ptrdiff_t delta(int i) {
    const char* base = (const char*)&JNI_OnLoad;
    switch (i) {
    case 0: return (const char*)&do_verify - base;
    case 1: return (const char*)&do_color - base;
    case 2: return (const char*)&do_word - base;
    case 3: return (const char*)&do_log - base;
    case 4: return (const char*)&do_tag - base;
    default: return (const char*)&do_fail_guard - base;
    }
}

void decode(unsigned char* out, const unsigned char* enc, unsigned n) {
    volatile unsigned char s = (unsigned char)g_seed;
    for (unsigned i = 0; i < n; i++) out[i] = (unsigned char)((enc[i] ^ 0x5A ^ s) ^ s);
    out[n] = 0;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    /* First thing on load: no same-uid tool can attach now. */
    sc_antidump_lock();
    /* Touch the helper table so the linker keeps it. */
    sc_misc_bind();

    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass cls = env->FindClass("com/example/sigcheckdemo/MainActivity");
    if (cls == nullptr) {
        return JNI_ERR;
    }

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    g_seed = (uint32_t)(ts.tv_nsec ^ ts.tv_sec ^ (long)getpid()) | 1u;

    char n[9][24];
    for (int i = 0; i < 9; i++) decode((unsigned char*)n[i], kEnc[i], kEncLen[i]);

    volatile const char* base = (const char*)&JNI_OnLoad;
    void* fn[6];
    for (int i = 0; i < 6; i++) fn[i] = (void*)(base + delta(i));

    JNINativeMethod m[6];
    m[0] = { n[0], n[1], fn[0] };
    m[1] = { n[2], n[1], fn[1] };
    m[2] = { n[3], n[4], fn[2] };
    m[3] = { n[5], n[4], fn[3] };
    m[4] = { n[6], n[4], fn[4] };
    m[5] = { n[7], n[8], fn[5] };

    jint rc = env->RegisterNatives(cls, m, 6);
    env->DeleteLocalRef(cls);
    return rc == 0 ? JNI_VERSION_1_6 : JNI_ERR;
}
