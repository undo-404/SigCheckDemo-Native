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
#include <android/log.h>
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


/* The screen is built here too, so the dex holds no UI code, no string and
 * no result logic: this is the dex2c part. Java only calls nativeMain(). */
void do_main(JNIEnv* env, jobject self) {
    if (env == nullptr || self == nullptr) return;

    jclass tvCls  = env->FindClass("android/widget/TextView");
    jclass tfCls  = env->FindClass("android/graphics/Typeface");
    jclass actCls = env->FindClass("android/app/Activity");
    if (tvCls == nullptr || tfCls == nullptr || actCls == nullptr) {
        env->ExceptionClear();
        return;
    }

    jmethodID tvInit   = env->GetMethodID(tvCls, "<init>", "(Landroid/content/Context;)V");
    jmethodID setSize  = env->GetMethodID(tvCls, "setTextSize", "(F)V");
    jmethodID setTf    = env->GetMethodID(tvCls, "setTypeface",
                                          "(Landroid/graphics/Typeface;I)V");
    jmethodID setGrav  = env->GetMethodID(tvCls, "setGravity", "(I)V");
    jmethodID setColor = env->GetMethodID(tvCls, "setTextColor", "(I)V");
    jmethodID setText  = env->GetMethodID(tvCls, "setText", "(Ljava/lang/CharSequence;)V");
    jmethodID setCv    = env->GetMethodID(actCls, "setContentView", "(Landroid/view/View;)V");
    jfieldID  mono     = env->GetStaticFieldID(tfCls, "MONOSPACE",
                                               "Landroid/graphics/Typeface;");
    if (tvInit == nullptr || setCv == nullptr) { env->ExceptionClear(); return; }

    jobject face = (mono != nullptr) ? env->GetStaticObjectField(tfCls, mono) : nullptr;
    env->ExceptionClear();

    jobject view = env->NewObject(tvCls, tvInit, self);
    if (view == nullptr) { env->ExceptionClear(); return; }

    if (setSize != nullptr) env->CallVoidMethod(view, setSize, 34.0f);
    if (setTf != nullptr && face != nullptr) env->CallVoidMethod(view, setTf, face, 1);
    if (setGrav != nullptr) env->CallVoidMethod(view, setGrav, 17);
    env->CallVoidMethod(self, setCv, view);
    env->ExceptionClear();

    /* Run the check, then show the one word. */
    _sc_verify(env);
    if (setColor != nullptr) env->CallVoidMethod(view, setColor, do_color(env, nullptr));
    if (setText != nullptr) {
        jstring word = do_word(env, nullptr);
        if (word != nullptr) {
            env->CallVoidMethod(view, setText, word);
            env->DeleteLocalRef(word);
        }
    }
    env->ExceptionClear();

    /* Full report to logcat only, never to the screen. */
    char tag[16];
    text(TXT_TAG, tag, sizeof(tag));
    jstring rep = do_log(env, nullptr);
    if (rep != nullptr) {
        const char* cs = env->GetStringUTFChars(rep, nullptr);
        if (cs != nullptr) {
            __android_log_print(ANDROID_LOG_INFO, tag, "%s", cs);
            env->ReleaseStringUTFChars(rep, cs);
        }
        env->DeleteLocalRef(rep);
    }
    env->ExceptionClear();

    if (face != nullptr) env->DeleteLocalRef(face);
    env->DeleteLocalRef(view);
}

/* One method name and one signature, stored as byte values XOR 0x5A.
 * Decoded into a stack buffer just before RegisterNatives. */
const unsigned char E_MAIN[] = {52,59,46,51,44,63,23,59,51,52};  /* nativeMain */
const unsigned char E_VOID[] = {114,115,12};                     /* ()V */

const unsigned char* const kEnc[] = { E_MAIN, E_VOID };
const unsigned char kEncLen[] = { 10, 3 };

/* Base plus difference, not an absolute pointer: a pointer scan finds nothing. */
ptrdiff_t delta(int) {
    const char* base = (const char*)&JNI_OnLoad;
    return (const char*)&do_main - base;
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

    char n[2][16];
    for (int i = 0; i < 2; i++) decode((unsigned char*)n[i], kEnc[i], kEncLen[i]);

    volatile const char* base = (const char*)&JNI_OnLoad;
    JNINativeMethod m[1];
    m[0] = { n[0], n[1], (void*)(base + delta(0)) };

    jint rc = env->RegisterNatives(cls, m, 1);
    env->DeleteLocalRef(cls);
    return rc == 0 ? JNI_VERSION_1_6 : JNI_ERR;
}
