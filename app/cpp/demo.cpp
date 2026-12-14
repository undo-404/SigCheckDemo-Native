/* demo.cpp -- JNI bridge for the demo APK.
 * Compile together with SignatureChecker.cpp into libBeru.so.
 *
 * The three Java methods are bound in JNI_OnLoad with RegisterNatives, so the
 * library exports one symbol only: JNI_OnLoad. There is no
 * Java_com_example_sigcheckdemo_MainActivity_* name for a hook tool to find.
 */
#include <jni.h>
#include "SignatureChecker.h"

/* Hidden in SignatureChecker.cpp; declared here, not in the public header. */
extern "C" int _sc_get_native_state(void);

/* Internal linkage: no symbol reaches the dynamic symbol table. */
namespace {

jint do_verify(JNIEnv* env, jclass) {
    return (jint)_sc_verify(env);
}

jint do_flags(JNIEnv*, jclass) {
    return (jint)_sc_get_last_flags();
}

jint do_detail(JNIEnv*, jclass) {
    return (jint)_sc_get_native_state();
}

/* Function pointers are taken here, not at the call site, so the calls from
 * JNI_OnLoad are indirect. */
const JNINativeMethod kMethods[] = {
    { const_cast<char*>("nativeVerify"), const_cast<char*>("()I"), (void*)&do_verify },
    { const_cast<char*>("nativeFlags"),  const_cast<char*>("()I"), (void*)&do_flags  },
    { const_cast<char*>("nativeDetail"), const_cast<char*>("()I"), (void*)&do_detail },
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
