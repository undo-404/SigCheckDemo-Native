#pragma once
#include <jni.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum SCVerifyResult {
    SC_VERIFY_INVALID     = -1,
    SC_VERIFY_UNKNOWN     =  0,
    SC_VERIFY_VERIFIED    =  1,
    SC_VERIFY_SUSPICIOUS  =  2,
    SC_VERIFY_TAMPERED    =  3
};

enum SCDetectionFlags {
    SC_FLAG_NONE                    = 0,
    SC_FLAG_EXPECTED_HASH_MISSING   = 1 << 0,
    SC_FLAG_CERTIFICATE_MISMATCH    = 1 << 1,
    SC_FLAG_MULTIPLE_SIGNERS        = 1 << 2,
    SC_FLAG_DEBUGGER_CONNECTED      = 1 << 3,
    SC_FLAG_DEBUGGABLE_BUILD        = 1 << 4,
    SC_FLAG_TRACER_PRESENT          = 1 << 5,
    SC_FLAG_INSTRUMENTATION_HINT    = 1 << 6,
    SC_FLAG_JNI_ERROR               = 1 << 7,
    SC_FLAG_ROOT_INDICATOR          = 1 << 8,
    SC_FLAG_WX_MAPPING              = 1 << 9,
    SC_FLAG_ANON_EXEC_MAPPING       = 1 << 10,
    SC_FLAG_MEMFD_EXEC_MAPPING      = 1 << 11,
    SC_FLAG_HOOK_MODULE_HINT        = 1 << 12,
    SC_FLAG_FRIDA_DETECTED          = 1 << 13,
    SC_FLAG_XPOSED_DETECTED         = 1 << 14,
    SC_FLAG_SUBSTRATE_DETECTED      = 1 << 15,
    SC_FLAG_EMULATOR_HINT           = 1 << 16,
    SC_FLAG_NATIVE_SIG_FAIL         = 1 << 17,
    SC_FLAG_INODE_SPOOF             = 1 << 18,
    SC_FLAG_UID_SPOOF               = 1 << 19,
    SC_FLAG_PROXY_PM                = 1 << 20,
    SC_FLAG_CLASSLOADER_SPOOF       = 1 << 21,
    SC_FLAG_WATCHDOG_TRIGGERED      = 1 << 22,
    SC_FLAG_APK_PATH_SPOOF          = 1 << 23,
    SC_FLAG_CANARY_FAIL             = 1 << 24,
    SC_FLAG_LIB_TAMPERED            = 1 << 25,
    SC_FLAG_APK_REPLACED            = 1 << 26,
    SC_FLAG_HOOK_THREAD             = 1 << 27,
    SC_FLAG_HONEYPOT_TOUCHED        = 1 << 28,
};

__attribute__((visibility("hidden"))) int  _sc_verify(JNIEnv* env);
__attribute__((visibility("hidden"))) void _sc_enforce(JNIEnv* env);
__attribute__((visibility("hidden"))) int  _sc_get_last_flags(void);
__attribute__((visibility("hidden"))) int  _sc_get_last_result(void);

/* JNI entry points stay visible so Java can find them. */
JNIEXPORT jbyteArray JNICALL _sc_crypto_random_bytes(JNIEnv* env, jint length);

JNIEXPORT jbyteArray JNICALL _sc_crypto_sha256(JNIEnv* env, jbyteArray data);
JNIEXPORT jbyteArray JNICALL _sc_crypto_sha512(JNIEnv* env, jbyteArray data);
JNIEXPORT jbyteArray JNICALL _sc_crypto_sha3_256(JNIEnv* env, jbyteArray data);   /* if available */

JNIEXPORT jbyteArray JNICALL _sc_crypto_hmac_sha256(JNIEnv* env, jbyteArray key, jbyteArray data);
JNIEXPORT jbyteArray JNICALL _sc_crypto_hmac_sha512(JNIEnv* env, jbyteArray key, jbyteArray data);

JNIEXPORT jbyteArray JNICALL _sc_crypto_hkdf_sha256(JNIEnv* env, jbyteArray ikm, jbyteArray salt,
                                                    jbyteArray info, jint output_length);
JNIEXPORT jbyteArray JNICALL _sc_crypto_pbkdf2_sha256(JNIEnv* env, jbyteArray password,
                                                      jbyteArray salt, jint iterations, jint key_len);

JNIEXPORT jbyteArray JNICALL _sc_crypto_aes256gcm_encrypt(JNIEnv* env, jbyteArray key,
                                                          jbyteArray nonce, jbyteArray aad,
                                                          jbyteArray plaintext);
JNIEXPORT jbyteArray JNICALL _sc_crypto_aes256gcm_decrypt(JNIEnv* env, jbyteArray key,
                                                          jbyteArray nonce, jbyteArray aad,
                                                          jbyteArray ciphertext_and_tag);

JNIEXPORT jbyteArray JNICALL _sc_crypto_chacha20poly1305_encrypt(JNIEnv* env, jbyteArray key,
                                                                 jbyteArray nonce, jbyteArray aad,
                                                                 jbyteArray plaintext);
JNIEXPORT jbyteArray JNICALL _sc_crypto_chacha20poly1305_decrypt(JNIEnv* env, jbyteArray key,
                                                                 jbyteArray nonce, jbyteArray aad,
                                                                 jbyteArray ciphertext_and_tag);

JNIEXPORT jboolean JNICALL _sc_crypto_verify_ecdsa_sha256(JNIEnv* env,
                                                          jbyteArray x509_public_key,
                                                          jbyteArray data,
                                                          jbyteArray signature);

JNIEXPORT jboolean JNICALL _sc_crypto_verify_rsa_sha256(JNIEnv* env,
                                                        jbyteArray x509_public_key,
                                                        jbyteArray data,
                                                        jbyteArray signature);

JNIEXPORT jboolean JNICALL _sc_crypto_constant_time_equal(JNIEnv* env, jbyteArray a, jbyteArray b);

#ifdef __cplusplus
}
#endif
