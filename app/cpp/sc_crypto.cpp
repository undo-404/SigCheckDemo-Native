/* sc_crypto.cpp -- public crypto helpers (Android JCA). */
#include "sc_internal.h"

/* Public crypto helpers (Android JCA)                                        */
/* ------------------------------------------------------------------------- */


bool crypto_ok(JNIEnv* env) {
    if (!env) return false;
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    return true;
}

jobject make_secret_key(JNIEnv* env, jbyteArray key, const char* algo) {
    jclass cls = env->FindClass("javax/crypto/spec/SecretKeySpec");
    if (!cls || !crypto_ok(env)) return nullptr;
    jmethodID ctor = env->GetMethodID(cls, "<init>", "([BLjava/lang/String;)V");
    jstring jalgo = env->NewStringUTF(algo);
    jobject keyObj = (ctor && jalgo) ? env->NewObject(cls, ctor, key, jalgo) : nullptr;
    if (jalgo) env->DeleteLocalRef(jalgo);
    env->DeleteLocalRef(cls);
    return crypto_ok(env) ? keyObj : nullptr;
}

jbyteArray do_mac(JNIEnv* env, const char* macAlgo, jbyteArray key, jbyteArray data) {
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
jbyteArray do_aead(JNIEnv* env, const char* transformation, const char* keyAlgo,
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

jboolean verify_signature(JNIEnv* env, const char* keyAlgo, const char* sigAlgo,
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
