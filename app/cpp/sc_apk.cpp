/* sc_apk.cpp -- native APK Signing Block parse and certificate hashing. */
#include "sc_internal.h"

/* Native APK parsing: APK Signing Block -> v2 cert -> own SHA-256             */
/* ------------------------------------------------------------------------- */

#define SC_APK_SIG_V2_ID   0x7109871aUL
#define SC_APK_SIG_V3_ID   0xf05368c0UL
#define SC_APK_SIG_V31_ID  0x1b93ad61UL


uint32_t sc_le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t sc_le64(const uint8_t* p) {
    return (uint64_t)sc_le32(p) | ((uint64_t)sc_le32(p + 4) << 32);
}

bool sc_rd32(const uint8_t* p, size_t len, size_t* off, uint32_t* v) {
    if (!p || !off || !v || *off > len || len - *off < 4) return false;
    *v = sc_le32(p + *off);
    *off += 4;
    return true;
}

/* Take the first certificate from the v2 block value. All lengths are
 * uint32 and little-endian. Every read is bounds checked. */
bool sc_v2_first_cert(const uint8_t* val, size_t vlen,
                             const uint8_t** cert, size_t* cert_len) {
    size_t vo = 0;
    uint32_t signers_len = 0;
    if (!sc_rd32(val, vlen, &vo, &signers_len)) return false;
    if ((size_t)signers_len > vlen - vo) return false;

    size_t sd_end = vo + (size_t)signers_len;
    size_t p = vo;
    uint32_t signer_len = 0;
    if (!sc_rd32(val, sd_end, &p, &signer_len)) return false;
    if ((size_t)signer_len > sd_end - p) return false;

    size_t signer_end = p + (size_t)signer_len;
    uint32_t signed_data_len = 0;
    if (!sc_rd32(val, signer_end, &p, &signed_data_len)) return false;
    if ((size_t)signed_data_len > signer_end - p) return false;

    size_t sde = p + (size_t)signed_data_len;
    uint32_t digests_len = 0;
    if (!sc_rd32(val, sde, &p, &digests_len)) return false;
    if ((size_t)digests_len > sde - p) return false;
    p += (size_t)digests_len;

    uint32_t certs_len = 0;
    if (!sc_rd32(val, sde, &p, &certs_len)) return false;
    if ((size_t)certs_len > sde - p) return false;
    size_t ce = p + (size_t)certs_len;

    uint32_t one_len = 0;
    if (!sc_rd32(val, ce, &p, &one_len)) return false;
    if (one_len == 0 || (size_t)one_len > ce - p) return false;

    *cert = val + p;
    *cert_len = (size_t)one_len;
    return true;
}

/* Read one uint64 with bounds check, for the pair list. */
bool sc_rd64(const uint8_t* p, size_t len, size_t* off, uint64_t* v) {
    if (!p || !off || !v || *off > len || len - *off < 8) return false;
    *v = sc_le64(p + *off);
    *off += 8;
    return true;
}

/* Walk the id-value pairs and return the first v2 certificate. */
bool sc_sig_block_first_cert(const uint8_t* pairs, size_t pairs_len,
                                    const uint8_t** cert, size_t* cert_len) {
    size_t off = 0;
    while (off + 12 <= pairs_len) {
        uint64_t pair_len = 0;
        if (!sc_rd64(pairs, pairs_len, &off, &pair_len)) return false;
        if (pair_len < 4 || pair_len > (uint64_t)(pairs_len - off)) return false;

        uint32_t id = sc_le32(pairs + off);
        const uint8_t* val = pairs + off + 4;
        size_t vlen = (size_t)pair_len - 4;

        /* v2, v3 and v3.1 all carry the signed-data block first in the signer. */
        if (id == (uint32_t)SC_APK_SIG_V2_ID ||
            id == (uint32_t)SC_APK_SIG_V3_ID ||
            id == (uint32_t)SC_APK_SIG_V31_ID)
            return sc_v2_first_cert(val, vlen, cert, cert_len);

        off += (size_t)pair_len;
    }
    return false;
}

/* Open the APK with raw syscalls, find the APK Signing Block, hash the
 * signing certificate with our own SHA-256.
 *   SC_NATIVE_OK   -> hash written to out
 *   SC_NATIVE_NONE -> no v2 block (v1-only APK) or file unreadable
 *   SC_NATIVE_FAIL -> block found but malformed
 */
int sc_native_cert_sha256(const char* path, uint8_t out[32]) {
    if (!path || !path[0] || !out) return SC_NATIVE_NONE;

    int fd = sc_sys_open(path);
    if (fd < 0) return SC_NATIVE_NONE;

    off_t size = sc_sys_lseek(fd, 0, SEEK_END);
    if (size < 32) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    /* A real APK keeps the signing block right before the ZIP central
     * directory, not at the end of the file. Find the end-of-central-
     * directory record first, from the back. */
    const size_t kTailCap = 128 * 1024;
    size_t tail_len = (size_t)((uint64_t)size < (uint64_t)kTailCap ?
                               (uint64_t)size : (uint64_t)kTailCap);
    uint8_t* tail = (uint8_t*)malloc(tail_len);
    if (!tail) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    bool tail_ok = (sc_sys_lseek(fd, size - (off_t)tail_len, SEEK_SET) ==
                    size - (off_t)tail_len);
    size_t tail_got = 0;
    while (tail_ok && tail_got < tail_len) {
        long n = sc_sys_read(fd, tail + tail_got, tail_len - tail_got);
        if (n <= 0) { tail_ok = false; break; }
        tail_got += (size_t)n;
    }
    if (!tail_ok || tail_got != tail_len) {
        free(tail);
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    long eocd = -1;
    for (long i = (long)tail_len - 22; i >= 0; --i) {
        if (tail[i] == 'P' && tail[i + 1] == 'K' && tail[i + 2] == 5 && tail[i + 3] == 6) {
            uint16_t comment = (uint16_t)(tail[i + 20] | (tail[i + 21] << 8));
            if ((size_t)(i + 22 + comment) == tail_len) { eocd = i; break; }
        }
    }
    if (eocd < 0) { free(tail); sc_sys_close(fd); return SC_NATIVE_NONE; }

    uint32_t cd_off = sc_le32(tail + eocd + 16);
    free(tail);

    if (cd_off < 64 || (uint64_t)cd_off + 22 > (uint64_t)size) {
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    /* The magic ends exactly where the central directory starts. */
    uint8_t magic[16];
    if (sc_sys_lseek(fd, (off_t)cd_off - 16, SEEK_SET) != (off_t)cd_off - 16 ||
        sc_sys_read(fd, magic, sizeof(magic)) != (long)sizeof(magic)) {
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    static const char kMagic[16] = {'A','P','K',' ','S','i','g',' ','B','l','o','c','k',' ','4','2'};
    if (memcmp(magic, kMagic, 16) != 0) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    uint8_t szb[8];
    if (sc_sys_lseek(fd, (off_t)cd_off - 24, SEEK_SET) != (off_t)cd_off - 24 ||
        sc_sys_read(fd, szb, sizeof(szb)) != (long)sizeof(szb)) {
        sc_sys_close(fd);
        return SC_NATIVE_NONE;
    }

    uint64_t block_size = sc_le64(szb);
    /* block_size covers the pairs, the trailing size field and the magic. */
    if (block_size < 32 || block_size > (uint64_t)cd_off - 8) {
        sc_sys_close(fd);
        return SC_NATIVE_FAIL;
    }

    size_t start = (size_t)((uint64_t)cd_off - 8 - block_size);
    uint8_t* block = (uint8_t*)malloc((size_t)block_size);
    if (!block) { sc_sys_close(fd); return SC_NATIVE_NONE; }

    bool ok_read = (sc_sys_lseek(fd, (off_t)start, SEEK_SET) == (off_t)start);
    size_t got = 0;
    while (ok_read && got < (size_t)block_size) {
        long n = sc_sys_read(fd, block + got, (size_t)block_size - got);
        if (n <= 0) { ok_read = false; break; }
        got += (size_t)n;
    }
    sc_sys_close(fd);

    if (!ok_read || got != (size_t)block_size || sc_le64(block) != block_size) {
        free(block);
        return SC_NATIVE_FAIL;
    }

    const uint8_t* cert = nullptr;
    size_t cert_len = 0;
    int rc = SC_NATIVE_NONE;

    if (sc_sig_block_first_cert(block + 8, (size_t)block_size, &cert, &cert_len)) {
        if (cert_len > 4 && cert[0] == 0x30) {   /* DER SEQUENCE */
            sc_sha256_buf(cert, cert_len, out);
            rc = SC_NATIVE_OK;
        } else {
            rc = SC_NATIVE_FAIL;
        }
    }

    free(block);
    return rc;
}

/* Java digest, still used by the public crypto API below. */
bool java_digest(JNIEnv* env, const char* algo, jbyteArray input, uint8_t* out, size_t out_len) {
    if (!env || !input) return false;
    jclass mdClass = env->FindClass("java/security/MessageDigest");
    if (!mdClass || env->ExceptionCheck()) { clear_exception(env); return false; }
    jmethodID getInstance = env->GetStaticMethodID(mdClass, "getInstance",
            "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    jmethodID digest = env->GetMethodID(mdClass, "digest", "([B)[B");
    if (!getInstance || !digest) {
        clear_exception(env); env->DeleteLocalRef(mdClass); return false;
    }
    jstring algorithm = env->NewStringUTF(algo);
    jobject md = algorithm ? env->CallStaticObjectMethod(mdClass, getInstance, algorithm) : nullptr;
    if (algorithm) env->DeleteLocalRef(algorithm);
    if (env->ExceptionCheck() || !md) {
        clear_exception(env); env->DeleteLocalRef(mdClass); return false;
    }
    jbyteArray result = (jbyteArray)env->CallObjectMethod(md, digest, input);
    if (env->ExceptionCheck() || !result || (size_t)env->GetArrayLength(result) != out_len) {
        clear_exception(env);
        if (result) env->DeleteLocalRef(result);
        env->DeleteLocalRef(md); env->DeleteLocalRef(mdClass); return false;
    }
    jbyte* bytes = env->GetByteArrayElements(result, nullptr);
    if (bytes) {
        memcpy(out, bytes, out_len);
        env->ReleaseByteArrayElements(result, bytes, JNI_ABORT);
    }
    env->DeleteLocalRef(result);
    env->DeleteLocalRef(md);
    env->DeleteLocalRef(mdClass);
    return true;
}
