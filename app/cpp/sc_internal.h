/* sc_internal.h -- shared internals of libBeru.so.
 *
 * The library is split into small .cpp files:
 *   SignatureChecker.cpp  verify core: state, result, watchdog, exports
 *   sc_text.cpp           encoded string tables and the decoder
 *   sc_platform.cpp       libc via dlsym, raw syscalls, maps helpers
 *   sc_sha256.cpp         own SHA-256 and certificate hash checks
 *   sc_apk.cpp            APK Signing Block parse and certificate hashing
 *   sc_runtime.cpp        /proc scan, Java hooks, root, spoof, Java cert
 *   sc_crypto.cpp         public crypto helpers (Android JCA)
 *   sc_antidebug.cpp      tracer / debugger / in-memory patch watch
 *   sc_crash.cpp          short crash report in logcat
 *
 * Every symbol here is hidden: the build uses -fvisibility=hidden and the
 * version script exports only JNI_OnLoad. Splitting the code does not add
 * one exported name.
 */
#pragma once

#ifndef _GNU_SOURCE
#define _GNU_SOURCE            /* Dl_info from <dlfcn.h> */
#endif

#include <jni.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <sys/system_properties.h>

#include "SignatureChecker.h"

#ifndef SC_EXPECTED_CERT_SHA256_HEX
#define SC_EXPECTED_CERT_SHA256_HEX ""
#endif

#ifndef SC_HARD_KILL
#define SC_HARD_KILL 0
#endif

/* ---------------------------------------------------------------------- */
/* Shared types                                                           */
/* ---------------------------------------------------------------------- */

/* One encoded string: bytes plus length. */
struct ScLit { const uint8_t* enc; uint8_t len; };

#define SC_DEC(buf, arr) sc_dec((buf), sizeof(buf), (arr), sizeof(arr))
/* Same, for a table declared extern (its size is not known here). */
#define SC_DEC_N(buf, arr, n) sc_dec((buf), sizeof(buf), (arr), (n))

/* libc symbols resolved at run time, so no PLT entry exists for them. */
typedef int (*sc_fn_stat)(const char*, struct stat*);
typedef int (*sc_fn_fstat)(int, struct stat*);
typedef int (*sc_fn_access)(const char*, int);
typedef unsigned int (*sc_fn_getuid)(void);
typedef DIR* (*sc_fn_opendir)(const char*);
typedef struct dirent* (*sc_fn_readdir)(DIR*);
typedef int (*sc_fn_closedir)(DIR*);
typedef int (*sc_fn_dladdr)(const void*, Dl_info*);

struct ScLibc {
    sc_fn_stat     stat;
    sc_fn_fstat    fstat;
    sc_fn_access   access;
    sc_fn_getuid   getuid;
    sc_fn_opendir  opendir;
    sc_fn_readdir  readdir;
    sc_fn_closedir closedir;
    sc_fn_dladdr   dladdr;
    bool ready;
    bool ok;
};

struct SC_SHA256_CTX;          /* defined in sc_sha256.cpp */

/* What the native APK step saw. */
enum { SC_NATIVE_NONE = 0, SC_NATIVE_OK = 1, SC_NATIVE_FAIL = -1 };

/* ---------------------------------------------------------------------- */
/* Shared state                                                           */
/* ---------------------------------------------------------------------- */

extern volatile int g_last_flags;
extern volatile int g_last_result;
extern volatile bool g_watchdog_started;
extern volatile bool g_verify_started;
extern volatile int g_native_state;
extern JavaVM* g_jvm;
extern ScLibc g_libc;
extern uint8_t g_java_cert_hash[32];
extern volatile bool g_java_cert_hash_set;

/* ---------------------------------------------------------------------- */
/* sc_text.cpp                                                            */
/* ---------------------------------------------------------------------- */

extern const uint8_t sc_s_maps[15];
extern const uint8_t sc_s_status[17];
extern const uint8_t sc_s_task_fmt[23];
extern const uint8_t sc_s_task_dir[15];
extern const uint8_t sc_s_libc[7];
extern const uint8_t sc_s_libc6[9];
extern const uint8_t sc_s_data_app[10];
extern const uint8_t sc_s_expand[12];
extern const uint8_t sc_s_tmp[16];
extern const uint8_t sc_s_dev[5];
extern const uint8_t sc_s_deleted[9];
extern const uint8_t sc_s_memfd[7];
extern const uint8_t sc_s_base_apk[9];
extern const uint8_t sc_s_apk_ext[4];
extern const uint8_t sc_s_tracer[10];
extern const uint8_t sc_s_frida[5];
extern const uint8_t sc_s_frida_agent[11];
extern const uint8_t sc_s_frida_gadget[12];
extern const uint8_t sc_s_xposed[6];
extern const uint8_t sc_s_substrate[9];
extern const uint8_t sc_s_libxposed[9];
extern const uint8_t sc_s_libsubstrate[12];
extern const uint8_t sc_s_libfrida[8];
extern const uint8_t sc_s_lsposed[7];
extern const uint8_t sc_s_lspatch[7];
extern const uint8_t sc_s_sandhook[8];
extern const uint8_t sc_s_rijndael[8];
extern const uint8_t sc_s_libwhale[8];
extern const uint8_t sc_s_gumjs[6];
extern const uint8_t sc_s_gumjs_loop[11];
extern const uint8_t sc_s_pool_frida[10];
extern const uint8_t sc_s_linjector[9];
extern const uint8_t sc_s_Xposed[6];
extern const uint8_t sc_s_Frida[5];
extern const uint8_t sc_s_Substrate[9];
extern const uint8_t sc_s_LSPosed[7];
extern const uint8_t sc_s_SandHook[8];
extern const uint8_t sc_s_cls_xposed_bridge[35];
extern const uint8_t sc_s_cls_xposed_hook[36];
extern const uint8_t sc_s_cls_lsplant[36];
extern const uint8_t sc_s_root_superuser[25];
extern const uint8_t sc_s_root_sbin[8];
extern const uint8_t sc_s_root_sysbin[14];
extern const uint8_t sc_s_root_xbin[15];
extern const uint8_t sc_s_root_data_xbin[19];
extern const uint8_t sc_s_root_data_bin[18];
extern const uint8_t sc_s_root_sd[18];
extern const uint8_t sc_s_root_failsafe[23];
extern const uint8_t sc_s_root_data_su[14];
extern const uint8_t sc_s_root_su[10];
extern const uint8_t sc_s_root_magisk[16];
extern const uint8_t sc_s_root_magisk2[13];
extern const uint8_t sc_s_sym_stat[4];
extern const uint8_t sc_s_sym_fstat[5];
extern const uint8_t sc_s_sym_access[6];
extern const uint8_t sc_s_sym_getuid[6];
extern const uint8_t sc_s_sym_opendir[7];
extern const uint8_t sc_s_sym_readdir[7];
extern const uint8_t sc_s_sym_closedir[8];
extern const uint8_t sc_s_sym_dladdr[6];
extern const ScLit sc_lit_hook_libs[14];
extern const ScLit sc_lit_hook_classes[3];
extern const ScLit sc_lit_threads[3];
extern const ScLit sc_lit_stack[10];
extern const ScLit sc_lit_roots[12];
extern const uint8_t sc_cn[12];   /* ChaCha20 nonce, in sc_text.cpp */

void sc_dec(char* out, size_t cap, const uint8_t* enc, size_t n);
bool sc_has(const char* hay, const uint8_t* enc, size_t n);
bool sc_has_any(const char* hay, const ScLit* t, size_t n);
void sc_chacha_block(const uint8_t key[32], const uint8_t nonce[12],
                     uint32_t counter, uint8_t out[64]);
void sc_chacha_key(uint8_t key[32]);

/* ---------------------------------------------------------------------- */
/* sc_platform.cpp                                                        */
/* ---------------------------------------------------------------------- */

void sc_libc_init(void);
int sc_stat(const char* p, struct stat* st);
int sc_fstat(int fd, struct stat* st);
bool sc_path_exists(const char* p);
unsigned int sc_getuid_hidden(void);
long sc_raw_syscall4(long nr, long a, long b, long c, long d);
bool sc_raw_failed(long r);
int sc_sys_open(const char* path);
long sc_sys_read(int fd, void* buf, size_t len);
off_t sc_sys_lseek(int fd, off_t off, int whence);
void sc_sys_close(int fd);
bool sc_apk_path_from_maps(char* out, size_t out_len);
bool maps_has_perm(const char* line, char perm);
size_t sc_read_small_file(const char* path, char* buf, size_t cap);
bool sc_hook_thread_present(void);
bool sc_is_runtime_exec_name(const char* line);

/* ---------------------------------------------------------------------- */
/* sc_sha256.cpp                                                          */
/* ---------------------------------------------------------------------- */

void sc_sha256_init(struct SC_SHA256_CTX* ctx);
void sc_sha256_update(struct SC_SHA256_CTX* ctx, const uint8_t* data, size_t len);
void sc_sha256_final(struct SC_SHA256_CTX* ctx, uint8_t* hash);
void sc_sha256_buf(const uint8_t* data, size_t len, uint8_t out[32]);
bool parse_expected_sha256(uint8_t out[32]);
bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t n);
bool cert_bytes_match(const uint8_t* bytes, size_t len, const uint8_t expected[32]);
bool cert_array_match(JNIEnv* env, jbyteArray cert, const uint8_t expected[32]);

/* ---------------------------------------------------------------------- */
/* sc_apk.cpp                                                             */
/* ---------------------------------------------------------------------- */

int sc_native_cert_sha256(const char* path, uint8_t out[32]);
bool java_digest(JNIEnv* env, const char* algo, jbyteArray input,
                 uint8_t* out, size_t out_len);

/* ---------------------------------------------------------------------- */
/* sc_runtime.cpp                                                         */
/* ---------------------------------------------------------------------- */

int collect_runtime_flags(JNIEnv* env);
int collect_spoof_flags(JNIEnv* env);
bool verify_java_signature(JNIEnv* env, const uint8_t expected[32], int& flags);
int sc_native_env_flags(void);
int sc_java_hook_flags(JNIEnv* env);
int sc_apk_identity_flags(const char* path);
jstring get_app_source_dir(JNIEnv* env);

/* ---------------------------------------------------------------------- */
/* core and extra modules                                                 */
/* ---------------------------------------------------------------------- */

void set_flags(int flags);
void or_flags(int flags);
void set_result(int result);
void clear_exception(JNIEnv* env);
bool canary_intact(void);
void enforce_fail(int result);
void hard_terminate(void);
void* watchdog_thread(void* arg);

int  sc_antidebug_flags(void);
bool sc_self_text_intact(void);
void sc_antidump_lock(void);
bool sc_policy_probe(void);
void sc_monitor_start(void);
void sc_crash_install(void);
