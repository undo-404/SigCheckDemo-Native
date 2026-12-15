/* sc_runtime.cpp -- runtime checks: /proc scan, Java hooks, root, spoof,
 * and the Java signature read. */
#include "sc_internal.h"

/* Read a /proc/self/maps line permission field, e.g. "rwxp 00000000 ...". */
bool maps_has_perm(const char* line, char perm) {
    const char* sp = strchr(line, ' ');
    if (!sp) return false;
    for (int i = 1; i <= 4; ++i) {
        char c = sp[i];
        if (c == '\0' || c == ' ' || c == '\n') break;
        if (c == perm) return true;
    }
    return false;
}

/* Read a small file with raw syscalls. Returns the byte count, 0 on error. */
size_t sc_read_small_file(const char* path, char* buf, size_t cap) {
    if (!path || !buf || cap < 2) return 0;
    int fd = sc_sys_open(path);
    if (fd < 0) return 0;
    size_t used = 0;
    while (used + 1 < cap) {
        long n = sc_sys_read(fd, buf + used, cap - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
    }
    sc_sys_close(fd);
    buf[used] = '\0';
    return used;
}

/* Frida starts threads with these names. Other apps never use them. */
bool sc_hook_thread_present(void) {
    sc_libc_init();
    if (!g_libc.opendir) return false;

    char dir[32], fmt[40], comm[64];
    SC_DEC(dir, sc_s_task_dir);
    SC_DEC(fmt, sc_s_task_fmt);

    DIR* d = g_libc.opendir(dir);
    if (!d) return false;
    bool found = false;
    struct dirent* e = nullptr;
    while (!found && (e = g_libc.readdir(d)) != nullptr) {
        if (e->d_name[0] == '.') continue;
        char p[96];
        snprintf(p, sizeof(p), fmt, e->d_name);
        if (sc_read_small_file(p, comm, sizeof(comm)) == 0) continue;
        found = sc_has_any(comm, sc_lit_threads,
                           sizeof(sc_lit_threads) / sizeof(sc_lit_threads[0]));
    }
    g_libc.closedir(d);
    return found;
}

/* Snapshot of the APK taken when the library loads. */
struct ScApkIdentity { dev_t dev; ino_t ino; off_t size; bool valid; };
ScApkIdentity g_apk_identity = { 0, 0, 0, false };

/* The first verify records the identity, later verifies compare against it. */
int sc_apk_identity_flags(const char* path) {
    if (!path || !path[0]) return SC_FLAG_NONE;
    struct stat st;
    if (sc_stat(path, &st) != 0)
        return g_apk_identity.valid ? SC_FLAG_APK_REPLACED : SC_FLAG_NONE;

    if (!g_apk_identity.valid) {
        g_apk_identity.dev  = st.st_dev;
        g_apk_identity.ino  = st.st_ino;
        g_apk_identity.size = st.st_size;
        g_apk_identity.valid = true;
        return SC_FLAG_NONE;
    }

    if (st.st_dev != g_apk_identity.dev || st.st_ino != g_apk_identity.ino ||
        st.st_size != g_apk_identity.size)
        return SC_FLAG_APK_REPLACED;      /* the file under our path changed */
    return SC_FLAG_NONE;
}

/* The ART runtime keeps JIT code in memfd files and anonymous mappings.
 * Those are normal on Android 10+, so they are not injected code. */
bool sc_is_runtime_exec_name(const char* line) {
    return strstr(line, "jit-cache") || strstr(line, "jit-zygote") ||
           strstr(line, "dalvik") || strstr(line, "memfd:jit") ||
           strstr(line, "memfd:dalvik") || strstr(line, "[vdso]") ||
           strstr(line, "[vvar]") || strstr(line, "[sigpage]") ||
           strstr(line, "gralloc");
}

/* Native scan of /proc/self/maps and /proc/self/status.
 * Raw syscalls, so libc file hooks do not see it. */
int sc_native_env_flags(void) {
    int flags = SC_FLAG_NONE;

    char path[32], tracer[16];
    SC_DEC(path, sc_s_status);
    SC_DEC(tracer, sc_s_tracer);

    char status[2048];
    if (sc_read_small_file(path, status, sizeof(status))) {
        const char* tp = strstr(status, tracer);
        if (tp && atoi(tp + strlen(tracer)) != 0) flags |= SC_FLAG_TRACER_PRESENT;
    }

    SC_DEC(path, sc_s_maps);
    const size_t cap = 512 * 1024;
    char* buf = (char*)malloc(cap);
    if (!buf) return flags;
    if (sc_read_small_file(path, buf, cap) < 8) {
        free(buf);
        return flags;
    }

    /* Our own library name, from dladdr resolved through dlsym. */
    char self_base[128];
    self_base[0] = '\0';
    sc_libc_init();
    Dl_info info;
    if (g_libc.dladdr && g_libc.dladdr((void*)&sc_raw_failed, &info) && info.dli_fname) {
        const char* slash = strrchr(info.dli_fname, '/');
        const char* base = slash ? slash + 1 : info.dli_fname;
        size_t n = strlen(base);
        if (n >= sizeof(self_base)) n = sizeof(self_base) - 1;
        memcpy(self_base, base, n);
        self_base[n] = '\0';
    }

    const char* line = buf;
    while (line && *line) {
        const char* nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        char tmp[512];
        size_t copy = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;
        memcpy(tmp, line, copy);
        tmp[copy] = '\0';

        if (sc_has_any(tmp, sc_lit_hook_libs,
                       sizeof(sc_lit_hook_libs) / sizeof(sc_lit_hook_libs[0]))) {
            if (sc_has(tmp, sc_s_frida, sizeof(sc_s_frida)) ||
                sc_has(tmp, sc_s_gumjs, sizeof(sc_s_gumjs)) ||
                sc_has(tmp, sc_s_frida_agent, sizeof(sc_s_frida_agent)) ||
                sc_has(tmp, sc_s_frida_gadget, sizeof(sc_s_frida_gadget)) ||
                sc_has(tmp, sc_s_libfrida, sizeof(sc_s_libfrida)))
                flags |= SC_FLAG_FRIDA_DETECTED;
            if (sc_has(tmp, sc_s_xposed, sizeof(sc_s_xposed)) ||
                sc_has(tmp, sc_s_libxposed, sizeof(sc_s_libxposed)) ||
                sc_has(tmp, sc_s_lsposed, sizeof(sc_s_lsposed)) ||
                sc_has(tmp, sc_s_lspatch, sizeof(sc_s_lspatch)))
                flags |= SC_FLAG_XPOSED_DETECTED;
            if (sc_has(tmp, sc_s_substrate, sizeof(sc_s_substrate)) ||
                sc_has(tmp, sc_s_libsubstrate, sizeof(sc_s_libsubstrate)) ||
                sc_has(tmp, sc_s_sandhook, sizeof(sc_s_sandhook)))
                flags |= SC_FLAG_SUBSTRATE_DETECTED;
            if (sc_has(tmp, sc_s_rijndael, sizeof(sc_s_rijndael)) ||
                sc_has(tmp, sc_s_libwhale, sizeof(sc_s_libwhale)))
                flags |= SC_FLAG_HOOK_MODULE_HINT;
        }

        bool exec = maps_has_perm(tmp, 'x');

        /* Our own .so must come from the installed app dir, not from tmp or
         * a deleted file. */
        if (self_base[0] && strstr(tmp, self_base)) {
            bool in_app = sc_has(tmp, sc_s_data_app, sizeof(sc_s_data_app)) ||
                          sc_has(tmp, sc_s_expand, sizeof(sc_s_expand));
            if (!in_app ||
                sc_has(tmp, sc_s_deleted, sizeof(sc_s_deleted)) ||
                sc_has(tmp, sc_s_tmp, sizeof(sc_s_tmp)) ||
                sc_has(tmp, sc_s_dev, sizeof(sc_s_dev)))
                flags |= SC_FLAG_LIB_TAMPERED;
        }

        if (exec && !sc_is_runtime_exec_name(tmp)) {
            if (sc_has(tmp, sc_s_memfd, sizeof(sc_s_memfd)))
                flags |= SC_FLAG_MEMFD_EXEC_MAPPING;
            if (sc_has(tmp, sc_s_deleted, sizeof(sc_s_deleted)))
                flags |= SC_FLAG_MEMFD_EXEC_MAPPING;   /* code from a removed file */
        }

        line = nl ? nl + 1 : nullptr;
    }
    free(buf);
    return flags;
}

/* Hook classes and hook frames on the current Java stack. */
int sc_java_hook_flags(JNIEnv* env) {
    int flags = SC_FLAG_NONE;
    if (!env) return flags;

    char cls[64];
    for (size_t i = 0; i < sizeof(sc_lit_hook_classes) / sizeof(sc_lit_hook_classes[0]); ++i) {
        sc_dec(cls, sizeof(cls), sc_lit_hook_classes[i].enc, sc_lit_hook_classes[i].len);
        jclass c = env->FindClass(cls);
        if (c) {
            flags |= SC_FLAG_XPOSED_DETECTED;
            env->DeleteLocalRef(c);
        }
        clear_exception(env);
    }

    jclass th = env->FindClass("java/lang/Throwable");
    if (!th) { clear_exception(env); return flags; }

    jmethodID ctor = env->GetMethodID(th, "<init>", "()V");
    jmethodID gst  = env->GetMethodID(th, "getStackTrace",
                                      "()[Ljava/lang/StackTraceElement;");
    if (ctor && gst) {
        jobject t = env->NewObject(th, ctor);
        jobjectArray arr = t ? (jobjectArray)env->CallObjectMethod(t, gst) : nullptr;
        if (arr) {
            jsize n = env->GetArrayLength(arr);
            if (n > 64) n = 64;
            for (jsize i = 0; i < n; ++i) {
                jobject el = env->GetObjectArrayElement(arr, i);
                if (!el) continue;
                jclass elc = env->GetObjectClass(el);
                jmethodID gcn = env->GetMethodID(elc, "getClassName", "()Ljava/lang/String;");
                jstring cn = gcn ? (jstring)env->CallObjectMethod(el, gcn) : nullptr;
                if (cn) {
                    const char* s = env->GetStringUTFChars(cn, nullptr);
                    if (s) {
                        if (sc_has_any(s, sc_lit_stack,
                                       sizeof(sc_lit_stack) / sizeof(sc_lit_stack[0])))
                            flags |= SC_FLAG_INSTRUMENTATION_HINT;
                        env->ReleaseStringUTFChars(cn, s);
                    }
                    env->DeleteLocalRef(cn);
                }
                clear_exception(env);
                env->DeleteLocalRef(elc);
                env->DeleteLocalRef(el);
            }
            env->DeleteLocalRef(arr);
        }
        if (t) env->DeleteLocalRef(t);
    }
    clear_exception(env);
    env->DeleteLocalRef(th);
    return flags;
}

int collect_runtime_flags(JNIEnv* env) {
    int flags = SC_FLAG_NONE;

    if (env) {
        jclass debugClass = env->FindClass("android/os/Debug");
        if (debugClass) {
            jmethodID isDebugger = env->GetStaticMethodID(debugClass, "isDebuggerConnected", "()Z");
            if (isDebugger && env->CallStaticBooleanMethod(debugClass, isDebugger))
                flags |= SC_FLAG_DEBUGGER_CONNECTED;
            clear_exception(env);
            env->DeleteLocalRef(debugClass);
        }
        clear_exception(env);
    }

    /* TracerPid is read with raw syscalls in sc_native_env_flags(). */

    /* Root indicators */
    for (size_t i = 0; i < sizeof(sc_lit_roots) / sizeof(sc_lit_roots[0]); ++i) {
        char p[64];
        sc_dec(p, sizeof(p), sc_lit_roots[i].enc, sc_lit_roots[i].len);
        if (sc_path_exists(p)) {
            flags |= SC_FLAG_ROOT_INDICATOR;
            break;
        }
    }

    /* Hook libraries and executable mappings */
    const size_t maps_cap = 512 * 1024;
    char* maps_buf = (char*)malloc(maps_cap);
    char maps_path[32];
    SC_DEC(maps_path, sc_s_maps);
    if (maps_buf && sc_read_small_file(maps_path, maps_buf, maps_cap) > 0) {
        const char* ln = maps_buf;
        while (ln && *ln) {
            const char* nl = strchr(ln, '\n');
            size_t len = nl ? (size_t)(nl - ln) : strlen(ln);
            char line[512];
            size_t copy = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
            memcpy(line, ln, copy);
            line[copy] = '\0';

            if (sc_has_any(line, sc_lit_hook_libs,
                           sizeof(sc_lit_hook_libs) / sizeof(sc_lit_hook_libs[0]))) {
                bool is_frida = sc_has(line, sc_s_frida, sizeof(sc_s_frida)) ||
                                sc_has(line, sc_s_frida_agent, sizeof(sc_s_frida_agent)) ||
                                sc_has(line, sc_s_frida_gadget, sizeof(sc_s_frida_gadget)) ||
                                sc_has(line, sc_s_libfrida, sizeof(sc_s_libfrida)) ||
                                sc_has(line, sc_s_gumjs, sizeof(sc_s_gumjs));
                bool is_xposed = sc_has(line, sc_s_xposed, sizeof(sc_s_xposed)) ||
                                 sc_has(line, sc_s_libxposed, sizeof(sc_s_libxposed)) ||
                                 sc_has(line, sc_s_lsposed, sizeof(sc_s_lsposed)) ||
                                 sc_has(line, sc_s_lspatch, sizeof(sc_s_lspatch));
                bool is_substrate = sc_has(line, sc_s_substrate, sizeof(sc_s_substrate)) ||
                                    sc_has(line, sc_s_libsubstrate, sizeof(sc_s_libsubstrate)) ||
                                    sc_has(line, sc_s_sandhook, sizeof(sc_s_sandhook));
                if (is_frida) flags |= SC_FLAG_FRIDA_DETECTED;
                if (is_xposed) flags |= SC_FLAG_XPOSED_DETECTED;
                if (is_substrate) flags |= SC_FLAG_SUBSTRATE_DETECTED;
                if (!is_frida && !is_xposed && !is_substrate)
                    flags |= SC_FLAG_HOOK_MODULE_HINT;
            }

            if (maps_has_perm(line, 'x')) {
                /* JIT caches, dalvik and vdso are normal, executable and anonymous. */
                if (!sc_is_runtime_exec_name(line)) {
                    if (strstr(line, "[anon:") || strstr(line, "/dev/ashmem"))
                        flags |= SC_FLAG_ANON_EXEC_MAPPING;
                    if (sc_has(line, sc_s_memfd, sizeof(sc_s_memfd)))
                        flags |= SC_FLAG_MEMFD_EXEC_MAPPING;
                    if (maps_has_perm(line, 'w'))
                        flags |= SC_FLAG_WX_MAPPING;
                }
            }

            ln = nl ? nl + 1 : nullptr;
        }
    }
    free(maps_buf);

    /* Emulator hints */
    char prop[PROP_VALUE_MAX];
    if (__system_property_get("ro.kernel.qemu", prop) > 0 && prop[0] == '1')
        flags |= SC_FLAG_EMULATOR_HINT;
    if (__system_property_get("ro.hardware", prop) > 0) {
        if (strstr(prop, "goldfish") || strstr(prop, "ranchu") || strstr(prop, "vbox"))
            flags |= SC_FLAG_EMULATOR_HINT;
    }
    if (__system_property_get("ro.product.model", prop) > 0) {
        if (strstr(prop, "sdk") || strstr(prop, "Emulator") || strstr(prop, "Android SDK"))
            flags |= SC_FLAG_EMULATOR_HINT;
    }

    /* Debuggable build flag */
    if (env) {
        jclass at = env->FindClass("android/app/ActivityThread");
        if (at) {
            jmethodID curApp = env->GetStaticMethodID(at, "currentApplication", "()Landroid/app/Application;");
            jobject app = curApp ? env->CallStaticObjectMethod(at, curApp) : nullptr;
            if (app) {
                jclass appCls = env->GetObjectClass(app);
                jmethodID getAppInfo = env->GetMethodID(appCls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
                jobject ai = getAppInfo ? env->CallObjectMethod(app, getAppInfo) : nullptr;
                if (ai) {
                    jclass aiCls = env->GetObjectClass(ai);
                    jfieldID flagsField = env->GetFieldID(aiCls, "flags", "I");
                    if (flagsField) {
                        jint appFlags = env->GetIntField(ai, flagsField);
                        if (appFlags & 0x2) flags |= SC_FLAG_DEBUGGABLE_BUILD;
                    }
                    env->DeleteLocalRef(aiCls);
                    env->DeleteLocalRef(ai);
                }
                env->DeleteLocalRef(appCls);
                env->DeleteLocalRef(app);
            }
            clear_exception(env);
            env->DeleteLocalRef(at);
        }
        clear_exception(env);
    }

    return flags;
}

/* Source dir of the running APK, as a local reference or nullptr. */
jstring get_app_source_dir(JNIEnv* env) {
    if (!env) return nullptr;
    jclass at = env->FindClass("android/app/ActivityThread");
    if (!at) { clear_exception(env); return nullptr; }
    jmethodID curApp = env->GetStaticMethodID(at, "currentApplication", "()Landroid/app/Application;");
    jobject app = (curApp && !env->ExceptionCheck()) ? env->CallStaticObjectMethod(at, curApp) : nullptr;
    jstring result = nullptr;
    if (app) {
        jclass appCls = env->GetObjectClass(app);
        jmethodID getAppInfo = env->GetMethodID(appCls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
        jobject ai = (getAppInfo && !env->ExceptionCheck()) ? env->CallObjectMethod(app, getAppInfo) : nullptr;
        if (ai) {
            jclass aiCls = env->GetObjectClass(ai);
            jfieldID f = env->GetFieldID(aiCls, "sourceDir", "Ljava/lang/String;");
            if (f && !env->ExceptionCheck()) {
                jstring sd = (jstring)env->GetObjectField(ai, f);
                if (sd) result = (jstring)env->NewLocalRef(sd);
                if (sd) env->DeleteLocalRef(sd);
            }
            env->DeleteLocalRef(aiCls);
            env->DeleteLocalRef(ai);
        }
        env->DeleteLocalRef(appCls);
        env->DeleteLocalRef(app);
    }
    clear_exception(env);
    env->DeleteLocalRef(at);
    return result;
}

/* Spoof checks that used to be declared but never set. */
int collect_spoof_flags(JNIEnv* env) {
    int flags = SC_FLAG_NONE;
    if (!env) return flags;

    /* 1. APK file identity: owner uid and stable inode across two lookups. */
    jstring sourceDir = get_app_source_dir(env);
    if (sourceDir) {
        const char* path = env->GetStringUTFChars(sourceDir, nullptr);
        if (path) {
            struct stat byPath;
            if (sc_stat(path, &byPath) == 0) {
                if (byPath.st_uid == sc_getuid_hidden())
                    flags |= SC_FLAG_UID_SPOOF;        /* a real base.apk is never owned by the app */
                int fd = sc_sys_open(path);
                if (fd >= 0) {
                    struct stat byFd;
                    if (sc_fstat(fd, &byFd) == 0) {
                        if (byFd.st_ino != byPath.st_ino || byFd.st_dev != byPath.st_dev)
                            flags |= SC_FLAG_INODE_SPOOF;   /* path changed between two calls */
                    }
                    sc_sys_close(fd);
                }
            }
            env->ReleaseStringUTFChars(sourceDir, path);
        }
        env->DeleteLocalRef(sourceDir);
    }
    clear_exception(env);

    /* 2. PackageManager must not be a java.lang.reflect.Proxy. */
    jclass at = env->FindClass("android/app/ActivityThread");
    if (at) {
        jfieldID pmField = env->GetStaticFieldID(at, "sPackageManager", "Landroid/content/pm/IPackageManager;");
        if (pmField && !env->ExceptionCheck()) {
            jobject pm = env->GetStaticObjectField(at, pmField);
            if (pm && !env->ExceptionCheck()) {
                jclass proxyCls = env->FindClass("java/lang/reflect/Proxy");
                if (proxyCls && !env->ExceptionCheck() && env->IsInstanceOf(pm, proxyCls))
                    flags |= SC_FLAG_PROXY_PM;
                if (proxyCls) env->DeleteLocalRef(proxyCls);
                env->DeleteLocalRef(pm);
            }
        }
        clear_exception(env);
        env->DeleteLocalRef(at);
    }
    clear_exception(env);

    /* PackageInfo.CREATOR used to be tested with ClassLoader here. On
     * Android 12+ the framework class reports a non-null loader, so that test
     * gave a false CLASSLOADER_SPOOF on clean installs. It is removed. */
    clear_exception(env);

    return flags;
}

bool verify_java_signature(JNIEnv* env, const uint8_t expected[32], int& flags) {
    if (!env) return false;

    jclass atClass = env->FindClass("android/app/ActivityThread");
    if (!atClass) { flags |= SC_FLAG_JNI_ERROR; return false; }

    jmethodID currentApp = env->GetStaticMethodID(atClass, "currentApplication",
            "()Landroid/app/Application;");
    jobject app = currentApp ? env->CallStaticObjectMethod(atClass, currentApp) : nullptr;
    if (!app) {
        clear_exception(env);
        env->DeleteLocalRef(atClass);
        flags |= SC_FLAG_JNI_ERROR;
        return false;
    }

    jclass appClass = env->GetObjectClass(app);
    jmethodID getPM = env->GetMethodID(appClass, "getPackageManager", "()Landroid/content/pm/PackageManager;");
    jmethodID getPkgName = env->GetMethodID(appClass, "getPackageName", "()Ljava/lang/String;");
    jobject pm = getPM ? env->CallObjectMethod(app, getPM) : nullptr;
    jstring pkgName = getPkgName ? (jstring)env->CallObjectMethod(app, getPkgName) : nullptr;

    if (!pm || !pkgName) {
        clear_exception(env);
        env->DeleteLocalRef(appClass); env->DeleteLocalRef(app); env->DeleteLocalRef(atClass);
        flags |= SC_FLAG_JNI_ERROR;
        return false;
    }

    jclass pmClass = env->GetObjectClass(pm);
    jmethodID getPackageInfo = env->GetMethodID(pmClass, "getPackageInfo",
            "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");

    jobject pkgInfo = getPackageInfo
            ? env->CallObjectMethod(pm, getPackageInfo, pkgName, 0x08000040) : nullptr;

    bool match = false;
    int signerCount = 0;

    if (pkgInfo) {
        jclass piClass = env->GetObjectClass(pkgInfo);

        /* Modern path: PackageInfo.signingInfo (API 28+) */
        jfieldID siField = env->GetFieldID(piClass, "signingInfo", "Landroid/content/pm/SigningInfo;");
        if (!env->ExceptionCheck() && siField) {
            jobject si = env->GetObjectField(pkgInfo, siField);
            if (si) {
                jclass siClass = env->GetObjectClass(si);
                jmethodID getSigners = env->GetMethodID(siClass, "getApkContentsSigners",
                        "()[Landroid/content/pm/Signature;");
                jobjectArray sigs = getSigners ? (jobjectArray)env->CallObjectMethod(si, getSigners) : nullptr;
                if (sigs) {
                    signerCount = env->GetArrayLength(sigs);
                    for (int i = 0; i < signerCount; ++i) {
                        jobject sig = env->GetObjectArrayElement(sigs, i);
                        jclass sigClass = env->GetObjectClass(sig);
                        jmethodID toByteArray = env->GetMethodID(sigClass, "toByteArray", "()[B");
                        jbyteArray cert = toByteArray ? (jbyteArray)env->CallObjectMethod(sig, toByteArray) : nullptr;
                        if (cert) {
                            if (cert_array_match(env, cert, expected)) match = true;
                            env->DeleteLocalRef(cert);
                        }
                        env->DeleteLocalRef(sigClass);
                        env->DeleteLocalRef(sig);
                    }
                    env->DeleteLocalRef(sigs);
                }
                env->DeleteLocalRef(siClass);
                env->DeleteLocalRef(si);
            }
        }
        clear_exception(env);

        /* Legacy path: PackageInfo.signatures */
        if (!match) {
            jfieldID sigsField = env->GetFieldID(piClass, "signatures", "[Landroid/content/pm/Signature;");
            if (!env->ExceptionCheck() && sigsField) {
                jobjectArray sigs = (jobjectArray)env->GetObjectField(pkgInfo, sigsField);
                if (sigs) {
                    signerCount = env->GetArrayLength(sigs);
                    for (int i = 0; i < signerCount; ++i) {
                        jobject sig = env->GetObjectArrayElement(sigs, i);
                        jclass sigClass = env->GetObjectClass(sig);
                        jmethodID toByteArray = env->GetMethodID(sigClass, "toByteArray", "()[B");
                        jbyteArray cert = toByteArray ? (jbyteArray)env->CallObjectMethod(sig, toByteArray) : nullptr;
                        if (cert) {
                            if (cert_array_match(env, cert, expected)) match = true;
                            env->DeleteLocalRef(cert);
                        }
                        env->DeleteLocalRef(sigClass);
                        env->DeleteLocalRef(sig);
                    }
                    env->DeleteLocalRef(sigs);
                }
            }
            clear_exception(env);
        }

        env->DeleteLocalRef(piClass);
        env->DeleteLocalRef(pkgInfo);
    }

    if (signerCount > 1) flags |= SC_FLAG_MULTIPLE_SIGNERS;
    if (!match) flags |= SC_FLAG_CERTIFICATE_MISMATCH;

    env->DeleteLocalRef(pmClass);
    env->DeleteLocalRef(pm);
    env->DeleteLocalRef(pkgName);
    env->DeleteLocalRef(appClass);
    env->DeleteLocalRef(app);
    env->DeleteLocalRef(atClass);
    clear_exception(env);

    return match;
}
