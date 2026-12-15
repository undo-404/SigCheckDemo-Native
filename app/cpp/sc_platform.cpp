/* sc_platform.cpp -- libc symbols resolved at run time, raw system calls
 * (no libc on the APK read path) and small file/maps helpers. */
#include "sc_internal.h"

/* libc symbols resolved at run time. The binary imports no stat/access/      */
/* getuid/opendir, so PLT hooks on those names have nothing to patch.         */
/* ------------------------------------------------------------------------- */



ScLibc g_libc = { nullptr, nullptr, nullptr, nullptr,
                         nullptr, nullptr, nullptr, nullptr, false, false };

void* sc_resolve(void* handle, const uint8_t* enc, size_t n) {
    char name[32];
    if (!handle || n >= sizeof(name)) return nullptr;
    sc_dec(name, sizeof(name), enc, n);
    return dlsym(handle, name);
}

void sc_libc_init(void) {
    if (g_libc.ready) return;
    g_libc.ready = true;

    char lib[16];
    SC_DEC(lib, sc_s_libc);
    void* h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        SC_DEC(lib, sc_s_libc6);
        h = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    }
    if (!h) return;

    g_libc.stat     = (sc_fn_stat)sc_resolve(h, sc_s_sym_stat, sizeof(sc_s_sym_stat));
    g_libc.fstat    = (sc_fn_fstat)sc_resolve(h, sc_s_sym_fstat, sizeof(sc_s_sym_fstat));
    g_libc.access   = (sc_fn_access)sc_resolve(h, sc_s_sym_access, sizeof(sc_s_sym_access));
    g_libc.getuid   = (sc_fn_getuid)sc_resolve(h, sc_s_sym_getuid, sizeof(sc_s_sym_getuid));
    g_libc.opendir  = (sc_fn_opendir)sc_resolve(h, sc_s_sym_opendir, sizeof(sc_s_sym_opendir));
    g_libc.readdir  = (sc_fn_readdir)sc_resolve(h, sc_s_sym_readdir, sizeof(sc_s_sym_readdir));
    g_libc.closedir = (sc_fn_closedir)sc_resolve(h, sc_s_sym_closedir, sizeof(sc_s_sym_closedir));
    g_libc.dladdr   = (sc_fn_dladdr)sc_resolve(h, sc_s_sym_dladdr, sizeof(sc_s_sym_dladdr));

    g_libc.ok = g_libc.stat && g_libc.fstat && g_libc.access && g_libc.getuid &&
                g_libc.opendir && g_libc.readdir && g_libc.closedir && g_libc.dladdr;
}

int sc_stat(const char* p, struct stat* st) {
    sc_libc_init();
    return g_libc.stat ? g_libc.stat(p, st) : -1;
}
int sc_fstat(int fd, struct stat* st) {
    sc_libc_init();
    return g_libc.fstat ? g_libc.fstat(fd, st) : -1;
}
bool sc_path_exists(const char* p) {
    sc_libc_init();
    return g_libc.access && g_libc.access(p, F_OK) == 0;
}
unsigned int sc_getuid_hidden(void) {
    sc_libc_init();
    return g_libc.getuid ? g_libc.getuid() : 0;
}

/* Java-side cert hash, kept for the native/Java cross-check. */
uint8_t g_java_cert_hash[32];
volatile bool g_java_cert_hash_set = false;

/* ------------------------------------------------------------------------- */
/* Raw system calls: no libc on the APK read path                             */
/* ------------------------------------------------------------------------- */

#if defined(__aarch64__)
#define SC_NR_OPENAT 56
#define SC_NR_READ   63
#define SC_NR_CLOSE  57
#define SC_NR_LSEEK  62
long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
#elif defined(__arm__)
#define SC_NR_OPENAT 322
#define SC_NR_READ   3
#define SC_NR_CLOSE  6
#define SC_NR_LSEEK  19
long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = nr;
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory", "cc");
    return r0;
}
#elif defined(__x86_64__)
#define SC_NR_OPENAT 257
#define SC_NR_READ   0
#define SC_NR_CLOSE  3
#define SC_NR_LSEEK  8
long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    long ret;
    register long r10 __asm__("r10") = d;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
#elif defined(__i386__)
#define SC_NR_OPENAT 295
#define SC_NR_READ   3
#define SC_NR_CLOSE  6
#define SC_NR_LSEEK  19
long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    long ret;
    __asm__ volatile("push %%ebx; movl %2, %%ebx; int $0x80; pop %%ebx"
                     : "=a"(ret)
                     : "a"(nr), "r"(a), "c"(b), "d"(c), "S"(d)
                     : "memory", "cc");
    return ret;
}
#else
#include <sys/syscall.h>
#define SC_NR_OPENAT __NR_openat
#define SC_NR_READ   __NR_read
#define SC_NR_CLOSE  __NR_close
#define SC_NR_LSEEK  __NR_lseek
long sc_raw_syscall4(long nr, long a, long b, long c, long d) {
    return (long)syscall(nr, a, b, c, d);
}
#endif

/* Raw calls return -errno in the range -4095..-1. */
bool sc_raw_failed(long r) { return r < 0 && r > -4096; }

int sc_sys_open(const char* path) {
    long r = sc_raw_syscall4(SC_NR_OPENAT, -100 /* AT_FDCWD */, (long)path,
                             O_RDONLY | O_CLOEXEC, 0);
    return sc_raw_failed(r) ? -1 : (int)r;
}

long sc_sys_read(int fd, void* buf, size_t len) {
    long r = sc_raw_syscall4(SC_NR_READ, fd, (long)buf, (long)len, 0);
    return sc_raw_failed(r) ? -1 : r;
}

off_t sc_sys_lseek(int fd, off_t off, int whence) {
    long r = sc_raw_syscall4(SC_NR_LSEEK, fd, (long)off, whence, 0);
    return sc_raw_failed(r) ? (off_t)-1 : (off_t)r;
}

void sc_sys_close(int fd) {
    sc_raw_syscall4(SC_NR_CLOSE, fd, 0, 0, 0);
}

/* Find the installed APK path from /proc/self/maps (a ZIP is mmapped there). */
bool sc_apk_path_from_maps(char* out, size_t out_len) {
    if (!out || out_len < 8) return false;
    char maps_path[32];
    SC_DEC(maps_path, sc_s_maps);

    int fd = sc_sys_open(maps_path);
    if (fd < 0) return false;

    const size_t cap = 512 * 1024;
    char* buf = (char*)malloc(cap);
    if (!buf) { sc_sys_close(fd); return false; }

    size_t used = 0;
    while (used + 1 < cap) {
        long n = sc_sys_read(fd, buf + used, cap - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
    }
    sc_sys_close(fd);
    buf[used] = '\0';

    char ext[8];
    SC_DEC(ext, sc_s_apk_ext);
    char base_name[16];
    SC_DEC(base_name, sc_s_base_apk);
    char app_dir[16];
    SC_DEC(app_dir, sc_s_data_app);
    char expand_dir[16];
    SC_DEC(expand_dir, sc_s_expand);
    const size_t base_len = strlen(base_name);
    const size_t app_len = strlen(app_dir);
    const size_t expand_len = strlen(expand_dir);

    bool found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        const char* line = buf;
        while (line && *line) {
            const char* nl = strchr(line, '\n');
            size_t line_len = nl ? (size_t)(nl - line) : strlen(line);

            /* The path is the last space-separated field. */
            const char* path = nullptr;
            for (size_t i = line_len; i > 0; --i) {
                if (line[i - 1] == ' ') { path = line + i; break; }
            }
            if (path && path[0] == '/') {
                size_t plen = (size_t)(line + line_len - path);
                if (plen > 4 && plen + 1 < out_len) {
                    /* Copy just this line's path, so no test can read into
                     * the next line of the maps file. */
                    char cand[256];
                    if (plen < sizeof(cand)) {
                        memcpy(cand, path, plen);
                        cand[plen] = '\0';
                        bool has_ext = memcmp(cand + plen - 4, ext, 4) == 0;
                        bool ends_base = plen >= base_len &&
                                         strcmp(cand + plen - base_len, base_name) == 0;
                        /* Installed data comes from /data/app/ or, on a
                         * phone with adoptable storage, /mnt/expand/. */
                        bool in_app = (plen >= app_len &&
                                       memcmp(cand, app_dir, app_len) == 0) ||
                                      (plen >= expand_len &&
                                       memcmp(cand, expand_dir, expand_len) == 0);
                        bool ok = (pass == 0) ? (ends_base && in_app) : in_app;
                        if (has_ext && ok && !strstr(cand, "!/")) {
                            memcpy(out, cand, plen);
                            out[plen] = '\0';
                            found = true;
                        }
                    }
                }
            }
            if (found) break;
            line = nl ? nl + 1 : nullptr;
        }
    }

    free(buf);
    return found;
}

/* ------------------------------------------------------------------------- */
