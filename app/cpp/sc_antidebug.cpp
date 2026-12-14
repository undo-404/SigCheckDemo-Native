/* sc_antidebug.cpp -- watch for a tracer, a debugger parent and in-memory
 * patches of our own code.
 *
 * Ideas taken from ProtectV2.cpp (tracer check, parent process check) and
 * AntiTemper.cpp (a periodic memory check with a random interval).
 * A tool that attaches after start is caught by the watch thread
 * (sc_monitor_start): the result turns to Failed, so a live dump does not
 * earn a Verified result.
 *
 * sc_antidump_lock() stops the attach itself: with dumpable 0, ptrace and
 * /proc/<pid>/mem reads by a same-uid tool fail with EPERM.
 */
#include "sc_internal.h"
#include "obfuscate.h"

namespace {

/* Two values taken at load: a hash of our own executable segment. */
static uint8_t g_text_hash[32];
static volatile bool g_text_ok = false;
static volatile bool g_monitor_on = false;

/* Address range of our own r-xp mapping, read from /proc/self/maps. */
bool sc_self_range(uintptr_t* lo, uintptr_t* hi) {
    if (!lo || !hi) return false;

    sc_libc_init();
    Dl_info info;
    if (!g_libc.dladdr ||
        !g_libc.dladdr((void*)&sc_self_range, &info) || !info.dli_fname)
        return false;
    const char* slash = strrchr(info.dli_fname, '/');
    const char* base = slash ? slash + 1 : info.dli_fname;

    char path[32];
    SC_DEC_N(path, sc_s_maps, 15);

    const size_t cap = 512 * 1024;
    char* buf = (char*)malloc(cap);
    if (!buf) return false;
    if (sc_read_small_file(path, buf, cap) < 8) { free(buf); return false; }

    bool found = false;
    const char* line = buf;
    while (line && *line && !found) {
        const char* nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        char tmp[512];
        size_t copy = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;
        memcpy(tmp, line, copy);
        tmp[copy] = '\0';

        if (strstr(tmp, base) && maps_has_perm(tmp, 'x')) {
            unsigned long a = 0, b = 0;
            char perm[8] = { 0 };
            if (sscanf(tmp, "%lx-%lx %7s", &a, &b, perm) == 3 && b > a) {
                *lo = (uintptr_t)a;
                *hi = (uintptr_t)b;
                found = true;
            }
        }
        line = nl ? nl + 1 : nullptr;
    }
    free(buf);
    return found;
}

/* Hash the code we are running. A memory patch changes this hash. */
bool sc_self_hash(uint8_t out[32]) {
    uintptr_t lo = 0, hi = 0;
    if (!sc_self_range(&lo, &hi)) return false;
    size_t len = (size_t)(hi - lo);
    if (len < 64 || len > 4u * 1024u * 1024u) return false;
    sc_sha256_buf((const uint8_t*)lo, len, out);
    return true;
}

}  // namespace

bool sc_self_text_intact(void) {
    if (!g_text_ok) return true;          /* no baseline: do not accuse */
    uint8_t now[32];
    if (!sc_self_hash(now)) return true;  /* cannot read: not evidence */
    return constant_time_equal(now, g_text_hash, 32);
}

/* ------------------------------------------------------------------- */
/* Anti-dump lock                                                       */
/* ------------------------------------------------------------------- */

/* prctl(2) through a raw syscall: no libc import to hook or to find. */
static long sc_prctl(long op, long a, long b) {
#if defined(__aarch64__)
    const long nr = 167;
#elif defined(__arm__)
    const long nr = 172;
#elif defined(__x86_64__)
    const long nr = 157;
#else
    const long nr = 172;
#endif
    return sc_raw_syscall4(nr, op, a, b, 0);
}

#define SC_PR_GET_DUMPABLE 3
#define SC_PR_SET_DUMPABLE 4
#define SC_PR_SET_PTRACER  0x59616d61

static volatile bool g_dump_locked = false;

/* Dumpable 0 makes ptrace attach and /proc/<pid>/mem reads fail for every
 * process of the same uid. So a debugger, a memory dumper or frida-server
 * that runs as this app cannot attach and cannot read our code pages.
 * PR_SET_PTRACER 0 allows only a process with CAP_SYS_PTRACE (the system
 * crash collector) to attach. */
void sc_antidump_lock(void) {
    sc_prctl(SC_PR_SET_DUMPABLE, 0, 0);
    sc_prctl(SC_PR_SET_PTRACER, 0, 0);
    if (sc_prctl(SC_PR_GET_DUMPABLE, 0, 0) == 0)
        __atomic_store_n(&g_dump_locked, true, __ATOMIC_RELEASE);
}

/* A tool that turns dumpable back on is caught here. If the lock never took
 * effect on this device, do not accuse. */
static bool sc_antidump_held(void) {
    if (!__atomic_load_n(&g_dump_locked, __ATOMIC_ACQUIRE)) return true;
    return sc_prctl(SC_PR_GET_DUMPABLE, 0, 0) == 0;
}

/* A debugger or a tracing tool on the parent process. */
int sc_antidebug_flags(void) {
    int flags = SC_FLAG_NONE;

    /* Dump lock first, then check that it is still in place. */
    sc_antidump_lock();
    if (!sc_antidump_held()) flags |= SC_FLAG_TRACER_PRESENT;

    /* TracerPid in /proc/self/status (raw syscalls, no libc hook). */
    char path[32], tracer[16], buf[2048];
    SC_DEC_N(path, sc_s_status, 17);
    SC_DEC_N(tracer, sc_s_tracer, 10);
    if (sc_read_small_file(path, buf, sizeof(buf))) {
        const char* tp = strstr(buf, tracer);
        if (tp && atoi(tp + strlen(tracer)) != 0) flags |= SC_FLAG_TRACER_PRESENT;
    }

    /* Parent process: gdb, lldb, ida, frida-server names never run an app. */
    char pp[64];
    snprintf(pp, sizeof(pp), OBFUSCATE("/proc/%d/cmdline").c_str(), (int)getppid());
    if (sc_read_small_file(pp, buf, sizeof(buf)) > 0) {
        bool bad = strstr(buf, OBFUSCATE("gdb").c_str()) ||
                   strstr(buf, OBFUSCATE("lldb").c_str()) ||
                   strstr(buf, OBFUSCATE("ida").c_str()) ||
                   strstr(buf, OBFUSCATE("frida").c_str()) ||
                   strstr(buf, OBFUSCATE("gdbserver").c_str());
        if (bad) flags |= SC_FLAG_TRACER_PRESENT;
    }

    return flags;
}

__attribute__((constructor)) static void sc_antidebug_init(void) {
    sc_antidump_lock();
    g_text_ok = sc_self_hash(g_text_hash);
}

/* Random interval, short enough to catch a tool that attaches later. */
static void* sc_mon_worker(void*) {
    for (;;) {
        unsigned seed = (unsigned)(clock() ^ (long)getpid());
        usleep(250 * 1000 + (seed % 550) * 1000);

        int f = sc_native_env_flags();
        bool bad = (f & (SC_FLAG_TRACER_PRESENT | SC_FLAG_FRIDA_DETECTED |
                         SC_FLAG_XPOSED_DETECTED | SC_FLAG_SUBSTRATE_DETECTED |
                         SC_FLAG_HOOK_MODULE_HINT | SC_FLAG_LIB_TAMPERED)) != 0;

        if (!bad && sc_antidebug_flags() != 0) bad = true;
        if (!bad && !sc_self_text_intact()) bad = true;

        /* No crash: record the failed result and stop the watch. The next
         * verify run starts the watch again. */
        if (bad) {
            or_flags(SC_FLAG_WATCHDOG_TRIGGERED);
            set_result(SC_VERIFY_TAMPERED);
            __atomic_store_n(&g_monitor_on, false, __ATOMIC_RELEASE);
            return nullptr;
        }
    }
    return nullptr;
}

void sc_monitor_start(void) {
    bool expected = false;
    if (!__atomic_compare_exchange_n(&g_monitor_on, &expected, true,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;
    pthread_t t;
    if (pthread_create(&t, nullptr, sc_mon_worker, nullptr) == 0) pthread_detach(t);
}
