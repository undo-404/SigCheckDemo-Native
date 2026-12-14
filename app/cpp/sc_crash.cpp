/* sc_crash.cpp -- short crash report in logcat.
 *
 * Adapted from NativeCrashHandler.h, reduced to what this demo needs: one
 * line in logcat (tag SigCheckDemo) with the signal, the fault address, the
 * program counter and its offset inside our library. No file is written.
 * The old handler is restored and the signal is raised again, so the app
 * still dies.
 */
#include "sc_internal.h"
#include "obfuscate.h"

#include <android/log.h>
#include <ucontext.h>

namespace {

struct sigaction g_old_sa[NSIG];

/* Alternate stack: the report must work when the normal stack is broken. */
char g_altstack[64 * 1024] __attribute__((aligned(16)));

void sc_crash_report(int sig, siginfo_t* si, void* ucv) {
    uintptr_t pc = 0, lr = 0;
    ucontext_t* uc = (ucontext_t*)ucv;
#if defined(__aarch64__)
    if (uc) {
        pc = (uintptr_t)uc->uc_mcontext.pc;
        lr = (uintptr_t)uc->uc_mcontext.regs[30];
    }
#elif defined(__arm__)
    if (uc) {
        pc = (uintptr_t)uc->uc_mcontext.arm_pc;
        lr = (uintptr_t)uc->uc_mcontext.arm_lr;
    }
#else
    (void)uc;
#endif

    uintptr_t base = 0;
    sc_libc_init();
    Dl_info di;
    if (pc && g_libc.dladdr && g_libc.dladdr((void*)pc, &di))
        base = (uintptr_t)di.dli_fbase;

    __android_log_print(ANDROID_LOG_ERROR, OBFUSCATE("SigCheckDemo").c_str(),
                        OBFUSCATE("crash sig=%d addr=%p pc=%p off=%p lr=%p").c_str(),
                        sig, si ? si->si_addr : nullptr,
                        (void*)pc, (void*)(base ? pc - base : (uintptr_t)0),
                        (void*)lr);

    if (sig > 0 && sig < NSIG) sigaction(sig, &g_old_sa[sig], nullptr);
    raise(sig);
}

}  // namespace

void sc_crash_install(void) {
    static volatile bool once = false;
    if (once) return;
    once = true;

    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_altstack;
    ss.ss_size = sizeof(g_altstack);
    sigaltstack(&ss, nullptr);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sa.sa_sigaction = sc_crash_report;

    static const int kSignals[] = { SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE, SIGTRAP };
    for (size_t i = 0; i < sizeof(kSignals) / sizeof(kSignals[0]); ++i)
        sigaction(kSignals[i], &sa, &g_old_sa[kSignals[i]]);
}

__attribute__((constructor)) static void sc_crash_boot(void) {
    sc_crash_install();
}
