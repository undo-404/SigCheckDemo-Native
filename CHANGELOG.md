# Changelog

All notable changes to this project are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.3.2]

### Hardened: other phone layouts cannot pick a wrong APK

- `sc_apk_path_from_maps` now takes an APK only from the app data dirs:
  `/data/app/` or, with adoptable storage, `/mnt/expand/`. Pass 0 needs a
  path that ends in `/base.apk`; pass 1 takes another `.apk` in those dirs.
  A system APK that is mapped in the process, even one named `base.apk`, is
  never hashed. If no path is found, the Java certificate check decides.
- The library location check (`SC_FLAG_LIB_TAMPERED`) also accepts a library
  under `/mnt/expand/`, so an app installed on adoptable storage is not
  accused. `/data/local/tmp/`, `/dev/`, `(deleted)` paths still fail.
- Checked: `classes.dex` is 976 bytes, `libBeru.so` (arm64) is 193,872 bytes.

## [1.3.1]

### Fixed: false `Failed` on phones that map system overlay APKs

- The APK path picker in `sc_apk_path_from_maps` could choose the wrong APK.
  The test for `/base.apk` read past the end of the maps line, so an earlier
  mmapped system APK matched (on ColorOS: `/system_ext/framework/oplus-framework-res.apk`).
  The library then hashed that 4096-bit certificate instead of the app one and
  the screen showed `Failed` (flag `0x20000`) on a clean install.
- Each maps line is now copied on its own before any test runs. Pass 0 takes
  only a path that ends in `/base.apk`. Pass 1 (fallback) takes only an `.apk`
  under `/data/app/`.
- Checked: `classes.dex` is 976 bytes, `libBeru.so` (arm64) is 198,544 bytes.

## [1.3.0]

### dex2c: the whole screen moved into the library

- `MainActivity.java` is now six lines of work: load the library, one native
  call in `onCreate`. The class, `nativeMain`, `onCreate` and the loader name
  are all that is left in the dex.
- `libBeru.so` builds the `TextView`, sets the size, the mono typeface, the
  centre gravity, calls `setContentView`, runs the check, sets the colour and
  the word, and writes the logcat line. No UI code and no text stay in Java.
- The native method table has one entry now, encoded as before.
- Checked: `classes.dex` is 976 bytes and holds no app text. `libBeru.so`
  (arm64) is 193,944 bytes.

## [1.2.7]

### New random keys, plus a ring of 50

- Every old spare key was replaced with a new random value: the HMAC line,
  the 64-hex digest, the licence key (now `LIC-E58F-F243-C427-5CC7-32B3`),
  the `AES-256-KEY=` line, the `AIza...` key, the JWT token, the 128-hex
  modulus and the `attest_key=` line.
- A new ring of 50 random 64-hex keys lives in `cpp/sc_ring.h`. One used
  array keeps the whole ring in the file, so a reader has 50 more values to
  try. None of them is read by a check.
- Checked: `strings libBeru.so` shows exactly 50 64-hex values, and none of
  the old keys. Size 194,200 bytes.

## [1.2.6]

### Neutral names, no hint words

- The two extra modules were renamed: `sc_junk.cpp` is `sc_misc.cpp` and
  `sc_honeypot.cpp` is `sc_policy.cpp`. The functions inside use neutral
  names too.
- The seven exported JNI names no longer say what they are. For example
  `nativeVerifyHoneypot` is now `nativeValidatePolicy`, `nativeCheckRootV2`
  is `nativeProbeEnv`, `nativeTrustedCertHash` is `nativeSignerDigest`.
- Visible strings lost the hint words: the old URL is now
  `https://auth.licensegate.app/api/v2/attest?build=release`, the licence key
  is `LIC-7F3A-91B0-4C2E-D815-0042`, and the file probes are
  `/data/local/tmp/sc_patch.dat`, `/sdcard/.sc_patch`,
  `/data/local/tmp/.sc_patch`, `/sdcard/.sc_lic`, `/data/local/tmp/sc.lic`,
  `/data/local/tmp/sc.pem`.
- Checked: `strings libBeru.so` has no match for honeypot, fake, decoy, junk,
  bait, bypass or invalid.

## [1.2.5]

### Four more fake native methods and five fake keys

- New baits, exported on purpose: `..._nativeGetBuildToken` (hands out a fake
  token), `..._nativeVerifyOffline` (always ok), `..._nativeLoadLicenseFile`
  (accepts any path) and `..._nativeCheckRootV2` (always "clean").
- Fake keys that a reader will try first: an `AES-256-KEY=` line, an
  `AIza...` style key, a JWT-shaped token, a 128-hex RSA modulus and an
  `SC_ATTEST_KEY=` line. None of them is used by a check.
- Every bait call still adds to one counter, so the next check reports
  Failed. No bait can write a result.
- Checked: `libBeru.so` (arm64) has eight exports, three of the fake keys show
  in `strings`. Size 189,928 bytes.

## [1.2.4]

### More honeypots

- Fake licence check, exported on purpose: `..._nativeCheckLicense` always
  returns `JNI_TRUE`, and a fake key `SC-LIC-7F3A-91B0-4C2E-D815-0000` is in
  the file for a reader to find.
- Fake certificate entry: `..._nativeTrustedCertHash` hands out a 32-byte
  hash that looks trusted. An APK re-signed to match it still fails the real
  check, because the real hash stays encrypted.
- Three new file baits: `/sdcard/sigcheck.license`,
  `/data/local/tmp/sigcheck.license`, `/data/local/tmp/sigcheck.cert`.
- Every bait call adds to one counter. The next check sees it and reports
  Failed. No bait can write a result or return a text.
- Checked: `libBeru.so` (arm64) has four exports, the fake key and all seven
  bait paths are in the file. Size 185,048 bytes.

## [1.2.3]

### Honeypot (`cpp/sc_honeypot.cpp`)

- The library now exports one more name on purpose:
  `Java_com_example_sigcheckdemo_MainActivity_nativeVerifyHoneypot`. It looks
  like a small verifier that always answers 1 (ok), and the app never calls
  it. A patcher or a hook that uses it is found: the next check reports
  `SC_FLAG_HONEYPOT_TOUCHED` and the result is `Failed`.
- Four file bait paths also count as a hit:
  `/data/local/tmp/sigcheck.bypass`, `/sdcard/sigcheck.bypass`,
  `/data/local/tmp/libfrida-gadget.so`, `/data/local/tmp/re.bypass`.
- The bait cannot help: it never writes the result and never returns a text.
- Checked: `libBeru.so` (arm64) has two exports, `JNI_OnLoad` and the
  honeypot; both bait paths are in the file.

## [1.2.2]

### Decoy code (`cpp/sc_junk.cpp`)

- Seven fake check routines keep their names in one table: a license blob
  decoder, a certificate chain compare, an attest payload decoder, an asset
  opener, a padding counter, a small state machine and an emulator probe.
  Each one does real work on fake data, so it looks live in a decompiler.
- Fake plaintext strings that a dump will show: a URL, an HMAC key line, a
  PEM header, a 64-hex value, a class and method name, an asset name. None of
  them is used for a check. The real certificate hash stays encrypted.
- `sc_junk_bind()` is called from `JNI_OnLoad`. Its two predicates are always
  false in a release build, so no decoy runs, but the table and the code stay
  alive through `--gc-sections`.
- Size: `libBeru.so` (arm64) 171,312 to 180,664 bytes. Still one export.

## [1.2.1]

### Anti-dump lock

- `sc_antidump_lock()` calls `prctl` by raw syscall (no libc import) and sets
  dumpable 0 and `PR_SET_PTRACER` 0. A tool with the same uid cannot attach
  with ptrace and cannot read `/proc/<pid>/mem`, so a live memory dump or a
  debugger session on `libBeru.so` fails with EPERM.
- The lock is set at library load, in `JNI_OnLoad` and again before each
  check. If a tool turns dumpable back on, the check reports a tracer and the
  result becomes `Failed`.
- Checked: `libBeru.so` imports no `ptrace` and no `prctl` symbol, and the
  prctl syscall number is in the code (26 sites in arm64).

## [1.2.0]

### Control-flow flattening on every function

- Single-block functions were skipped, because they have no branch to
  flatten. The pass now splits the body away from the entry first, so these
  functions also run through a dispatcher with an encrypted state.
- Result for `libBeru.so` (arm64): 67 `switch` dispatchers in the linked
  bitcode, and every function with a body has one. `opt -verify-each` passes.

## [1.1.9]

### No crash: Verified or Failed

- A failed check no longer kills the process. `nativeFailGuard` is now empty,
  and the watch thread records the result and stops instead of calling
  `raise(SIGABRT)`.
- The screen shows `Verified` in green when the certificate matches, and
  `Failed` in red for every other result. The old words (`TAMPERED`,
  `SUSPICIOUS`, `UNKNOWN`, `INVALID`) are gone.
- The JNI method table is unchanged, so the Java file still loads and calls
  the same six methods.

## [1.1.8]

### Control-flow flattening covers more functions

- Control-flow flattening (`cff` in `obf/Passes.cpp`) was already part of the
  build. Small functions were skipped: the pass needed 3 basic blocks. The
  limit is now 2, and the upper limit went from 300 to 600 blocks.
- With the 1.1.8 code, 52 of the 67 defined functions in `libBeru.so` are
  flattened into a state machine with an encrypted state. I counted the
  `obf.dispatch` blocks in the linked bitcode.
- A second `cff` round after `bcf` was tried and removed: it broke SSA
  dominance, and the compiler rejected the module.

## [1.1.7]

### Use libc++_shared.so

- The C++ runtime is no longer copied into `libBeru.so`. The build now uses
  the shared `libc++_shared.so` from the NDK (`-static-libstdc++` is gone).
- A stripped copy of `libc++_shared.so` goes into `lib/<abi>/` for arm64-v8a,
  armeabi-v7a and x86_64, so the file ships inside the APK. Without it the
  app stops at start with `cannot locate symbol`.

## [1.1.6]

### Fix the load failure on the phone

- The crash report calls `__android_log_print`, but the library was not linked
  to `liblog.so`. On the phone the loader stopped with `cannot locate symbol
  "__android_log_print"` and the app closed at start. The library now links
  `liblog` (`-llog` in `build.sh`, `log` in `CMakeLists.txt`).

## [1.1.5]

### Split code, live watch and crash line

- `SignatureChecker.cpp` (2,100 lines) is split into nine small files with one
  internal header: `sc_text`, `sc_platform`, `sc_sha256`, `sc_apk`, `sc_runtime`,
  `sc_crypto`, `sc_antidebug`, `sc_crash` and the core file. Each file is
  compiled to bitcode and linked, then the same obfuscation passes run.
- New watch thread, from the ideas in `AntiTemper.cpp` and `ProtectV2.cpp`:
  about every 1-2 s it checks `TracerPid`, the parent process name (gdb, lldb,
  ida, frida, gdbserver) and a SHA-256 of our own code segment. A hit kills the
  process, so a tool that attaches after start cannot read the library.
- Crash report from `NativeCrashHandler.h`, reduced to one logcat line (tag
  `SigCheckDemo`): signal, fault address, pc and its offset in `libBeru.so`.
  No file is written and the app still dies.
- Compile-time string obfuscation (`obfuscate.h`, @Qwanwin) hides the new
  strings. Checked: `libBeru.so` still exports only `JNI_OnLoad`, needs only
  `libm.so libdl.so libc.so`, and holds no readable check word or tool name.

## [1.1.4]

### Hardened against a library dump

- The `JNINativeMethod` table no longer sits in `.data.rel.ro`. It is built on
  the stack at load time. The method names are stored as bytes XOR `0x5A` and
  decoded just before `RegisterNatives`, and the function pointers are a
  volatile base plus a small difference, so a pointer scan finds no list.
- A runtime seed (clock plus pid) is set in `JNI_OnLoad`. The text decoder mixes
  it in and takes it out again, so the optimizer can no longer fold the words
  into plain literals. `strcpy(buf, "VERIFIED")` no longer appears.
- Checked: `libBeru.so` now holds no `VERIFIED`, `TAMPERED`, `nativeVerify` or
  `nativeWord` text. The words remain only in `classes.dex` as method names,
  because Java must declare the native methods.

## [1.1.3]

### Fixed

- A patched `MainActivity.java` could remove the Java `if (result != 1)` test and
  keep the app alive after a failed check. Java now makes no decision:
  `nativeFailGuard()` starts a 600 ms timer in the library, then the process
  aborts. The diagnostic build does not call it, so it can still show the report.

## [1.1.2]

### Added

- Control-flow encryption in the `cff` pass. The dispatcher state is stored as
  `block id XOR key`; the key comes from a mutable global and changes on every
  call, so no value in memory matches a case label.
- Native text for the whole screen (a dex2c style move): the byte table and the
  decoder now live in `libBeru.so`. Java calls `nativeWord`, `nativeColor`,
  `nativeLog`, `nativeTag` and `nativeCrash`. The dex holds no text at all.

### Changed

- The build writes `build/text_table.h` with a random key per build. The table
  is read through volatile pointers, so the optimizer cannot fold the words
  back into the library.

## [1.1.1]

### Fixed

- Crash on startup: `libBeru.so` needed `libc++_shared.so`, which the APK did
  not contain, so `System.loadLibrary` failed.
  `app/build.sh` now links with `-static-libstdc++`, so the C++ runtime is
  inside the library. `readelf -d` shows only `libm`, `libdl` and `libc`.

## [1.1.0]

### Added

- `app/obf/Passes.cpp`, a small LLVM 17 pass plugin with three obfuscation
  passes for the native library:
  - `cff` — control-flow flattening with a state variable and a switch
    dispatcher (32 functions, about 3.7k state writes in the arm64 build).
  - `bcf` — bogus control flow: a block is split and a dead branch is added on
    an opaque predicate that compares two internal globals. The optimizer
    cannot fold it.
  - `mba` — mixed boolean-arithmetic for `add`, `sub` and `xor`.
- `build.sh` now runs a two-stage build: `-O2` bitcode, `llvm-link`, `opt` with
  the plugin (`reg2mem,mba,cff,bcf`, `-verify-each`), then `-O0` codegen. The
  low codegen level is on purpose: `-O2` would fold the flattening and the
  bogus blocks away.
- Native strings were already encrypted in four layers; this is the string
  encryption layer for the library.

### Changed

- `libBeru.so` arm64 grew from 78 KB to 172 KB. The APK is 189 KB.

## [1.0.3]

### Changed

- No readable text is left in `classes.dex`. Every word (the result words, the
  log tag, the log format and the crash message) is stored as a byte table and
  decoded at run time in `MainActivity`. The 28 flag names were removed from
  Java; the log now prints `r=<result> f=0x<flags> n=<native read>`.
- The Java methods are bound in `JNI_OnLoad` with `RegisterNatives`. The library
  now exports one symbol only, `JNI_OnLoad` (`cpp/exports.map`).

### Added

- Stack protection (`-fstack-protector-strong`), Full RELRO (`-z relro -z now`),
  non-exec stack, `-fno-plt`, `-g0` and `--build-id=none` for all three ABIs.

## [1.0.2]

### Changed

- The demo screen has one text view and no button. The check runs when the app
  opens and the screen shows only the result word: `VERIFIED`, `SUSPICIOUS`,
  `TAMPERED` or `UNKNOWN`.
- A result other than `VERIFIED` crashes the app about 0.6 s after the word
  shows.
- The full report (flags and `native APK read`) now goes to logcat under the
  `SigCheckDemo` tag and is not shown on the screen.

## [1.0.1]

### Fixed

- False `MEMFD_EXEC_MAPPING` on Android 10+ phones. The ART runtime keeps JIT
  code in `memfd:jit-cache` and dalvik mappings, so those names are now skipped.
- False `CLASSLOADER_SPOOF` on Android 12+. The `PackageInfo.CREATOR` class
  reports a non-null `ClassLoader` there, so that test was removed.
- False `NATIVE_SIG_FAIL` when the installed APK could not be read. The flag is
  now set only when the signing block was read and its hash differs.

### Added

- A `native APK read` line on the demo screen (ok / failed / no v2/v3 block /
  no path), so a failed native read is visible.

## [1.0.0] — 2026-12-13

### Added
- Native APK Signing Block parser for v2, v3 and v3.1 signers.
- In-library SHA-256 and constant-time certificate comparison.
- Java and native certificate cross-check.
- APK identity snapshot (device, inode, size) after the first verify.
- 29 detection flags, from `CERTIFICATE_MISMATCH` to `HOOK_THREAD`.
- Hidden libc symbols resolved with `dlsym`; no PLT entries to hook.
- Four-layer string table (rotate, XOR, nibble swap, ChaCha20) with
  `gen_strings.py` to regenerate it.
- Masked certificate hash, written per build with a random key and a ChaCha20
  keystream.
- `build.sh` that builds and signs the demo APK without Gradle.
- `SigCheckDemo` app, a dex2c build of it, and this documentation.
- App icon, `versionCode 1`, `versionName 1.0.0` and an activity label, so the
  installed app is easy to tell apart from other test builds.

### Fixed
- The class loader check called `ClassLoader.getName()`, a hidden API that
  Android blocks for targetSdk 30+. It now uses the public
  `Class.getClassLoader()` and a null test, so no hidden API denial is logged.

### Known limits
- Not tested on a physical device or emulator.
- Protection is obfuscation; the check can still be patched by a skilled reverse
  engineer.
