![SignatureChecker banner](docs/banner.jpg)

# SignatureChecker

A native Android signature checker. It reads the APK signing block itself, hashes
the signing certificate in C++, and compares the result in constant time. No Java
method can be hooked to change the answer.

The repository also contains **SigCheckDemo**, a small app that runs the checker
and shows the result and every flag on screen.

```
Android · C++17 · JNI · minSdk 24 · no external crypto library
```

---

## What it does

| Layer | Detail |
| --- | --- |
| Native APK parser | Finds EOCD, then the APK Signing Block, and reads the v2, v3 and v3.1 signer blocks. Length-bounded reads only. |
| Own SHA-256 | The certificate bytes are hashed in the library, not by `MessageDigest`. |
| Constant-time compare | The digest never leaves native code except as a yes/no result. |
| Java cross-check | The Java digest and the native digest must agree, or `CERTIFICATE_MISMATCH`. |
| APK identity | Device, inode and size of the running APK are snapshotted on first verify, then compared. |
| Anti-tamper | `/proc/self/maps` scan, `TracerPid`, hook threads, canary value, watchdog, hidden libc symbols. |
| Hidden imports | `stat`, `access`, `getuid`, `opendir`, `readdir`, `dladdr` are resolved with `dlsym`, so no PLT entry exists to patch. |
| Hidden strings | Every path and class name is stored in four layers (rotate, XOR, nibble swap, ChaCha20) and decoded on the stack. |
| Hidden hash | The expected certificate hash is stored as masked bytes, never as a 64-character hex string. |

## Verification flow

![Architecture diagram](docs/architecture.svg)

## Demo app

![UI mockup](docs/ui-mockup.svg)

There is no button. The check runs when the app opens and the screen shows one
word only:

| Screen | Meaning |
|---|---|
| `Verified` (green) | The certificate hash matched |
| `Failed` (red) | Any failed check: soft indicator, certificate mismatch, replaced APK, hook or failed canary |

The app does not crash on a failed check. It shows `Failed` and stays open.

The flags and the `native APK read` value go to logcat, tag `SigCheckDemo`, so
the screen stays clean:

| Log field | Meaning |
|---|---|
| `native APK read: ok` | The signing block was read and hashed in C |
| `native APK read: failed` | The block was found but could not be parsed |
| `native APK read: no v2/v3 block` | No APK Signature Scheme v2/v3 block |
| `native APK read: no path` | The installed APK path was not in `/proc/self/maps` |

The installed app is easy to identify:

- launcher name **SigCheck Demo**, cyan shield icon
- package `com.example.sigcheckdemo`, version `1.2.4`
- the screen title is **SigCheck Demo**, with one word in the middle and no button

If you see another title or a different package in Settings → Apps, the file
that was installed is not this app.

| Result | Meaning |
| --- | --- |
| `1` | `VERIFIED` — the certificate hash matches the one compiled into the library |
| `2` | `SUSPICIOUS` — soft indicators only (root hints, emulator, proxy) |
| `3` | `TAMPERED` — certificate mismatch, replaced APK, hook or failed canary |
| `0` | `UNKNOWN` — check did not run |
| `-1` | `INVALID` — no expected hash compiled in |

### Flags

| Bit | Flag | Bit | Flag |
| --- | --- | --- | --- |
| 0 | `EXPECTED_HASH_MISSING` | 14 | `XPOSED_DETECTED` |
| 1 | `CERTIFICATE_MISMATCH` | 15 | `SUBSTRATE_DETECTED` |
| 2 | `MULTIPLE_SIGNERS` | 16 | `EMULATOR_HINT` |
| 3 | `DEBUGGER_CONNECTED` | 17 | `NATIVE_SIG_FAIL` |
| 4 | `DEBUGGABLE_BUILD` | 18 | `INODE_SPOOF` |
| 5 | `TRACER_PRESENT` | 19 | `UID_SPOOF` |
| 6 | `INSTRUMENTATION_HINT` | 20 | `PROXY_PM` |
| 7 | `JNI_ERROR` | 21 | `CLASSLOADER_SPOOF` |
| 8 | `ROOT_INDICATOR` | 22 | `WATCHDOG_TRIGGERED` |
| 9 | `WX_MAPPING` | 23 | `APK_PATH_SPOOF` |
| 10 | `ANON_EXEC_MAPPING` | 24 | `CANARY_FAIL` |
| 11 | `MEMFD_EXEC_MAPPING` | 25 | `LIB_TAMPERED` |
| 12 | `HOOK_MODULE_HINT` | 26 | `APK_REPLACED` |
| 13 | `FRIDA_DETECTED` | 27 | `HOOK_THREAD` |

## Repository layout

```
.
├── app/                      demo app and the checker sources
│   ├── AndroidManifest.xml
│   ├── CMakeLists.txt        for Android Studio / CMake
│   ├── build.sh              full build without Gradle
│   ├── gen_strings.py        regenerates the encoded string table
│   ├── demo.jks              demo signing key (keeps the hash stable)
│   ├── res/mipmap-xxxhdpi/   app icon
│   ├── cpp/
│   │   ├── SignatureChecker.h
│   │   ├── SignatureChecker.cpp  verify core: state, result, watchdog
│   │   ├── sc_internal.h     shared internals of the split library
│   │   ├── sc_text.cpp       encoded strings and the decoder
│   │   ├── sc_platform.cpp   dlsym libc, raw syscalls, maps helpers
│   │   ├── sc_sha256.cpp     own SHA-256, certificate hash checks
│   │   ├── sc_apk.cpp        APK Signing Block parse, cert hashing
│   │   ├── sc_runtime.cpp    /proc scan, Java hooks, root, spoof
│   │   ├── sc_crypto.cpp     public crypto helpers (Android JCA)
│   │   ├── sc_antidebug.cpp  tracer / debugger / code patch watch
│   │   ├── sc_crash.cpp      one-line crash report in logcat
│   │   ├── obfuscate.h       compile-time string obfuscator (@Qwanwin)
│   │   ├── demo.cpp          JNI bridge (RegisterNatives in JNI_OnLoad)
│   │   └── exports.map       exports JNI_OnLoad only
│   ├── obf/Passes.cpp        LLVM passes: cff, bcf, mba
│   └── java/com/example/sigcheckdemo/MainActivity.java
├── apk/
│   └── SigCheckDemo.apk      signed demo build
├── docs/                     banner, diagram, UI mockup
└── README.md
```

## Build

Needs JDK 17, Android SDK build-tools 34.0.0, platform android-34 and NDK 26.

```bash
export ANDROID_SDK=/path/to/android/sdk
export ANDROID_NDK=$ANDROID_SDK/ndk/26.3.11579264
export JAVA_HOME=/path/to/jdk-17

cd app
./build.sh
```

The APK lands in `apk/SigCheckDemo.apk`. The script makes three things:

1. exports the certificate, takes its SHA-256, writes `build/cert_hash.h` with the
   bytes masked by a random key and a ChaCha20 keystream
2. compiles `libBeru.so` for `arm64-v8a`, `armeabi-v7a` and `x86_64`, with hidden
   visibility, garbage-collected sections and a static C++ runtime
3. builds the dex, links the manifest, aligns and signs

To compile the checker into your own app, copy `cpp/SignatureChecker.*` and pass
the hash at build time:

```
-DSC_EXPECTED_CERT_SHA256_HEX="<64 hex chars>"
-DSC_HARD_KILL=1        # optional, default 0
```

With the hex form the hash is visible in the binary. `build.sh` and
`gen_strings.py` show the masked form, which is what the shipped APKs use.

Get the hash of your own key with:

```bash
apksigner verify --print-certs app.apk
```

## Obfuscation build

`app/obf/Passes.cpp` is a small LLVM pass plugin. It runs after the C++ is
optimised, so the optimizer cannot undo it:

1. `clang++ -O2 -emit-llvm` builds bitcode for each ABI.
2. `llvm-link` merges the two objects.
3. `opt -passes='reg2mem,mba,cff,bcf'` obfuscates. `reg2mem` removes PHI nodes,
   which the flattening needs.
4. `clang++ -O0` turns the obfuscated bitcode into `libBeru.so`. The low level
   keeps the flattening and the bogus blocks in the binary; `-O2` here would
   fold them away.

The plugin needs LLVM 17 headers and `opt` 17 (the same major version as the
NDK clang). On Ubuntu:

```bash
apt-get download llvm-17-dev llvm-17 libllvm17t64 llvm-17-runtime
for d in *.deb; do dpkg-deb -x "$d" /tmp/llvm17; done

# build.sh builds the plugin by itself, or do it by hand:
g++ -fPIC -shared -fno-rtti -std=c++17 -D_GNU_SOURCE -O2 \
  -I/tmp/llvm17/usr/lib/llvm-17/include app/obf/Passes.cpp -o /tmp/obf/libObf.so
```

Paths can be changed with `LLVM_BIN`, `LLVM_INCLUDE`, `OBF_PLUGIN` and
`OBF_PASSES`. The three passes are verified with `-verify-each` during the
build. A test of the same pass set on a host program (loops, `switch`, pointer
walk) gave the same output before and after obfuscation.

## Verifying the hardening

```bash
# exported functions: JNI_OnLoad and three honeypot baits
llvm-readelf --dyn-syms -W lib/arm64-v8a/libBeru.so | grep FUNC

# Full RELRO
llvm-readelf -d lib/arm64-v8a/libBeru.so | grep -E 'BIND_NOW|FLAGS'

# no readable text in the dex
unzip -p apk/SigCheckDemo.apk classes.dex | strings | grep -E 'VERIFIED|TAMPERED'
```

## Tamper test

1. Change one byte in `classes.dex` of the APK.
2. Sign it again with a different key.
3. Install the copy and open it.

The native parser reads the new certificate, the hash does not match, and the
screen shows `Failed`. The app stays open. Logcat shows
`CERTIFICATE_MISMATCH` and `NATIVE_SIG_FAIL`.

## dex2c variant

Since 1.1.2 the shipped APK already has no app logic and no text in the dex:
`libBeru.so` builds the word, the colour, the log line and the crash message,
and Java only calls those methods. The full dex2c step below is optional; it
compiles the Java methods themselves to native code.

The `apk/` folder ships only the plain build. To make a dex2c copy yourself,
run the steps below; they move the Java methods of `MainActivity` and
`MainActivity$1` into `libstub.so` with
[codehasan/dex2c](https://github.com/codehasan/dex2c). Its `classes.dex` is about
2.4 KB and the string constants are obfuscated.

```bash
git clone https://github.com/codehasan/dex2c
cd dex2c
python3 -m venv /tmp/venv && /tmp/venv/bin/pip install -r requirements.txt
wget -O tools/apktool.jar \
  https://github.com/iBotPeaches/Apktool/releases/download/v2.10.0/apktool_2.10.0.jar
# set "ndk_dir" in dcc.cfg to your NDK folder

printf 'com/example/sigcheckdemo/.*;.*\n' > filter-app.txt
/tmp/venv/bin/python dcc.py -a apk/SigCheckDemo.apk -o out.apk \
  --filter filter-app.txt -p

# dcc signs with its own debug key, so sign again with demo.jks
apksigner sign --ks app/demo.jks --ks-pass pass:demo123456 \
  --key-pass pass:demo123456 --min-sdk-version 24 -o SigCheckDemo-dex2c.apk out.apk
```

Without the last step the certificate changes and the checker reports
`CERTIFICATE_MISMATCH`, because the expected hash is compiled into `libBeru.so`.

## Hardening in the shipped build

| Item | State |
|---|---|
| Java strings hidden | Yes. The result words, the log tag and the crash message sit in a byte table and are decoded at run time |
| Export only `JNI_OnLoad` | Almost. `cpp/exports.map` hides every other symbol except three honeypot baits, exported on purpose (`cpp/sc_honeypot.cpp`) |
| Symbol names hidden | Yes. Hidden visibility, `--exclude-libs,ALL`, version script |
| Debug information stripped | Yes. `-g0`, `-s`, `--build-id=none` |
| Stack protection | Yes. `-fstack-protector-strong` |
| Full RELRO | Yes. `-z relro -z now`; `readelf` shows `BIND_NOW` |
| Non-exec stack | Yes. `-z noexecstack` |
| Control-flow flattening (`cff`) | Yes. `obf/Passes.cpp` builds a state variable and a switch dispatcher |
| Bogus control flow (`bcf`) | Yes. Dead branches on an opaque predicate that compares two globals |
| Mixed boolean-arithmetic (`mba`) | Yes. `add`, `sub` and `xor` are rewritten as equivalent and/or/shift forms |
| Indirect calls | Partial. `JNI_OnLoad` registers the methods through a function-pointer table |
| Binary integrity verification | Yes. Expected certificate hash, masked hash, canary, APK read cross-check |
| Indirect branches, indirect global access, function virtualization, function outlining or merging, function layout randomization, integer constant obfuscation, basic-block splitting with opaque predicates on constants | No. A Havoc-style pass set is needed for those |
| CFI for C++ virtual calls | No. `-fsanitize=cfi` needs LTO and a matching runtime |

## What this does not do

- It does not encrypt the APK. All protection is obfuscation plus native code.
- A determined reverse engineer can still find the compare and patch it. Native
  code raises the cost; it cannot make it impossible.
- Native checks alone cannot prove anything if the whole process is controlled.
  For high-value apps, verify the signature on your server as well.
- The demo APK has not been run on a physical device in this repository.

## Credits

- [codehasan/dex2c](https://github.com/codehasan/dex2c) — AOT compiler used for the
  dex2c build (Apache-2.0).
- [Apktool](https://apktool.org/) — APK decoding during the dex2c step.

## License

MIT. See [LICENSE](LICENSE).
