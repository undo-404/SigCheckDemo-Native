# Contributing

Thanks for taking a look. Small, focused patches are easiest to review.

## Build first

```bash
export ANDROID_SDK=/path/to/android/sdk
export ANDROID_NDK=$ANDROID_SDK/ndk/26.3.11579264
export JAVA_HOME=/path/to/jdk-17

cd app && ./build.sh
```

The APK is written to `apk/SigCheckDemo.apk`.

## Guidelines

- **Do not break the native parser.** Test both a correctly signed APK and a
  re-signed copy before you open a pull request.
- Keep `SignatureChecker.cpp` free of C++ exceptions and RTTI; the library is
  built with `-fno-exceptions -fno-rtti`.
- Every new string in the native code must go through the encoded table, not a
  plain literal. Add it to `app/gen_strings.py`, then run:

  ```bash
  cd app && python3 gen_strings.py cpp/SignatureChecker.cpp
  ```

- New detection flags need a free bit in `SCCheckFlags`, a name in
  `MainActivity.FLAG_NAMES`, and a row in the README table.
- Keep the C++ style of the file: 4 spaces, `static` for internal helpers, no
  comments that repeat the code.

## Commits

One change per commit, imperative subject line, body that says *why*.

## Bug reports

Include the Android version, device model, the result code, the raw flag value,
and the logcat lines from the app. Do not paste signing keys or tokens.
