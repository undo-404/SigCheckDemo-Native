# Security policy

## What this project protects

SignatureChecker makes it harder to run a modified or re-signed copy of an app.
It is one layer, not a guarantee. See "What this does not do" in the README.

## Reporting a problem

Open a private security advisory on GitHub, or contact the maintainer directly.
Please include:

- the affected file and function,
- the steps to reproduce, ideally with a small APK,
- the result and flag values you saw, and what you expected.

Do not open a public issue for a bypass before it has been fixed.

## Scope

In scope:

- a way to make a re-signed APK report `VERIFIED`,
- a way to make a tampered library or APK report `VERIFIED`,
- a crash caused by a malformed APK signing block,
- a false positive on a clean, unmodified install.

Out of scope:

- bypasses that require a rooted device with kernel-level control,
- patches that need a debugger attached to the process,
- requests to make the protection "unbreakable".

## Supported versions

The latest commit on `main` is supported.
