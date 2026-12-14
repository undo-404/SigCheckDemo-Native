#!/usr/bin/env python3
"""Regenerate the encoded string table in SignatureChecker.cpp.

Four layers, in this order when encoding:

  1. bit rotate left by (i % 5) + 1
  2. XOR with a position keystream
  3. nibble swap
  4. XOR with a ChaCha20 keystream (RFC 7539)

The decoder in the C++ file undoes them in reverse order. Run:

    python3 gen_strings.py [cpp/SignatureChecker.cpp]
"""

import sys

K1, K2 = 0xA7, 0x3D
KEY_MASK = 0x5C

# 32-byte ChaCha20 key. Stored masked in the C++ file.
KEY = bytes([
    0x8b, 0x21, 0x5e, 0xc4, 0x07, 0x9a, 0xf3, 0x6d,
    0x12, 0xee, 0x34, 0x77, 0xb0, 0x4c, 0x95, 0x28,
    0xda, 0x63, 0x1f, 0xaa, 0x58, 0x8e, 0x41, 0xf7,
    0x3c, 0xc9, 0x6b, 0x24, 0x70, 0x0d, 0xb6, 0xe2,
])
NONCE = bytes([0x2d, 0x71, 0x9c, 0x04, 0xbe, 0x55, 0x88, 0x13, 0x6f, 0xa2, 0x3b, 0xd7])


def rol8(b, r):
    return ((b << r) | (b >> (8 - r))) & 0xFF


def rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rotl32(x[b] ^ x[c], 7)


def chacha_block(key, nonce, counter=0):
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    st += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    st += [counter] + [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    x = st[:]
    for _ in range(10):
        _qr(x, 0, 4, 8, 12)
        _qr(x, 1, 5, 9, 13)
        _qr(x, 2, 6, 10, 14)
        _qr(x, 3, 7, 11, 15)
        _qr(x, 0, 5, 10, 15)
        _qr(x, 1, 6, 11, 12)
        _qr(x, 2, 7, 8, 13)
        _qr(x, 3, 4, 9, 14)
    out = bytearray()
    for i in range(16):
        out += ((x[i] + st[i]) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


KS = chacha_block(KEY, NONCE)


def enc(s):
    out = []
    for i, ch in enumerate(s.encode()):
        v = rol8(ch, (i % 5) + 1)
        k = (K1 ^ ((K2 * (i + 1)) & 0xFF) ^ ((i << 3) & 0xFF)) & 0xFF
        v ^= k
        v = ((v >> 4) | (v << 4)) & 0xFF
        v ^= KS[i % 64]
        out.append(v)
    return out


STRINGS = [
    ("sc_s_maps", "/proc/self/maps"),
    ("sc_s_status", "/proc/self/status"),
    ("sc_s_task_fmt", "/proc/self/task/%s/comm"),
    ("sc_s_task_dir", "/proc/self/task"),
    ("sc_s_libc", "libc.so"),
    ("sc_s_libc6", "libc.so.6"),
    ("sc_s_data_app", "/data/app/"),
    ("sc_s_tmp", "/data/local/tmp/"),
    ("sc_s_dev", "/dev/"),
    ("sc_s_deleted", "(deleted)"),
    ("sc_s_memfd", "/memfd:"),
    ("sc_s_base_apk", "/base.apk"),
    ("sc_s_apk_ext", ".apk"),
    ("sc_s_tracer", "TracerPid:"),
    ("sc_s_frida", "frida"),
    ("sc_s_frida_agent", "frida-agent"),
    ("sc_s_frida_gadget", "frida-gadget"),
    ("sc_s_xposed", "xposed"),
    ("sc_s_substrate", "substrate"),
    ("sc_s_libxposed", "libxposed"),
    ("sc_s_libsubstrate", "libsubstrate"),
    ("sc_s_libfrida", "libfrida"),
    ("sc_s_lsposed", "lsposed"),
    ("sc_s_lspatch", "lspatch"),
    ("sc_s_sandhook", "sandhook"),
    ("sc_s_rijndael", "rijndael"),
    ("sc_s_libwhale", "libwhale"),
    ("sc_s_gumjs", "gum-js"),
    ("sc_s_gumjs_loop", "gum-js-loop"),
    ("sc_s_pool_frida", "pool-frida"),
    ("sc_s_linjector", "linjector"),
    ("sc_s_Xposed", "Xposed"),
    ("sc_s_Frida", "Frida"),
    ("sc_s_Substrate", "Substrate"),
    ("sc_s_LSPosed", "LSPosed"),
    ("sc_s_SandHook", "SandHook"),
    ("sc_s_cls_xposed_bridge", "de/robv/android/xposed/XposedBridge"),
    ("sc_s_cls_xposed_hook", "de/robv/android/xposed/XC_MethodHook"),
    ("sc_s_cls_lsplant", "io/github/lsposed/lsplant/HookBridge"),
    ("sc_s_root_superuser", "/system/app/Superuser.apk"),
    ("sc_s_root_sbin", "/sbin/su"),
    ("sc_s_root_sysbin", "/system/bin/su"),
    ("sc_s_root_xbin", "/system/xbin/su"),
    ("sc_s_root_data_xbin", "/data/local/xbin/su"),
    ("sc_s_root_data_bin", "/data/local/bin/su"),
    ("sc_s_root_sd", "/system/sd/xbin/su"),
    ("sc_s_root_failsafe", "/system/bin/failsafe/su"),
    ("sc_s_root_data_su", "/data/local/su"),
    ("sc_s_root_su", "/su/bin/su"),
    ("sc_s_root_magisk", "/data/adb/magisk"),
    ("sc_s_root_magisk2", "/sbin/.magisk"),
    ("sc_s_sym_stat", "stat"),
    ("sc_s_sym_fstat", "fstat"),
    ("sc_s_sym_access", "access"),
    ("sc_s_sym_getuid", "getuid"),
    ("sc_s_sym_opendir", "opendir"),
    ("sc_s_sym_readdir", "readdir"),
    ("sc_s_sym_closedir", "closedir"),
    ("sc_s_sym_dladdr", "dladdr"),
]


def arr(name, s):
    b = enc(s)
    body = ",".join("0x%02x" % x for x in b)
    return "static const uint8_t %s[] = { %s };   /* %d bytes */\n" % (name, body, len(b))


def table(name, members):
    out = "static const ScLit %s[] = {\n" % name
    for m in members:
        out += "    { %s, (uint8_t)(sizeof(%s)) },\n" % (m, m)
    out += "};\n\n"
    return out


def c_array(name, data):
    body = ",".join("0x%02x" % x for x in data)
    return "static const uint8_t %s[] = { %s };\n" % (name, body)


def block():
    b = []
    b.append("/* ------------------------------------------------------------------------- */\n")
    b.append("/* Sensitive strings: rotate -> xor keystream -> nibble swap -> ChaCha20.    */\n")
    b.append("/* The arrays below are the only form that appears in the binary.            */\n")
    b.append("/* Generated by gen_strings.py. Do not edit by hand.                         */\n")
    b.append("/* ------------------------------------------------------------------------- */\n\n")
    for name, s in STRINGS:
        b.append(arr(name, s))
    b.append("\n")
    b.append("/* ChaCha20 (RFC 7539), used as the outer layer of every encoded string. */\n")
    b.append(c_array("sc_ck_masked", bytes(x ^ KEY_MASK for x in KEY)))
    b.append(c_array("sc_cn", NONCE))
    b.append("""
static uint32_t sc_rot32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void sc_chacha_block(const uint8_t key[32], const uint8_t nonce[12],
                            uint32_t counter, uint8_t out[64]) {
    uint32_t st[16], x[16];
    st[0] = 0x61707865u; st[1] = 0x3320646eu;
    st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (int i = 0; i < 8; ++i) {
        st[4 + i] = (uint32_t)key[i * 4] | ((uint32_t)key[i * 4 + 1] << 8) |
                    ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    }
    st[12] = counter;
    for (int i = 0; i < 3; ++i) {
        st[13 + i] = (uint32_t)nonce[i * 4] | ((uint32_t)nonce[i * 4 + 1] << 8) |
                     ((uint32_t)nonce[i * 4 + 2] << 16) | ((uint32_t)nonce[i * 4 + 3] << 24);
    }
    memcpy(x, st, sizeof(x));
#define SC_QR(a, b2, c, d) do {                       \\
        x[a] += x[b2]; x[d] ^= x[a]; x[d] = sc_rot32(x[d], 16); \\
        x[c] += x[d];  x[b2] ^= x[c]; x[b2] = sc_rot32(x[b2], 12); \\
        x[a] += x[b2]; x[d] ^= x[a]; x[d] = sc_rot32(x[d], 8);  \\
        x[c] += x[d];  x[b2] ^= x[c]; x[b2] = sc_rot32(x[b2], 7); } while (0)
    for (int r = 0; r < 10; ++r) {
        SC_QR(0, 4, 8, 12);  SC_QR(1, 5, 9, 13);
        SC_QR(2, 6, 10, 14); SC_QR(3, 7, 11, 15);
        SC_QR(0, 5, 10, 15); SC_QR(1, 6, 11, 12);
        SC_QR(2, 7, 8, 13);  SC_QR(3, 4, 9, 14);
    }
#undef SC_QR
    for (int i = 0; i < 16; ++i) {
        uint32_t v = x[i] + st[i];
        out[i * 4]     = (uint8_t)(v);
        out[i * 4 + 1] = (uint8_t)(v >> 8);
        out[i * 4 + 2] = (uint8_t)(v >> 16);
        out[i * 4 + 3] = (uint8_t)(v >> 24);
    }
}

static void sc_chacha_key(uint8_t key[32]) {
    for (int i = 0; i < 32; ++i) key[i] = (uint8_t)(sc_ck_masked[i] ^ 0x%02x);
}

#define SC_DEC(buf, arr) sc_dec((buf), sizeof(buf), (arr), sizeof(arr))

static void sc_dec(char* out, size_t cap, const uint8_t* enc, size_t n) {
    if (!out || !enc || cap < 2) return;
    size_t lim = n < cap - 1 ? n : cap - 1;
    uint8_t key[32], ks[64];
    sc_chacha_key(key);
    sc_chacha_block(key, sc_cn, 0, ks);
    for (size_t i = 0; i < lim; ++i) {
        uint8_t c = (uint8_t)(enc[i] ^ ks[i %% 64]);        /* undo ChaCha20 */
        c = (uint8_t)((c >> 4) | (c << 4));                /* undo nibble swap */
        uint8_t k = (uint8_t)(0xA7 ^ (uint8_t)(0x3D * (uint8_t)(i + 1)) ^ (uint8_t)(i << 3));
        c ^= k;                                            /* undo xor */
        int r = (int)(i %% 5) + 1;
        c = (uint8_t)((c >> r) | (c << (8 - r)));          /* undo rotate left */
        out[i] = (char)c;
    }
    out[lim] = '\\0';
}

struct ScLit { const uint8_t* enc; uint8_t len; };

static bool sc_has(const char* hay, const uint8_t* enc, size_t n) {
    char needle[48];
    if (!hay || n >= sizeof(needle)) return false;
    sc_dec(needle, sizeof(needle), enc, n);
    return strstr(hay, needle) != nullptr;
}

static bool sc_has_any(const char* hay, const ScLit* t, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (sc_has(hay, t[i].enc, t[i].len)) return true;
    }
    return false;
}

""" % KEY_MASK)
    b.append(table("sc_lit_hook_libs", [
        "sc_s_frida", "sc_s_frida_agent", "sc_s_frida_gadget", "sc_s_xposed",
        "sc_s_substrate", "sc_s_libxposed", "sc_s_libsubstrate", "sc_s_libfrida",
        "sc_s_lsposed", "sc_s_lspatch", "sc_s_sandhook", "sc_s_rijndael",
        "sc_s_libwhale", "sc_s_gumjs"]))
    b.append(table("sc_lit_hook_classes", [
        "sc_s_cls_xposed_bridge", "sc_s_cls_xposed_hook", "sc_s_cls_lsplant"]))
    b.append(table("sc_lit_threads", [
        "sc_s_gumjs_loop", "sc_s_pool_frida", "sc_s_linjector"]))
    b.append(table("sc_lit_stack", [
        "sc_s_xposed", "sc_s_Xposed", "sc_s_frida", "sc_s_Frida", "sc_s_substrate",
        "sc_s_Substrate", "sc_s_lsposed", "sc_s_LSPosed", "sc_s_sandhook", "sc_s_SandHook"]))
    b.append(table("sc_lit_roots", [
        "sc_s_root_superuser", "sc_s_root_sbin", "sc_s_root_sysbin", "sc_s_root_xbin",
        "sc_s_root_data_xbin", "sc_s_root_data_bin", "sc_s_root_sd", "sc_s_root_failsafe",
        "sc_s_root_data_su", "sc_s_root_su", "sc_s_root_magisk", "sc_s_root_magisk2"]))
    return "".join(b)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "cpp/SignatureChecker.cpp"
    src = open(path).read()
    start = -1
    for banner in ("/* Sensitive strings:", "/* Layered strings:"):
        idx = src.find(banner)
        if idx >= 0:
            start = src.rfind("/* ----", 0, idx)
            break
    tail = src.find("/* libc symbols resolved at run time.")
    end = src.rfind("/* ----", 0, tail) if tail >= 0 else -1
    if start < 0 or end < 0 or end < start:
        print("markers not found in", path)
        return 1
    src = src[:start] + block() + src[end:]
    open(path, "w").write(src)
    print("wrote", path, "-", len(STRINGS), "strings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
