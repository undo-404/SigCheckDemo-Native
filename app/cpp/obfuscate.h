/*
 * obfuscate.h - compile-time string obfuscator (XOR, per line key).
 * Copyright (c) 2025 @Qwanwin, RVO License v1.0. See the licence block below.
 *
 * Use: const char* p = OBFUSCATE("/proc/self/stat");  // plain text never
 * sits in the .so. The text is decoded into a static buffer on first use.
 */
#pragma once
#include <cstddef>
#include <cstring>
#include <string>

#ifndef AY_OBFUSCATE_DEFAULT_KEY
#define AY_OBFUSCATE_DEFAULT_KEY ay::generate_key(__LINE__ ^ __COUNTER__)
#endif

namespace ay {
    using size_type = std::size_t;
    using key_type = unsigned long long;

    constexpr key_type generate_key(key_type seed) {
        key_type key = seed;
        key ^= (key >> 33);
        key *= 0xff51afd7ed558ccdULL;
        key ^= (key >> 33);
        key *= 0xc4ceb9fe1a85ec53ULL;
        key ^= (key >> 33);
        key |= 0x0101010101010101ULL;
        return key;
    }

    constexpr char xor_byte(char c, key_type key, size_type i) {
        return c ^ static_cast<char>(key >> ((i % 8) * 8));
    }

    constexpr void cipher(char* data, size_type size, key_type key) {
        for (size_type i = 0; i < size; ++i)
            data[i] ^= static_cast<char>(key >> ((i % 8) * 8));
    }

    template <size_type N, key_type KEY>
    class obfuscator {
    public:
        constexpr obfuscator(const char(&data)[N]) {
            for (size_type i = 0; i < N; ++i)
                m_data[i] = xor_byte(data[i], KEY, i);
        }
        constexpr const char* data() const { return m_data; }
    private:
        char m_data[N]{};
    };

    inline void secure_zero(void* ptr, size_type len) {
        volatile char* v = reinterpret_cast<volatile char*>(ptr);
        while (len--) *v++ = 0;
    }

    template <size_type N, key_type KEY>
    class obfuscated_data {
    public:
        constexpr obfuscated_data(const obfuscator<N, KEY>& obf) {
            std::memcpy(m_data, obf.data(), N);
        }
        ~obfuscated_data() { secure_zero(m_data, N); }

        const char* c_str() { decrypt(); return m_data; }
        std::string to_string() { decrypt(); return std::string(m_data, N - 1); }

        void decrypt() {
            if (m_encrypted) { cipher(m_data, N, KEY); m_encrypted = false; }
        }
        void encrypt() {
            if (!m_encrypted) { cipher(m_data, N, KEY); m_encrypted = true; }
        }
        bool is_encrypted() const { return m_encrypted; }

    private:
        char m_data[N];
        bool m_encrypted{ true };
    };

    template <typename Obf>
    class decrypt_guard {
    public:
        explicit decrypt_guard(Obf& ref) : data(ref) { data.decrypt(); }
        ~decrypt_guard() { data.encrypt(); }
        const char* c_str() const { return data.c_str(); }
    private:
        Obf& data;
    };

    template <size_type N, key_type KEY = AY_OBFUSCATE_DEFAULT_KEY>
    constexpr auto make_obfuscator(const char(&data)[N]) {
        return obfuscator<N, KEY>(data);
    }
}

#define OBFUSCATE(data) OBFUSCATE_KEY(data, AY_OBFUSCATE_DEFAULT_KEY)

#define OBFUSCATE_KEY(data, key) \
    []() -> ay::obfuscated_data<sizeof(data), key>& { \
        constexpr auto obf = ay::make_obfuscator<sizeof(data), key>(data); \
        static ay::obfuscated_data<sizeof(data), key> instance(obf); \
        return instance; \
    }()

#define DEOBF(data)        (OBFUSCATE(data).c_str())
#define DEOBFSTR(data)     (OBFUSCATE(data).to_string())

/*
Copyright (c) 2025 @Qwanwin

Permission is hereby granted, free of charge, to any person or entity
obtaining a copy of this software and associated documentation files (the "Software"),
to use, copy, modify, merge, publish and distribute the Software, subject to the following conditions:

1. The original author (@Qwanwin) must be clearly credited in any redistribution, usage, or derivative work.

2. Commercial use is permitted with or without modification, provided credit is given and this license remains attached.

3. You may not use the name of the author to promote derived products without written permission.

4. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.

IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

https://t.me/codex4444
*/
