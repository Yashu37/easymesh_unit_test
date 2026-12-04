
/* em_crypto_t::aes_key_unwrap(): NULL-pointer guards and the documented output size (wrapped_len - 8).
 * Every buffer is an exact-size heap allocation, so AddressSanitizer reports a write past the output buffer
 * (the original code copied wrapped_len bytes into it). Wrapped keys: RFC 3394 4.1 (128-bit KEK) and
 * AES key wrap vectors for 192 / 256-bit KEKs, KEK = 00 01 02 .. */
namespace {
struct AkuBuf {
    uint8_t *p;
    size_t n;
    AkuBuf(const uint8_t *src, size_t len, uint8_t fill = 0) : p(static_cast<uint8_t *>(malloc(len ? len : 1))), n(len)
    {
        if (src) memcpy(p, src, len); else memset(p, fill, len);
    }
    ~AkuBuf() { free(p); }
};

std::vector<uint8_t> AkuHex(const char *hex)
{
    std::vector<uint8_t> v;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        char b[3] = { hex[i], hex[i + 1], 0 };
        v.push_back(static_cast<uint8_t>(strtoul(b, NULL, 16)));
    }
    return v;
}

std::vector<uint8_t> AkuKek(size_t n)
{
    std::vector<uint8_t> k(n);
    for (size_t i = 0; i < n; i++) k[i] = static_cast<uint8_t>(i);
    return k;
}

const char kAkuPlain16[] = "00112233445566778899aabbccddeeff";
const char kAkuPlain32[] = "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f";
const char kAkuWrapped128[] = "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5";
} // namespace

TEST(EmCryptoAesKeyUnwrapTests, NullPointersAreRejectedAndOutputsUntouched)
{
    std::vector<uint8_t> k = AkuKek(16), w = AkuHex(kAkuWrapped128);
    AkuBuf kek(k.data(), k.size()), wrapped(w.data(), w.size()), out(NULL, 16, 0xAA);
    uint32_t out_len = 0x1234;

    EXPECT_EQ(em_crypto_t::aes_key_unwrap(NULL, 16, wrapped.p, 24, out.p, &out_len), 0);
    EXPECT_EQ(em_crypto_t::aes_key_unwrap(kek.p, 16, NULL, 24, out.p, &out_len), 0);
    EXPECT_EQ(em_crypto_t::aes_key_unwrap(kek.p, 16, wrapped.p, 24, NULL, &out_len), 0);
    EXPECT_EQ(em_crypto_t::aes_key_unwrap(kek.p, 16, wrapped.p, 24, out.p, NULL), 0);
    EXPECT_EQ(out_len, 0x1234u);
    for (size_t i = 0; i < out.n; i++) EXPECT_EQ(out.p[i], 0xAA) << i;
}

TEST(EmCryptoAesKeyUnwrapTests, ExactSizeOutputBufferHoldsWrappedLenMinusEight)
{
    struct { size_t kek_len; const char *wrapped; const char *plain; } cases[] = {
        { 16, kAkuWrapped128, kAkuPlain16 },
        { 24, "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d", kAkuPlain16 },
        { 32, "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7", kAkuPlain16 },
        { 32, "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21", kAkuPlain32 },
    };
    for (const auto &c : cases) {
        std::vector<uint8_t> k = AkuKek(c.kek_len), w = AkuHex(c.wrapped), want = AkuHex(c.plain);
        AkuBuf kek(k.data(), k.size()), wrapped(w.data(), w.size());
        AkuBuf out(NULL, w.size() - 8, 0xAA);                  /* exactly the documented size */
        uint32_t out_len = 0;
        ASSERT_EQ(em_crypto_t::aes_key_unwrap(kek.p, c.kek_len, wrapped.p, static_cast<uint32_t>(w.size()), out.p, &out_len), 1) << c.kek_len << "/" << w.size();
        EXPECT_EQ(out_len, w.size() - 8);
        ASSERT_EQ(want.size(), out_len);
        EXPECT_EQ(memcmp(out.p, want.data(), out_len), 0) << c.kek_len << "/" << w.size();
        EXPECT_EQ(memcmp(wrapped.p, w.data(), w.size()), 0) << "the wrapped input must not be modified";
    }
}

TEST(EmCryptoAesKeyUnwrapTests, TamperedWrappedKeyFailsAndLeavesOutputUntouched)
{
    std::vector<uint8_t> k = AkuKek(16), w = AkuHex(kAkuWrapped128);
    w[5] ^= 0x01;
    AkuBuf kek(k.data(), k.size()), wrapped(w.data(), w.size()), out(NULL, 16, 0xAA);
    uint32_t out_len = 0x1234;
    EXPECT_EQ(em_crypto_t::aes_key_unwrap(kek.p, 16, wrapped.p, 24, out.p, &out_len), 0);
    EXPECT_EQ(out_len, 0x1234u);
    for (size_t i = 0; i < out.n; i++) EXPECT_EQ(out.p[i], 0xAA) << i;
}
