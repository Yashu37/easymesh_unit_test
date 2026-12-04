
/* em_crypto_t::wps_key_derivation_function(): NULL-pointer guards and known-answer derivations.
 * Every buffer is an exact-size heap allocation so AddressSanitizer reports any read past the key / prefix / label
 * or any write past the result. Expected values are HMAC-SHA256 WPS KDF outputs (i || prefix || label || bits) computed
 * independently (key = 00 01 .. 1f). */
namespace {
const char kWpsLabel[] = "Wi-Fi Easy and Secure Key Derivation";

struct WpsKdfBuf {
    uint8_t *p;
    size_t n;
    WpsKdfBuf(const uint8_t *src, size_t len, uint8_t fill = 0) : p(static_cast<uint8_t *>(malloc(len ? len : 1))), n(len)
    {
        if (src) memcpy(p, src, len); else memset(p, fill, len);
    }
    ~WpsKdfBuf() { free(p); }
};

std::vector<uint8_t> WpsKdfHex(const char *hex)
{
    std::vector<uint8_t> v;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        char b[3] = { hex[i], hex[i + 1], 0 };
        v.push_back(static_cast<uint8_t>(strtoul(b, NULL, 16)));
    }
    return v;
}

std::vector<uint8_t> WpsKdfKey()
{
    std::vector<uint8_t> k(32);
    for (size_t i = 0; i < k.size(); i++) k[i] = static_cast<uint8_t>(i);
    return k;
}
} // namespace

TEST(EmCryptoWpsKdfTests, NullLabelReturnsZeroAndLeavesResultUntouched)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 32, 0xAA);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, NULL, res.p, 32), 0);
    for (size_t i = 0; i < res.n; i++) EXPECT_EQ(res.p[i], 0xAA) << i;
}

TEST(EmCryptoWpsKdfTests, NullResultWithLengthReturnsZero)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size());
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 1), 0);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 32), 0);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 80), 0);
}

TEST(EmCryptoWpsKdfTests, NullPrefixWithLengthReturnsZeroAndLeavesResultUntouched)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 32, 0xAA);
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 4, label, res.p, 32), 0);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 1, label, res.p, 32), 0);
    for (size_t i = 0; i < res.n; i++) EXPECT_EQ(res.p[i], 0xAA) << i;
}

TEST(EmCryptoWpsKdfTests, NullResultWithZeroLengthSucceeds)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size());
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 0), 1);
}

TEST(EmCryptoWpsKdfTests, ZeroLengthLeavesNonNullResultUntouched)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 1, 0xAA);
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, res.p, 0), 1);
    EXPECT_EQ(res.p[0], 0xAA);
}

TEST(EmCryptoWpsKdfTests, NullPrefixWithZeroLengthMatchesKnownDerivation)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 32, 0);
    std::vector<char> label(kWpsLabel, kWpsLabel + sizeof(kWpsLabel));
    ASSERT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label.data(), res.p, 32), 1);
    std::vector<uint8_t> want = WpsKdfHex("0f1dce3853bfd8cae77ed35f524bb54f6417742ff142fd832bb8fddb36eb5893");
    EXPECT_EQ(memcmp(res.p, want.data(), want.size()), 0);
}

TEST(EmCryptoWpsKdfTests, KnownDerivationsForPartialAndMultipleBlocks)
{
    struct { uint32_t len; const char *hex; } cases[] = {
        { 1,  "b6" },
        { 48, "2c841c3397baade089ed2fa41d3b35487d3f162d206bf0211663fd05a6c312726cdfe3777ee5289822a6c5d8d5c8fdfc" },
        { 80, "9a11d831eac2fa168c4d8000827b0d1857e144d88765b3b8ab23fd1245c6d24f89394b7a2ae581c1a67d842d78fed083ab1761913c7b2d8fc2c85d87cd37231a4b0ead5f24dfee5e7ad6d3222e3abb29" },
    };
    std::vector<uint8_t> k = WpsKdfKey();
    std::vector<char> label(kWpsLabel, kWpsLabel + sizeof(kWpsLabel));
    for (const auto &c : cases) {
        WpsKdfBuf key(k.data(), k.size()), res(NULL, c.len, 0);
        ASSERT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label.data(), res.p, c.len), 1) << c.len;
        std::vector<uint8_t> want = WpsKdfHex(c.hex);
        ASSERT_EQ(want.size(), c.len);
        EXPECT_EQ(memcmp(res.p, want.data(), c.len), 0) << c.len;
    }
}

TEST(EmCryptoWpsKdfTests, KnownDerivationWithLabelPrefix)
{
    std::vector<uint8_t> k = WpsKdfKey();
    const uint8_t pre[4] = { 1, 2, 3, 4 };
    WpsKdfBuf key(k.data(), k.size()), prefix(pre, sizeof(pre)), res(NULL, 40, 0);
    char label[] = "lbl";
    ASSERT_EQ(em_crypto_t::wps_key_derivation_function(key.p, prefix.p, prefix.n, label, res.p, 40), 1);
    std::vector<uint8_t> want = WpsKdfHex("25499023f5f9e5c3eb083aec1e890f44232cf1816b06870f039d32b24437a104b1bf87cd6a22029a");
    EXPECT_EQ(memcmp(res.p, want.data(), want.size()), 0);
}
