
/* em_crypto_t::ec_key_from_base64_der(): size limit of the key[1024] decode buffer.
 * EVP_DecodeBlock writes 3 bytes per 4 input characters (padding included), so text of 1364 characters (1023 bytes) fits and
 * 1368 characters (1026 bytes) does not. Every oversized input starts with a valid P-256 SubjectPublicKeyInfo followed by zero
 * bytes: d2i ignores trailing data, so without the length check the overflowing call would still return a key, and a
 * rejection (nullptr) can only come from the guard. */
namespace {
const char kB64DerP256[] =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfi4ngvFDIPISdjfAvEwz2hXl+mHF2EotsYx26e5S8SDCn3aoxYpsiPPqIzTKToDEiZekhEwuB4KtDEzU2WWfdw==";

/* base64 of the 91 byte DER followed by zero bytes up to total_bytes */
std::string B64DerPadded(size_t total_bytes)
{
    std::string in(kB64DerP256);
    std::vector<uint8_t> der(in.size());
    int n = EVP_DecodeBlock(der.data(), reinterpret_cast<const uint8_t *>(in.c_str()), static_cast<int>(in.size()));
    EXPECT_EQ(n - 2, 91);                              /* two '=' characters */
    der.resize(91);
    der.resize(total_bytes, 0);
    std::vector<uint8_t> out((total_bytes + 2) / 3 * 4 + 1);
    int m = EVP_EncodeBlock(out.data(), der.data(), static_cast<int>(der.size()));
    return std::string(reinterpret_cast<char *>(out.data()), static_cast<size_t>(m));
}
} // namespace

TEST(EmCryptoEcKeyFromBase64DerTests, ValidKeyStillDecodes)
{
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(kB64DerP256));
    EXPECT_NE(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, InputThatJustFitsTheBufferIsAccepted)
{
    std::string text = B64DerPadded(1023);             /* 1364 characters, no padding */
    ASSERT_EQ(text.size(), 1364u);
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
    EXPECT_NE(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, InputOneBlockOverTheBufferIsRejected)
{
    std::string text = B64DerPadded(1026);             /* 1368 characters */
    ASSERT_EQ(text.size(), 1368u);
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
    EXPECT_EQ(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, PaddedInputWhosePayloadIs1024BytesIsRejected)
{
    std::string text = B64DerPadded(1024);             /* 1368 characters ending in "==": the decoder still writes 1026 bytes */
    ASSERT_EQ(text.size(), 1368u);
    ASSERT_EQ(text.substr(text.size() - 2), "==");
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
    EXPECT_EQ(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, LargeInputsAreRejected)
{
    const size_t sizes[] = { 1032, 1536, 3000, 100002 };
    for (size_t bytes : sizes) {
        std::string text = B64DerPadded(bytes);
        scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
        EXPECT_EQ(key.get(), nullptr) << text.size() << " characters";
    }
}
