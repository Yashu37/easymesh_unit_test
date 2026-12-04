#include <gtest/gtest.h>
#include <cstring>
#include "em_crypto.h"

/* PR #943: the lines added to EmCryptoTests.KDFHashLength in tests/test_em_crypto.cpp (inside the real test they follow the
 * "KDF should work with NULL context" check and reuse its key / label / result). Standalone here so the harness copy can run them. */
TEST(EmCryptoTests, KDFHashLengthNullContextWithLength)
{
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = static_cast<uint8_t>(i);
    const char *label = "TestLabel";
    bool result;

    // NULL context with a positive length must be rejected before it reaches HMAC, and must not touch the output
    uint8_t output_null_ctx[32];
    memset(output_null_ctx, 0xAA, sizeof(output_null_ctx));
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, nullptr, 1, output_null_ctx, 32);
    EXPECT_FALSE(result) << "Should fail with NULL context and positive context length";
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, nullptr, 16, output_null_ctx, 32);
    EXPECT_FALSE(result) << "Should fail with NULL context and context length 16";
    for (size_t i = 0; i < sizeof(output_null_ctx); i++) {
        EXPECT_EQ(output_null_ctx[i], 0xAA) << "Output must be untouched when the input is rejected";
    }

    // the zero-length NULL context stays supported
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, nullptr, 0, output_null_ctx, 32);
    EXPECT_TRUE(result) << "KDF should work with NULL context";
}
