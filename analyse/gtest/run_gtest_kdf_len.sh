#!/bin/bash
# Builds gtest/test_l1_kdf_len.cpp (PR #943 lines for EmCryptoTests.KDFHashLength) against the kdf_len harness (namespace kdl) under ASan.
cd "$(dirname "$0")/.."
out=/tmp/gtest_kdl; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
sed -E -e 's/#include "em_crypto.h"/#include "kdf_len.h"\nusing kdl::em_crypto_t;/' gtest/test_l1_kdf_len.cpp > $out/test_shim.cpp
rm -f $out/shim.cpp $out/s.o $out/k.o $out/q.o $out/r
g++ $F -c kdf_len.cpp -o $out/kdf_len.o || exit 1
g++ $F -c quick_stubs.cpp -o $out/quick_stubs.o || exit 1
g++ $F -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson -lssl -lcrypto || exit 1
$out/gtest_run "$@"
