#!/bin/bash
# Builds the PR #945 ec_key_from_base64_der tests (gtest/test_l1_ec_b64key.inc, same as PR945_files/ec_key_from_base64_der_tests.inc)
# against the ec_b64key harness (namespace ekb) under ASan. The harness routes EVP_DecodeBlock through a wrapper so the overflow is visible to ASan.
cd "$(dirname "$0")/.."
out=/tmp/gtest_ekb; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
{ echo '#include <gtest/gtest.h>'; echo '#include <cstdlib>'; echo '#include <cstring>'; echo '#include <memory>'; echo '#include <vector>'; echo '#include "ec_b64key.h"'; echo '#undef EVP_DecodeBlock';
  echo 'using ekb::em_crypto_t;';
  echo 'struct scoped_ssl_key { EVP_PKEY *p; explicit scoped_ssl_key(EVP_PKEY *k) : p(k) {} ~scoped_ssl_key() { EVP_PKEY_free(p); } EVP_PKEY *get() const { return p; } };';
  cat ${1:-gtest/test_l1_ec_b64key.inc}; } > $out/test_shim.cpp
g++ $F -c ec_b64key.cpp -o $out/ec_b64key.o || exit 1
g++ $F -c quick_stubs.cpp -o $out/quick_stubs.o || exit 1
g++ $F -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson -lssl -lcrypto || exit 1
$out/gtest_run "${@:2}"
