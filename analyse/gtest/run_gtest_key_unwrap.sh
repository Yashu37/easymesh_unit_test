#!/bin/bash
# Builds the PR #944 aes_key_unwrap tests (gtest/test_l1_key_unwrap.inc, same as PR944_files/aes_key_unwrap_tests.inc) against the key_unwrap harness (namespace aku) under ASan.
cd "$(dirname "$0")/.."
out=/tmp/gtest_aku; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
{ echo '#include <gtest/gtest.h>'; echo '#include <cstdlib>'; echo '#include <cstring>'; echo '#include <vector>'; echo '#include "key_unwrap.h"';
  echo 'using aku::em_crypto_t;'; cat ${1:-gtest/test_l1_key_unwrap.inc}; } > $out/test_shim.cpp
g++ $F -c key_unwrap.cpp -o $out/key_unwrap.o || exit 1
g++ $F -c quick_stubs.cpp -o $out/quick_stubs.o || exit 1
g++ $F -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson -lssl -lcrypto || exit 1
$out/gtest_run "${@:2}"
