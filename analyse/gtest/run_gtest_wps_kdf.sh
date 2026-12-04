#!/bin/bash
# Builds the PR #942 wps_key_derivation_function tests (gtest/test_l1_wps_kdf.inc, same as PR942_files/wps_kdf_tests.inc) against the wps_kdf harness (namespace wkd) under ASan.
cd "$(dirname "$0")/.."
out=/tmp/gtest_wkd; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
{ echo '#include <gtest/gtest.h>'; echo '#include <cstdlib>'; echo '#include <cstring>'; echo '#include <vector>'; echo '#include "wps_kdf.h"';
  echo 'using wkd::em_crypto_t;'; cat ${1:-gtest/test_l1_wps_kdf.inc}; } > $out/test_shim.cpp
g++ $F -c wps_kdf.cpp -o $out/wps_kdf.o || exit 1
g++ $F -c quick_stubs.cpp -o $out/quick_stubs.o || exit 1
g++ $F -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson -lssl -lcrypto || exit 1
$out/gtest_run "${@:2}"
