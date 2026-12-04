#!/bin/bash
# Builds gtest/test_l1_cmd_clientsteer.cpp against the cmd_clientsteer harness (namespace ccl) under ASan and runs it.
# usage: ./gtest/run_gtest_clientsteer.sh [gtest args]
cd "$(dirname "$0")/.."
out=/tmp/gtest_clientsteer; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
sed -E \
 -e 's/#include "em_ctrl.h"/#include "cmd_clientsteer.h"/' -e '/#include "em.h"/d' \
 -e 's#/\* HARNESS_SETUP \*/#ccl::set_ctrl(true);#' \
 -e 's/\b(em_ctrl_t|bus_data_prop_t|bus_error_t|bus_error_invalid_input|bus_error_invalid_method)\b/ccl::\1/g' \
 gtest/test_l1_cmd_clientsteer.cpp > $out/test_shim.cpp
for f in cmd_clientsteer construct_cmd_clientsteer cmd_clientsteer_test quick_stubs; do
  g++ $F -c $f.cpp -o $out/$f.o || exit 1
done
g++ $F -I. -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson || exit 1
ASAN_OPTIONS=detect_leaks=1 $out/gtest_run "$@"
