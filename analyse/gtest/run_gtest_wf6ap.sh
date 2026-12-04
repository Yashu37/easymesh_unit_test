#!/bin/bash
# Builds gtest/test_l1_wf6ap_get_inner.cpp against the wf6ap_get_inner harness (namespace w6g) under ASan and runs it.
# usage: ./gtest/run_gtest_wf6ap.sh [gtest args]
cd "$(dirname "$0")/.."
out=/tmp/gtest_wf6ap; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
sed -E \
 -e 's/#include "dm_easy_mesh_ctrl.h"/#include "wf6ap_get_inner.h"/' -e '/#include "em.h"/d' \
 -e 's/\b(dm_easy_mesh_ctrl_t|raw_data_t|bus_user_data_t|bus_error_t)\b/w6g::\1/g' \
 -e 's/\b(bus_error_invalid_input)\b/w6g::\1/g' \
 gtest/test_l1_wf6ap_get_inner.cpp > $out/test_shim.cpp
for f in wf6ap_get_inner construct_wf6ap_get_inner wf6ap_get_inner_test quick_stubs; do
  g++ $F -c $f.cpp -o $out/$f.o || exit 1
done
g++ $F -I. -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson || exit 1
ASAN_OPTIONS=detect_leaks=0 $out/gtest_run "$@"
