#!/bin/bash
# Builds gtest/test_l1_failed_conn_parse.cpp against the handle_failed_conn_msg harness (namespace hfc) under ASan and runs it.
# usage: ./gtest/run_gtest_failed_conn.sh [gtest args]
cd "$(dirname "$0")/.."
out=/tmp/gtest_failed_conn; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
sed -E \
 -e 's/#include "em_ctrl.h"/#include "handle_failed_conn_msg.h"/' -e '/#include "em.h"/d' \
  -e 's/\bem_ctrl_t::/hfc::em_ctrl_t::/g' \
 gtest/test_l1_failed_conn_parse.cpp > $out/test_shim.cpp
for f in handle_failed_conn_msg construct_handle_failed_conn_msg handle_failed_conn_msg_test quick_stubs; do
  g++ $F -c $f.cpp -o $out/$f.o || exit 1
done
g++ $F -I. -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson || exit 1
ASAN_OPTIONS=detect_leaks=1 $out/gtest_run "$@"
