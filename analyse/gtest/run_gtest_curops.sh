#!/bin/bash
# Builds gtest/test_l1_curops_get_inner.cpp against the curops_get_inner harness (namespace cog) under ASan and runs it.
# The test file is written for the official tree (real em_ctrl_t / data model); here the cog stand-ins are used by qualifying the names.
# usage: ./gtest/run_gtest_curops.sh [gtest args]
cd "$(dirname "$0")/.."
out=/tmp/gtest_curops; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
sed -E \
 -e 's/#include "em_ctrl.h"/#include "curops_get_inner.h"/' \
 -e 's/\b(em_ctrl_t|dm_easy_mesh_t|dm_easy_mesh_ctrl_t|raw_data_t|bus_error_t|bus_error_success|bus_error_invalid_input|bus_error_invalid_namespace)\b/cog::\1/g' \
 -e 's/\b(dm_device_t|em_profile_type_1|db_client_type_local|db_client_type_none|em_op_class_info_t|em_op_class_type_current)\b/cog::\1/g' \
 gtest/test_l1_curops_get_inner.cpp > $out/test_shim.cpp
for f in curops_get_inner construct_curops_get_inner curops_get_inner_test quick_stubs; do
  g++ $F -c $f.cpp -o $out/$f.o || exit 1
done
g++ $F -I. -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson || exit 1
ASAN_OPTIONS=detect_leaks=0 $out/gtest_run "$@"
