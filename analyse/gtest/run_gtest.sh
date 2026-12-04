#!/bin/bash
# Builds gtest/test_l1_dm_ctrl_backhaul_macs.cpp against the device_tget_inner harness (namespace dti) under ASan and runs it.
# The test file is written for the official tree (real headers); here the dti stand-ins are used by qualifying the names.
# usage: ./gtest/run_gtest.sh [gtest args]
cd "$(dirname "$0")/.."
out=/tmp/gtest_backhaul_macs; mkdir -p $out
F="-g -O0 -fpermissive -fsanitize=address -w -I."
sed -E \
 -e 's/#include "dm_easy_mesh_ctrl.h"/#include "device_tget_inner.h"/' -e '/#include "em.h"/d' \
 -e 's/\b(dm_easy_mesh_ctrl_t|em_device_info_t|em_short_string_t|raw_data_t)\b/dti::\1/g' \
 -e 's/\b(bus_error_invalid_operation|bus_error_invalid_input)\b/dti::\1/g' \
 gtest/test_l1_dm_ctrl_backhaul_macs.cpp > $out/test_shim.cpp
for f in device_tget_inner construct_device_tget_inner device_tget_inner_test quick_stubs; do
  g++ $F -c $f.cpp -o $out/$f.o || exit 1
done
g++ $F -I. -c $out/test_shim.cpp -o $out/test_shim.o || exit 1
g++ $out/*.o -o $out/gtest_run -fsanitize=address -lgtest -lgtest_main -lpthread -ljansson -lcjson || exit 1
ASAN_OPTIONS=detect_leaks=0 $out/gtest_run "$@"
