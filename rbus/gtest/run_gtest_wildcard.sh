#!/bin/bash
# Builds the PR branch (RDKBDEV-3735) of rbus with AddressSanitizer using the custom Makefile, starts rtrouted, runs
# rbusGetRecursiveWildcardTest.cpp (real rbus_open + get_recursive_wildcard_handler) and stops the broker.
# usage: run_gtest_wildcard.sh <rbus checkout on the PR branch>   (needs Makefile.custom from ~/Desktop/RBUS_Workspace/rbus)
set -e
SRC=${1:?rbus checkout}
HERE=$(cd "$(dirname "$0")" && pwd)
RT=$HOME/Desktop/RBUS_Workspace/rbus
cd "$SRC"
cp -n "$RT/Makefile.custom" . ; [ -e install ] || ln -s "$RT/install" install
sed -i 's/^CFLAGS := -fPIC/CFLAGS := -fsanitize=address -fPIC/; s/^LDFLAGS := -pthread/LDFLAGS := -fsanitize=address -pthread/' Makefile.custom
make -f Makefile.custom -j8 >/dev/null
printf '#include "gtest/gtest.h"\nint main(int c,char**v){::testing::InitGoogleTest(&c,v);return RUN_ALL_TESTS();}\n' > /tmp/wcmain.cpp
g++ -fsanitize=address -g -O0 -I include -I src/rbus -I src/core -I src/rtmessage "$HERE/rbusGetRecursiveWildcardTest.cpp" /tmp/wcmain.cpp -o wc_test -Lbuild-make -lrbus -lrbuscore -lrtMessage -lgtest -lpthread -Wl,-rpath,"$PWD/build-make"
RTR=$RT/build/rbus/src/rtmessage/rtrouted
rm -f /tmp/rtrouted /tmp/rtrouted.pid
LD_LIBRARY_PATH=$(dirname $RTR) $RTR -f >/dev/null 2>&1 & BR=$!
sleep 2
ASAN_OPTIONS=detect_leaks=0 ./wc_test || true
kill $BR; rm -f /tmp/rtrouted /tmp/rtrouted.pid
