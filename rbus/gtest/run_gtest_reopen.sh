#!/bin/bash
# Builds the rbus checkout given as $1 with AddressSanitizer (Makefile.custom from ~/Desktop/RBUS_Workspace/rbus), starts rtrouted,
# runs rbusOpenReopenTest.cpp (real rbus_open double-free regression) and stops the broker.
# usage: run_gtest_reopen.sh <rbus checkout on the PR branch> [gtest args]
set -e
SRC=${1:?rbus checkout}; shift || true
HERE=$(cd "$(dirname "$0")" && pwd)
RT=$HOME/Desktop/RBUS_Workspace/rbus
cd "$SRC"
[ -e Makefile.custom ] || cp "$RT/Makefile.custom" . ; [ -e install ] || ln -s "$RT/install" install
sed -i 's/^CFLAGS := -fPIC/CFLAGS := -fsanitize=address -fPIC/; s/^LDFLAGS := -pthread/LDFLAGS := -fsanitize=address -pthread/' Makefile.custom
make -f Makefile.custom -j8 >/dev/null
printf '#include "gtest/gtest.h"\nint main(int c,char**v){::testing::InitGoogleTest(&c,v);return RUN_ALL_TESTS();}\n' > /tmp/reopenmain.cpp
g++ -fsanitize=address -g -O0 -I include -I src/rbus -I src/core -I src/rtmessage "$HERE/rbusOpenReopenTest.cpp" /tmp/reopenmain.cpp -o reopen_test -Lbuild-make -lrbus -lrbuscore -lrtMessage -lgtest -lpthread -Wl,-rpath,"$PWD/build-make"
RTR=$RT/build/rbus/src/rtmessage/rtrouted
rm -f /tmp/rtrouted /tmp/rtrouted.pid /tmp/rtrouted.reopen_test_hold
LD_LIBRARY_PATH=$(dirname $RTR) $RTR -f >/dev/null 2>&1 & BR=$!
sleep 2
ASAN_OPTIONS=detect_leaks=0 ./reopen_test "$@" || true
kill $BR 2>/dev/null; rm -f /tmp/rtrouted /tmp/rtrouted.pid /tmp/rtrouted.reopen_test_hold
