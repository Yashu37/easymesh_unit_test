#!/bin/bash
# Runs the PR regression gtests against the real rbus tree (AddressSanitizer build + a private rtrouted).
#   ./run_gtest.sh reopen     PR 567 (rbus_open reopen double free)     branch RDKBDEV-3734
#   ./run_gtest.sh wildcard   PR 568 (get_recursive_wildcard_handler)   branch RDKBDEV-3735
#   ./run_gtest.sh rownames   PR 569 (rbusTable_getRowNames NULL args) branch RDKBDEV-3737
#   NOFIX=1 ./run_gtest.sh <name>   same test against the code WITHOUT the fix (shows the ASan report)
# The sources come from the fork checkout ~/Desktop/em2/rbus (fetched from origin), built in /tmp/rbus_gtest_<name>.
set -e
WHAT=${1:?reopen|wildcard}; shift || true
HERE=$(cd "$(dirname "$0")" && pwd)
EM2=$HOME/Desktop/em2/rbus
RT=$HOME/Desktop/RBUS_Workspace/rbus
case "$WHAT" in
  reopen)   BRANCH=RDKBDEV-3734; TEST=rbusOpenReopenTest.cpp;         EXTRA=/tmp/rtrouted.reopen_test_hold ;;
  wildcard) BRANCH=RDKBDEV-3735; TEST=rbusGetRecursiveWildcardTest.cpp; EXTRA= ;;
  rownames) BRANCH=RDKBDEV-3737; TEST=rbusGetRowNamesNegTest.cpp;      EXTRA= ;;
  *) echo "usage: $0 reopen|wildcard|rownames"; exit 1 ;;
esac
W=/tmp/rbus_gtest_$WHAT
git -C "$EM2" fetch -q origin "$BRANCH"
if [ -d "$W" ]; then git -C "$W" checkout -q --detach -f "origin/$BRANCH"; else git -C "$EM2" worktree add -q --detach "$W" "origin/$BRANCH"; fi
cd "$W"
echo ">> branch $BRANCH @ $(git log --oneline -1)"
if [ -n "$NOFIX" ]; then
  echo ">> NOFIX=1: building WITHOUT the fix"
  if [ "$WHAT" = reopen ]; then
    python3 - <<'PY'
s=open('src/rbus/rbus.c').read(); a='        ret = rbus_close(tmpHandle);\n        tmpHandle = NULL;\n'
assert s.count(a)==1; open('src/rbus/rbus.c','w').write(s.replace(a,'        ret = rbus_close(tmpHandle);\n'))
PY
  elif [ "$WHAT" = rownames ]; then
    sed -i '/^    VERIFY_NULL(tableName);$/d; /^    VERIFY_NULL(rowNames);$/d' src/rbus/rbus.c
  else
    FIRST=$(git log --format=%H --grep='Fix Stack Buffer Underflow' -1)
    git show "$FIRST^:src/rbus/rbus.c" > src/rbus/rbus.c
  fi
fi
[ -e Makefile.custom ] || cp "$RT/Makefile.custom" .
[ -e install ] || ln -s "$RT/install" install
sed -i 's/^CFLAGS := -fPIC/CFLAGS := -fsanitize=address -fPIC/; s/^LDFLAGS := -pthread/LDFLAGS := -fsanitize=address -pthread/' Makefile.custom
echo ">> building rbus with AddressSanitizer (about a minute the first time)"
make -f Makefile.custom -j8 >/dev/null 2>&1
printf '#include "gtest/gtest.h"\nint main(int c,char**v){::testing::InitGoogleTest(&c,v);return RUN_ALL_TESTS();}\n' > "$W/gtest_main.cpp"
g++ -fsanitize=address -g -O0 -I include -I src/rbus -I src/core -I src/rtmessage "$HERE/$TEST" gtest_main.cpp -o gtest_bin -Lbuild-make -lrbus -lrbuscore -lrtMessage -lgtest -lpthread -Wl,-rpath,"$PWD/build-make"
RTR=$RT/build/rbus/src/rtmessage/rtrouted
if pgrep -x rtrouted >/dev/null; then echo "rtrouted is already running: stop it first"; exit 1; fi
rm -f /tmp/rtrouted /tmp/rtrouted.pid $EXTRA
LD_LIBRARY_PATH=$(dirname $RTR) $RTR -f >/dev/null 2>&1 & BR=$!
sleep 2
echo ">> running $TEST"
set +e
ASAN_OPTIONS=detect_leaks=0 ./gtest_bin "$@" 2>&1 | grep -vE "^[0-9:.]+ +(RTMESSAGE|RBUS)" | sed 's/\x1b\[[0-9;]*m//g'
kill $BR 2>/dev/null; rm -f /tmp/rtrouted /tmp/rtrouted.pid $EXTRA
