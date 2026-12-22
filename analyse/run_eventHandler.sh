#!/bin/bash
# Build and run only the eventHandler harness (ASan) and print pass/fail per case.
cd "$(dirname "$0")"
T=$(mktemp -d)
cat > $T/m.cpp <<'EOF'
extern "C" void run_all_tests_eventHandler(void);
int main(){ run_all_tests_eventHandler(); return 0; }
EOF
g++ -g -O0 -fpermissive -fsanitize=address -w -o $T/run $T/m.cpp eventHandler.cpp eventHandler_test.cpp construct_eventHandler.cpp || exit 1
ASAN_OPTIONS=detect_leaks=0 $T/run 2>&1 | grep -E "PASS|FAIL|pass|fail|ERROR|status|expected|calls"
rm -rf $T
