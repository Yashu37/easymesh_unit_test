#!/bin/bash
# Build and run only the wf6ap_tget_params harness (ASan) and print pass/fail per case.
cd "$(dirname "$0")"
T=$(mktemp -d)
cat > $T/m.cpp <<'EOF'
void run_all_tests_wf6ap_tget_params(void);
int main(){ run_all_tests_wf6ap_tget_params(); return 0; }
EOF
g++ -g -O0 -fpermissive -fsanitize=address -w -o $T/run $T/m.cpp wf6ap_tget_params.cpp wf6ap_tget_params_test.cpp construct_wf6ap_tget_params.cpp quick_stubs.cpp -ljansson -lcrypto -lcjson || exit 1
ASAN_OPTIONS=detect_leaks=0 $T/run 2>&1 | grep -E "PASS|FAIL|pass|fail|ERROR" 
rm -rf $T
