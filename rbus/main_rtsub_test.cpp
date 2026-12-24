/*
 * TEST RUNNER: main_rtsub_test
 *
 * Builds argv for the row, calls ts_main_options(argc, argv) and compares the router that reached rtConnection_Create, the payload-dump flag, the subscription expression that reached rtConnection_AddListener (copied
 * by the stand-in) and the "no subscription supplied" exit with an expectation from the runner's OWN small command-line parser (no getopt): clusters of short options ("-vr value", "-rvalue"), long options with exact
 * names or unique prefixes ("--router value", "--router=value", "--verb"), "--" ends the options, "-" is an argument, an unknown option or a missing value is ignored, the non-option arguments keep their order and the
 * last one is the subscription. getopt_long permutes argv in place (non-options move to the end); the expectation is built from the original list.
 * Poison (here, never in the handler): the argv array is an exact-size heap block (argc + 1 pointers, the NULL terminator included) with ROD_GUARD bytes behind it inside the same chunk, and every argument string is an
 * exact-size heap block with ROD_GUARD bytes behind its NUL, all poisoned while the function runs. A read in front of the array (argv[-1]) is caught by the heap's left redzone.
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". TS_ONLY=<name> runs one case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <string>
#include <vector>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtConnection.h>

namespace {
char why[700];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

struct Exp { bool nosub; std::string router; bool dump; std::string sub; };

Exp model(const std::vector<std::string> &a)
{
	Exp e; e.nosub = true; e.router = RTMSG_DEFAULT_ROUTER_LOCATION; e.dump = false;
	std::vector<std::string> pos;
	const char *longs[2] = { "router", "verbose" };
	for (size_t i = 0; i < a.size(); i++) {
		const std::string &s = a[i];
		if (s == "--") { for (size_t k = i + 1; k < a.size(); k++) pos.push_back(a[k]); break; }
		if (s.size() > 2 && s.compare(0, 2, "--") == 0) {
			std::string name = s.substr(2), val; bool hasVal = false; size_t eq = name.find('=');
			if (eq != std::string::npos) { val = name.substr(eq + 1); name = name.substr(0, eq); hasVal = true; }
			int hit = -1, n = 0;
			for (int k = 0; k < 2; k++) if (!name.empty() && std::string(longs[k]).compare(0, name.size(), name) == 0) { if (std::string(longs[k]) == name) { hit = k; n = 1; break; } hit = k; n++; }
			if (n != 1) continue;                                  /* unknown or ambiguous: ignored */
			if (hit == 0) { if (hasVal) e.router = val; else if (i + 1 < a.size()) e.router = a[++i]; }
			else { if (!hasVal) e.dump = true; }                   /* --verbose=x is an error: ignored */
		} else if (s.size() > 1 && s[0] == '-' && s != "--") {
			for (size_t j = 1; j < s.size(); j++) {
				if (s[j] == 'v') e.dump = true;
				else if (s[j] == 'r') { if (j + 1 < s.size()) e.router = s.substr(j + 1); else if (i + 1 < a.size()) e.router = a[++i]; break; }
			}
		} else pos.push_back(s);
	}
	e.nosub = pos.empty(); if (!pos.empty()) e.sub = pos.back();
	return e;
}

std::vector<std::string> split(const char *args)
{
	std::vector<std::string> v; std::string cur; bool any = false;
	for (const char *p = args; ; p++) {
		if (*p == '|' || *p == 0) {
			if (any || *p == '|') { if (cur == "<empty>") cur = ""; else if (!cur.empty() && cur[0] == '~') cur = std::string((size_t)atoi(cur.c_str() + 1), 'x'); v.push_back(cur); }
			cur.clear(); any = false; if (*p == 0) break;
		} else { cur += *p; any = true; }
	}
	return v;
}

int run(const ts_case_t *tc)
{
	why[0] = 0; int ok = 1;
	unsetenv("POSIXLY_CORRECT");
	std::vector<std::string> args = split(tc->args);
	std::vector<std::string> all; all.push_back("rtsub"); for (size_t i = 0; i < args.size(); i++) all.push_back(args[i]);

	int n = (int)all.size();
	char **argv = (char **)malloc((size_t)(tc->argc_mode == 1 ? 1 : n + 1) * sizeof(char *) + ROD_GUARD);
	size_t argvBytes = (size_t)(tc->argc_mode == 1 ? 1 : n + 1) * sizeof(char *);
	memset(argv, 0, argvBytes + ROD_GUARD);
	std::vector<char *> strs; std::vector<size_t> lens;
	if (tc->argc_mode != 1) {
		for (int i = 0; i < n; i++) {
			size_t l = all[i].size(); char *p = (char *)malloc(l + 1 + ROD_GUARD); memset(p, 0x5A, l + 1 + ROD_GUARD); memcpy(p, all[i].c_str(), l + 1);
			argv[i] = p; strs.push_back(p); lens.push_back(l);
		}
		argv[n] = NULL;
	} else argv[0] = NULL;
	int argc = tc->argc_mode == 1 ? 0 : tc->argc_mode == 2 ? 1 : n;

	std::vector<std::string> considered; for (int i = 1; i < argc && i < n; i++) considered.push_back(all[i]);
	Exp want = model(considered);

	ts_router.clear(); ts_expr.clear(); ts_dump = 0; ts_expr_set = 0; ts_level_calls = 0; ts_exit_code = -1;
	__asan_poison_memory_region((char *)argv + argvBytes, ROD_GUARD);
	for (size_t i = 0; i < strs.size(); i++) __asan_poison_memory_region(strs[i] + lens[i] + 1, ROD_GUARD);
	bool exited = false; int code = -1;
	try { ts_main_options(argc, argv); } catch (const ts_exit_exc &e) { exited = true; code = e.code; }
	__asan_unpoison_memory_region((char *)argv + argvBytes, ROD_GUARD);
	for (size_t i = 0; i < strs.size(); i++) __asan_unpoison_memory_region(strs[i] + lens[i] + 1, ROD_GUARD);

	if (want.nosub) {
		CHECK(exited && code == 0, "no subscription: the function did not exit(0)");
		CHECK(!ts_expr_set, "a listener was added although there is no subscription");
		CHECK(ts_level_calls == 0, "the connection was set up although there is no subscription");
	} else {
		CHECK(!exited, "the function exited although a subscription was given");
		CHECK(ts_expr_set, "no listener was added");
		CHECK(ts_expr == want.sub, ("subscription '" + ts_expr.substr(0, 60) + "', expected '" + want.sub.substr(0, 60) + "'").c_str());
		CHECK(ts_router == want.router, ("router '" + ts_router.substr(0, 60) + "', expected '" + want.router.substr(0, 60) + "'").c_str());
		CHECK((ts_dump != 0) == want.dump, want.dump ? "the payload dump (-v) was not enabled" : "the payload dump was enabled without -v");
		CHECK(ts_level_calls == 1, "log level not set exactly once");
	}
	printf("    argc=%d exited=%d router=%.40s dump=%d expr=%.40s\n", argc, exited ? 1 : 0, ts_router.c_str(), ts_dump, ts_expr.c_str()); fflush(stdout);
	for (size_t i = 0; i < strs.size(); i++) free(strs[i]);
	free(argv);
	return ok;
}
}

extern "C" void run_all_tests_main_rtsub(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("TS_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; ts_suite[i].test_name != NULL; i++) {
		ts_case_t *test = &ts_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFSIGNALED(st) || (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED (child status %d) =====\n", test->test_name, WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st)); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("main_rtsub: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
