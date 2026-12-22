/*
 * TEST RUNNER: main_rtrouted_test
 *
 * Builds argv from the row's '|' separated arguments and calls mn_main_options; compares the listener names (after the unix one moved to the front), foreground, no-delay, config file, last log
 * level, number of -r routes (and their ">" expression) and help calls with the hand-written expected values of the row.
 * Poison (here, never in the handler): every argument string is an exact-size heap object (strlen + 1) with ROD_GUARD bytes behind its NUL inside the same chunk, poisoned from NUL + 1, and the argv
 * pointer array is exact-size (argc + 1 pointers) with a poisoned guard behind it, so a read past an argument or past argv is use-after-poison. socket_name[5] is the function's own stack array (ASan
 * stack redzone): the 6th -s writes into it.
 * crash_* rows run LAST and UNFORKED; FORK_CRASH=1 forks them and prints "CRASH CONFIRMED". MN_ONLY=<name> runs one case.
 */
#define MSG_ROUNDTRIP_TIME 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <vector>
#include <string>
#include <sanitizer/asan_interface.h>
#include "common.h"
#include <rtError.h>
#include <rtVector.h>
#include <rtLog.h>
#include <rtrouteBase.h>

namespace {
char why[500];
#define CHECK(cond, msg) do { if (!(cond) && ok) { snprintf(why, sizeof(why), "%s", msg); ok = 0; } } while (0)

std::vector<std::string> split(const char *s)
{
	std::vector<std::string> v; if (!s || !*s) return v;
	std::string cur; for (const char *p = s; ; p++) { if (*p == '|' || *p == 0) { v.push_back(cur); cur.clear(); if (!*p) break; } else cur += *p; }
	return v;
}
void freeRouteMn(void *p) { free(p); }

int run(const mn_case_t *tc)
{
	why[0] = 0; int ok = 1;
	std::vector<std::string> args = split(tc->args);
	int argc = (int)args.size() + 1;
	char **argv = (char **)malloc((argc + 1) * sizeof(char *) + ROD_GUARD); memset(argv, 0, (argc + 1) * sizeof(char *) + ROD_GUARD);
	std::vector<char *> strs;
	for (int i = 0; i < argc; i++) {
		std::string a = i == 0 ? "rtrouted" : args[i - 1];
		char *p = (char *)malloc(a.size() + 1 + ROD_GUARD); memset(p, 0x5A, a.size() + 1 + ROD_GUARD); memcpy(p, a.c_str(), a.size() + 1);
		strs.push_back(p); argv[i] = p;
	}
	for (char *p : strs) __asan_poison_memory_region(p + strlen(p) + 1, ROD_GUARD);
	__asan_poison_memory_region((char *)argv + (argc + 1) * sizeof(char *), ROD_GUARD);

	rtVector_Create(&mn_gRoutes); mn_level_calls = 0; mn_last_level = -1; mn_help_calls = 0;
	mn_out_t out; memset(&out, 0, sizeof out);
	mn_main_options(argc, argv, &out);

	__asan_unpoison_memory_region((char *)argv + (argc + 1) * sizeof(char *), ROD_GUARD);
	for (char *p : strs) __asan_unpoison_memory_region(p + strlen(p) + 1, ROD_GUARD);

	std::vector<std::string> en = split(tc->names);
	if (tc->n == 1 && en.empty()) en.push_back("");
	CHECK(out.num_listeners == tc->n, "number of listener names differs");
	for (int i = 0; i < tc->n && i < 8 && ok; i++) {
		char m[200]; snprintf(m, sizeof m, "listener name %d differs: got '%s' expected '%s'", i, out.names[i] ? out.names[i] : "(null)", i < (int)en.size() ? en[i].c_str() : "?");
		CHECK(out.names[i] && i < (int)en.size() && en[i] == out.names[i], m);
	}
	CHECK(out.run_in_foreground == tc->fg, "foreground flag differs");
	CHECK(out.use_no_delay == tc->nodelay, "no-delay flag differs");
	CHECK(out.config_file && strcmp(out.config_file, tc->cfg) == 0, "config file differs");
	if (tc->level == -1) CHECK(mn_level_calls == 0, "the log level was set although -l was not given");
	else {
		CHECK(mn_level_calls >= 1, "the log level was not set");
		int want = tc->level == -2 ? (int)rtLogLevelFromString(NULL) : tc->level;
		CHECK(mn_last_level == want, "log level differs");
	}
	CHECK((int)rtVector_Size(mn_gRoutes) == tc->routes, "number of debug routes differs");
	for (int i = 0; i < tc->routes && ok; i++) { rtRouteEntry *r = (rtRouteEntry *)rtVector_At(mn_gRoutes, i); CHECK(r && strcmp(r->expression, ">") == 0 && r->subscription == NULL && r->message_handler != NULL, "debug route differs"); }
	CHECK(mn_help_calls == tc->help, "number of help calls differs");
	printf("    n=%d names=%s%s%s fg=%d nd=%d cfg=%s level=%d routes=%d help=%d\n", out.num_listeners, out.num_listeners > 0 && out.names[0] ? out.names[0] : "-", out.num_listeners > 1 ? "," : "", out.num_listeners > 1 && out.names[1] ? out.names[1] : "", out.run_in_foreground, out.use_no_delay, out.config_file, mn_last_level, (int)rtVector_Size(mn_gRoutes), mn_help_calls);
	fflush(stdout);
	rtVector_Destroy(mn_gRoutes, freeRouteMn); mn_gRoutes = NULL;
	for (char *p : strs) free(p);
	free(argv);
	return ok;
}
}

extern "C" void run_all_tests_main_rtrouted(void)
{
	int pass = 0, fail = 0, confirmed = 0;
	const char *only = getenv("MN_ONLY");
	bool fork_crash = getenv("FORK_CRASH") != NULL;
	for (int i = 0; mn_suite[i].test_name != NULL; i++) {
		mn_case_t *test = &mn_suite[i];
		if (only && strcmp(only, test->test_name) != 0) continue;
		bool isCrash = strncmp(test->test_name, "crash_", 6) == 0;
		printf("--- Running Test: %s ---\n", test->test_name); fflush(stdout);
		if (isCrash && fork_crash) {
			pid_t pid = fork();
			if (pid == 0) { int ok = run(test); _exit(ok ? 0 : 3); }
			int st = 0; waitpid(pid, &st, 0);
			if (WIFSIGNALED(st) || (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 3)) { confirmed++; fail++; printf("===== %s: CRASH CONFIRMED =====\n", test->test_name); }
			else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
			else { fail++; printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name); }
			continue;
		}
		int ok = run(test);
		if (ok) { pass++; printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name); }
		else    { fail++; printf("===== %s: \033[31mFAIL\033[0m %s =====\n", test->test_name, why); }
		printf("------------------------------------------------------------------------------------------------------------------------------\n");
	}
	printf("main_rtrouted: %d cases, %d passed, %d failed (%d crash cases confirmed)\n", pass + fail, pass, fail, confirmed);
}
